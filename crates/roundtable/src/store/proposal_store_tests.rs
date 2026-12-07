//! Storage boundaries use admitted fixture facts; protocol tests verify signatures.
use super::*;
use crate::store::proposals::*;
use bitcoin::hashes::sha256;
use bitcoin::{
    absolute, transaction, Amount, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

struct Random;

#[test]
fn wallet_policy_owner_survives_a_lost_write_receipt() {
    let (layout, mut ledger) = fixture();
    let (policy, wallet, history) = ([41; 32], [42; 32], [43; 32]);
    let record = crate::store::proposal_journal::Record::WalletPolicy { policy, wallet, history };
    let append = ledger
        .prepare_journal_append(&record.encode().unwrap())
        .unwrap();
    let receipt = append.write().unwrap();
    drop(receipt);
    assert!(ledger.claim_wallet_policy(policy, [44; 32], [45; 32]).is_err());
    drop(ledger);

    let before = std::fs::read(&layout.log).unwrap();
    let mut reopened = Ledger::open(&layout, &mut Random).unwrap();
    let callers = [(wallet, history), (wallet, [45; 32]), ([44; 32], [45; 32])];
    for (caller_wallet, caller_history) in callers {
        let owner = reopened.claim_wallet_policy(policy, caller_wallet, caller_history).unwrap();
        assert_eq!(owner, (wallet, history));
    }
    assert_eq!(std::fs::read(&layout.log).unwrap(), before);
}

#[test]
fn promised_f2_completes_under_sql_pressure_but_refresh_cannot_spend_its_remaining_credit() {
    let (layout, mut ledger) = fixture();
    let (header, psbt, terms) = prepare(&mut ledger, 90);
    let authorization = authorization(&header, &psbt, &terms);
    ledger.f1_authorize_exact(&authorization).unwrap();
    ledger
        .connection()
        .execute_batch("CREATE TABLE optional_pressure(body BLOB NOT NULL) STRICT;")
        .unwrap();
    ledger
        .connection()
        .execute(
            "INSERT INTO optional_pressure VALUES(zeroblob(?1))",
            [56_i64 * 1024 * 1024],
        )
        .unwrap();
    assert_eq!(ledger.preflight_optional_sql(1), Err(LedgerError::Capacity));
    let artifact = retained(&header, 91);
    let original_id = [92; 32];
    let refresh_id = [93; 32];
    let hash = [94; 32];
    let original = OutboxRow {
        event_id: &original_id,
        event_json: b"original saved event",
        created_at: 101,
        size_class: 1,
        relay_list_hash: &hash,
    };
    ledger
        .f2_commit_signed_with_artifact(
            &LatchRecord {
                txid: header.txid,
                outpoints: authorization.outpoints,
                state: LatchState::Signed,
            },
            None,
            &psbt,
            101,
            Some(original),
            Some(&artifact),
        )
        .unwrap();
    assert!(ledger
        .motion(&header.txid)
        .unwrap()
        .unwrap()
        .signed_by_me_at
        .is_some());
    // Retrying the exact already allocated outbox row needs no new capacity.
    ledger
        .enqueue_republication(&header.txid, original)
        .unwrap();
    let refresh = OutboxRow {
        event_id: &refresh_id,
        event_json: b"new optional refresh",
        created_at: 102,
        size_class: 1,
        relay_list_hash: &hash,
    };
    assert_eq!(
        ledger.enqueue_republication(&header.txid, refresh),
        Err(LedgerError::Capacity)
    );
    assert_eq!(ledger.owed().unwrap().len(), 1);
    drop(ledger);
    std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
}

#[test]
fn preparation_intent_is_immutable_and_replays_after_cache_write_failure() {
    let (layout, mut ledger) = fixture();
    let (header, _, _) = prepare(&mut ledger, 61);
    let association = PreparationAssociation {
        intent_id: [31; 32],
        request_digest: [32; 32],
        txid: header.txid.to_byte_array(),
        incarnation: ledger
            .proposal_lifecycle(&header.txid)
            .unwrap()
            .unwrap()
            .incarnation,
    };
    ledger.store.connection.execute_batch("CREATE TRIGGER fail_intent_watermark BEFORE UPDATE OF last_log_seq ON latch_meta BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
    assert_eq!(
        ledger.associate_preparation(association.clone()),
        Err(LedgerError::ReopenRequired)
    );
    ledger
        .store
        .connection
        .execute_batch("DROP TRIGGER fail_intent_watermark")
        .unwrap();
    drop(ledger);
    let mut reopened = Ledger::open(&layout, &mut Random).unwrap();
    assert_eq!(
        reopened
            .preparation_association(&association.intent_id)
            .unwrap(),
        Some(association.clone())
    );
    assert!(reopened.motion(&header.txid).unwrap().is_some());
    reopened.associate_preparation(association.clone()).unwrap();
    let mut changed = association.clone();
    changed.request_digest = [33; 32];
    assert_eq!(
        reopened.associate_preparation(changed),
        Err(LedgerError::ContextMismatch)
    );
    reopened.checkpoint_journal_for_test().unwrap();
    drop(reopened);
    let reopened = Ledger::open(&layout, &mut Random).unwrap();
    assert_eq!(
        reopened
            .preparation_association(&association.intent_id)
            .unwrap(),
        Some(association)
    );
}

#[test]
fn preparation_intent_capacity_failure_leaves_explicit_unassociated_draft() {
    let (_, mut ledger) = fixture();
    let (header, _, _) = prepare(&mut ledger, 62);
    let association = PreparationAssociation {
        intent_id: [35; 32],
        request_digest: [36; 32],
        txid: header.txid.to_byte_array(),
        incarnation: ledger
            .proposal_lifecycle(&header.txid)
            .unwrap()
            .unwrap()
            .incarnation,
    };
    ledger.log_capacity = std::fs::metadata(&ledger.log_path).unwrap().len() as usize;
    assert_eq!(
        ledger.associate_preparation(association.clone()),
        Err(LedgerError::Capacity)
    );
    assert!(ledger
        .preparation_association(&association.intent_id)
        .unwrap()
        .is_none());
    assert!(ledger.motion(&header.txid).unwrap().is_some());
}
impl Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_add(11);
        }
        Some(())
    }
}
fn fixture() -> (StoreLayout, Ledger) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let home = std::env::temp_dir().join(format!(
        "mdk-proposal-store-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, AtomicOrdering::Relaxed)
    ));
    std::fs::create_dir(&home).unwrap();
    let layout = StoreLayout::beside(&home, "table");
    let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
    ledger.test_wallet_context([0; 32], 2, 2);
    ledger.select_proposal_policy([7; 32]).unwrap();
    ledger.set_maintenance_context([7; 32], 100);
    (layout, ledger)
}
fn preparation(seed: u8) -> (Header, Vec<u8>, OriginTerms) {
    preparation_locked(seed, absolute::LockTime::ZERO)
}
fn preparation_locked(seed: u8, lock_time: absolute::LockTime) -> (Header, Vec<u8>, OriginTerms) {
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([9; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1000 + u64::from(seed)),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let header = Header {
        txid: tx.compute_txid(),
        memo: format!("payment {seed}"),
        proposer_slot: 0,
        replaces: None,
    };
    let terms = OriginTerms {
        proof: vec![2; 166],
        terms_id: crate::table::proposal_lifecycle::payment_identity([7; 32], header.txid),
        header_digest: crate::table::proposal_lifecycle::payment_identity([7; 32], header.txid),
    };
    (
        header,
        Psbt::from_unsigned_tx(tx).unwrap().serialize(),
        terms,
    )
}
fn prepare(ledger: &mut Ledger, seed: u8) -> (Header, Vec<u8>, OriginTerms) {
    let (h, p, t) = preparation(seed);
    ledger.prepare_motion_with_origin(&h, &p, &t).unwrap();
    (h, p, t)
}
fn authorization(header: &Header, psbt: &[u8], terms: &OriginTerms) -> ExactAuthorization {
    ExactAuthorization {
        txid: header.txid,
        outpoints: Psbt::deserialize(psbt)
            .unwrap()
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect(),
        baseline_commitment: sha256::Hash::hash(psbt).to_byte_array(),
        review_commitment: [17; 32],
        terms_id: Some(terms.terms_id),
        incarnation: 1,
        recovered: false,
        state: LatchState::Signing,
    }
}
fn index(header: &Header, psbt: &[u8], summary: bool) -> MotionIndexUpdate {
    MotionIndexUpdate {
        txid: header.txid,
        inputs: Psbt::deserialize(psbt)
            .unwrap()
            .unsigned_tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .collect(),
        amount_sat: Some(1000),
        recipient: Some("fixture recipient".into()),
        signatures: 0,
        threshold: 2,
        own_cells: false,
        own_complete: false,
        quorum_complete: false,
        details_available: summary,
        summary: summary.then(|| b"verified payment".to_vec()),
        recovered_authorization: None,
    }
}
fn snapshot(ledger: &Ledger, layout: &StoreLayout) -> std::path::PathBuf {
    ledger
        .store
        .connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let copy = layout.database.with_extension("test-backup");
    std::fs::copy(&layout.database, &copy).unwrap();
    copy
}

#[test]
fn overlapping_exact_authorizations_remain_independent_after_restart() {
    let (layout, mut ledger) = fixture();
    let (a, pa, ta) = prepare(&mut ledger, 1);
    let (b, pb, tb) = prepare(&mut ledger, 2);
    let aa = authorization(&a, &pa, &ta);
    let ab = authorization(&b, &pb, &tb);
    ledger.f1_authorize_exact(&aa).unwrap();
    ledger.f1_authorize_exact(&ab).unwrap();
    assert!(ledger.latch().unwrap().holder(&aa.outpoints[0]).is_none());
    assert_eq!(
        ledger
            .latch()
            .unwrap()
            .authorizations_for(&aa.outpoints[0])
            .count(),
        2
    );
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert_eq!(ledger.exact_authorization(&a.txid).unwrap(), Some(aa));
    assert_eq!(ledger.exact_authorization(&b.txid).unwrap(), Some(ab));
}

#[test]
fn exact_review_cannot_change_but_recovered_evidence_can_gain_a_real_review() {
    let (_, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 3);
    let reviewed = authorization(&h, &p, &t);
    let mut recovered = reviewed.clone();
    recovered.recovered = true;
    recovered.terms_id = None;
    recovered.review_commitment = [77; 32];
    ledger.f1_authorize_exact(&recovered).unwrap();
    assert!(!ledger.has_reviewed_signing_intent(&h.txid).unwrap());
    assert_eq!(
        ledger.exact_authorization(&h.txid).unwrap().unwrap().state,
        LatchState::Signed
    );
    assert!(ledger
        .motion(&h.txid)
        .unwrap()
        .unwrap()
        .signed_by_me_at
        .is_none());
    ledger.f1_authorize_exact(&reviewed).unwrap();
    assert!(ledger.has_reviewed_signing_intent(&h.txid).unwrap());
    let mut changed = reviewed.clone();
    changed.review_commitment = [19; 32];
    assert_eq!(
        ledger.f1_authorize_exact(&changed),
        Err(LedgerError::ContextMismatch)
    );
}

#[test]
fn lifecycle_fences_cannot_spend_pending_f2_capacity() {
    let (_, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 4);
    let auth = authorization(&h, &p, &t);
    ledger
        .reserve_local_action_sql(&h.txid, super::admission::LOCAL_ACTION_SQL_RESERVE)
        .unwrap();
    let sql_completion = ledger
        .with_journal_index(|index| Ok(index.admission.reserved))
        .unwrap();
    let frame = crate::store::proposal_journal::JournalIndex::frame_size(
        &crate::store::proposal_journal::Record::Authorization(auth.clone()),
    )
    .unwrap();
    ledger.log_capacity =
        std::fs::metadata(&ledger.log_path).unwrap().len() as usize + frame * 2 + sql_completion;
    ledger.f1_authorize_exact(&auth).unwrap();
    let sequence = ledger.log_length().unwrap();
    assert_eq!(
        ledger.pause_dispatch(&h.txid, [3; 32]),
        Err(LedgerError::Capacity)
    );
    assert_eq!(ledger.log_length().unwrap(), sequence);
    ledger
        .f2_commit_signed(
            &LatchRecord {
                txid: h.txid,
                outpoints: auth.outpoints,
                state: LatchState::Signed,
            },
            None,
            &p,
            101,
            None,
        )
        .unwrap();
    assert_eq!(
        ledger.exact_authorization(&h.txid).unwrap().unwrap().state,
        LatchState::Signed
    );
}

#[test]
fn decline_and_notice_survive_database_rollback_without_an_outbox_receipt() {
    let (layout, mut ledger) = fixture();
    // This obsolete projection must never change the authenticated 2-of-2
    // quorum. Its suggested 1-of-3 would keep the first decline open.
    ledger
        .connection()
        .execute_batch(
            "CREATE TABLE membership(members INTEGER, threshold INTEGER);
         INSERT INTO membership VALUES(3,1);",
        )
        .unwrap();
    assert_eq!(ledger.local_resource_members().unwrap(), 2);

    let (h, p, t) = prepare(&mut ledger, 5);
    let backup = snapshot(&ledger, &layout);
    let generation = ledger
        .proposal_lifecycle(&h.txid)
        .unwrap()
        .unwrap()
        .generation;
    let declined = ledger
        .commit_local_decline(
            &h.txid,
            &DeclineProof {
                slot: 1,
                proof: vec![1; 135],
            },
            [5; 32],
            generation,
            101,
            None,
            None,
        )
        .unwrap();
    assert!(declined.closed_by_declines);
    assert!(declined.local_declined);
    drop(ledger);
    std::fs::copy(backup, &layout.database).unwrap();
    let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
    let state = ledger.proposal_lifecycle(&h.txid).unwrap().unwrap();
    assert!(state.closed_by_declines && state.local_declined);
    assert!(ledger
        .retained_decline_operation(&h.txid, &[5; 32])
        .unwrap());
    assert!(!ledger
        .retained_decline_operation(&h.txid, &[6; 32])
        .unwrap());
    assert!(!ledger
        .retained_decline_operation(&Txid::from_byte_array([7; 32]), &[5; 32])
        .unwrap());
    assert!(ledger.decline_delivery_pending(&h.txid).unwrap());
    assert_eq!(
        ledger.f1_authorize_exact(&authorization(&h, &p, &t)),
        Err(LedgerError::ProposalClosed)
    );
    let notices = ledger.proposal_closure_notices().unwrap();
    assert_eq!(notices.total_unacknowledged, 1);
    ledger
        .acknowledge_proposal_closures(notices.high_water)
        .unwrap();
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert_eq!(
        ledger
            .proposal_closure_notices()
            .unwrap()
            .total_unacknowledged,
        0
    );
}

#[test]
fn discard_preserves_identity_and_changes_incarnation_only_for_private_drafts() {
    let (layout, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 6);
    assert!(ledger.is_private_preparation(&h.txid).unwrap());
    ledger.discard_private_preparation(&h.txid, 1).unwrap();
    assert!(ledger.motion(&h.txid).unwrap().is_none());
    ledger.prepare_motion_with_origin(&h, &p, &t).unwrap();
    let state = ledger.proposal_lifecycle(&h.txid).unwrap().unwrap();
    assert_eq!(state.incarnation, 2);
    assert_eq!(state.origin.as_ref().unwrap().terms_id, t.terms_id);
    let mut renewed = t.clone();
    renewed.terms_id = [9; 32];
    assert_eq!(
        ledger.prepare_motion_with_origin(&h, &p, &renewed),
        Err(LedgerError::ContextMismatch)
    );
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert!(ledger.motion(&h.txid).unwrap().is_some());
    assert_eq!(
        ledger
            .proposal_lifecycle(&h.txid)
            .unwrap()
            .unwrap()
            .incarnation,
        2
    );
}

#[test]
fn failed_atomic_prepare_requires_reopen_and_retry_keeps_the_transaction_identity() {
    let (layout, mut ledger) = fixture();
    let (h, p, t) = preparation(7);
    ledger.store.connection.execute_batch("CREATE TRIGGER test_prepare_failure BEFORE INSERT ON motions BEGIN SELECT RAISE(ABORT,'test interruption'); END;").unwrap();
    assert_eq!(
        ledger.prepare_motion_with_origin(&h, &p, &t),
        Err(LedgerError::ReopenRequired)
    );
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
    // The attestation was journaled; the transaction bytes were not.
    assert!(
        !ledger
            .proposal_lifecycle(&h.txid)
            .unwrap()
            .unwrap()
            .is_transaction
    );
    ledger
        .store
        .connection
        .execute_batch("DROP TRIGGER test_prepare_failure")
        .unwrap();
    ledger.prepare_motion_with_origin(&h, &p, &t).unwrap();
    assert!(
        ledger
            .proposal_lifecycle(&h.txid)
            .unwrap()
            .unwrap()
            .is_transaction
    );
}

#[test]
fn passive_unknown_controls_deduplicate_and_enforce_per_signer_capacity() {
    let (_, mut ledger) = fixture();
    let update = |seed: u8| ProposalControlUpdate {
        origin_carried: false,
        txid: Txid::from_byte_array([seed; 32]),
        origin: None,
        origin_slot: 0,
        declines: vec![DeclineProof {
            slot: 1,
            proof: vec![seed; 135],
        }],
        now: 100,
        members: 2,
        threshold: 2,
        my_slot: 0,
        artifact: None,
    };
    let pending = (1..=32).map(update).collect::<Vec<_>>();
    assert!(ledger
        .can_stage_proposal_controls(&pending[0], &pending)
        .unwrap());
    assert!(!ledger
        .can_stage_proposal_controls(&update(33), &pending)
        .unwrap());
    ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            controls: &pending,
            ..Default::default()
        })
        .unwrap();
    ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            controls: &pending,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        ledger
            .staged_proposal_controls(&pending[0].txid)
            .unwrap()
            .len(),
        1
    );
    assert!(!ledger
        .can_stage_proposal_controls(&update(33), &[])
        .unwrap());
    let mut later = update(33);
    later.now = 100 + ORPHAN_LIFETIME_SECONDS + 1;
    assert!(ledger.can_stage_proposal_controls(&later, &[]).unwrap());
}

#[test]
fn compact_indices_page_overlaps_and_preserve_verified_payment_summary() {
    let (_, mut ledger) = fixture();
    let mut inputs = vec![];
    for seed in 1..=4 {
        let (h, p, _) = prepare(&mut ledger, seed);
        let metadata = index(&h, &p, true);
        inputs = metadata.inputs.clone();
        ledger.update_motion_index(&metadata).unwrap();
        let mut partial = index(&h, &p, false);
        partial.signatures = 1;
        ledger.update_motion_index(&partial).unwrap();
        assert!(ledger
            .motion_summary(&h.txid)
            .unwrap()
            .unwrap()
            .summary
            .is_some());
    }
    let first = ledger
        .overlapping_motion_page(
            &inputs,
            &MotionPageRequest {
                limit: 2,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(first.items.len(), 2);
    let second = ledger
        .overlapping_motion_page(
            &inputs,
            &MotionPageRequest {
                limit: 2,
                after_sequence: first.next_sequence.unwrap(),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(second.items.len(), 2);
    assert!(second.next_sequence.is_none());
    assert!(first
        .items
        .iter()
        .all(|a| second.items.iter().all(|b| a.txid != b.txid)));
    let (h, p, _) = prepare(&mut ledger, 9);
    ledger.update_motion_index(&index(&h, &p, false)).unwrap();
    assert!(ledger.motion_summary(&h.txid).unwrap().unwrap().dirty);
    ledger.mark_proposal_details_checked(&h.txid).unwrap();
    assert!(!ledger.motion_summary(&h.txid).unwrap().unwrap().dirty);
}

#[test]
fn bidirectional_windows_preserve_anchors_when_rows_disappear() {
    let (_, mut ledger) = fixture();
    for seed in 1..=5 {
        let (header, psbt, _) = prepare(&mut ledger, seed);
        ledger
            .update_motion_index(&index(&header, &psbt, true))
            .unwrap();
    }
    let request = MotionPageRequest {
        limit: 2,
        ..Default::default()
    };
    let first = ledger.motion_window_at(&request, false).unwrap();
    assert_eq!(first.items.len(), 2);
    assert!(!first.has_previous);
    assert!(first.has_next);
    let newest = ledger.motion_window_at(&request, true).unwrap();
    assert_eq!(newest.items.len(), 2);
    assert!(newest.has_previous);
    assert!(!newest.has_next);
    assert!(newest.items[0].first_seen_sequence < newest.items[1].first_seen_sequence);
    let anchor = newest.items[0].first_seen_sequence;
    // Deleting the boundary row does not require that row to resolve a cursor.
    // A retained numeric boundary is sufficient to navigate the remaining rows.
    ledger
        .transaction(|tx| {
            tx.execute(
                "UPDATE proposal_state SET discarded=1 WHERE sequence=?1",
                [anchor as i64],
            )
            .map_err(|_| super::LedgerError::Io)?;
            Ok(())
        })
        .unwrap();
    let previous = ledger
        .motion_window_at(
            &MotionPageRequest {
                after_sequence: anchor,
                ..request.clone()
            },
            true,
        )
        .unwrap();
    assert_eq!(previous.items.len(), 2);
    assert!(previous
        .items
        .iter()
        .all(|row| row.first_seen_sequence < anchor));
    assert!(previous.has_previous);
    assert!(previous.has_next);
    let next = ledger
        .motion_window_at(
            &MotionPageRequest {
                after_sequence: anchor,
                ..request
            },
            false,
        )
        .unwrap();
    assert_eq!(next.items.len(), 1);
    assert_eq!(next.items[0].txid, newest.items[1].txid);
    assert!(next.has_previous);
    assert!(!next.has_next);
}

#[test]
fn current_chain_conflict_and_sticky_history_have_distinct_quota_effects() {
    let (_, mut ledger) = fixture();
    let (h, _, _) = prepare(&mut ledger, 10);
    assert_eq!(ledger.pending_local_motions(0).unwrap(), 1);
    ledger
        .set_proposal_chain_state(&h.txid, true, false, false)
        .unwrap();
    assert_eq!(ledger.pending_local_motions(0).unwrap(), 1);
    ledger
        .set_proposal_chain_state(&h.txid, true, true, false)
        .unwrap();
    assert_eq!(ledger.pending_local_motions(0).unwrap(), 0);
    ledger.record_observed_proposal(&h.txid).unwrap();
    ledger
        .set_proposal_chain_state(&h.txid, false, false, false)
        .unwrap();
    assert_eq!(ledger.pending_local_motions(0).unwrap(), 1);
}

#[test]
fn resume_operation_is_durable_and_cannot_cross_a_later_pause() {
    let (layout, mut ledger) = fixture();
    let (h, _, _) = prepare(&mut ledger, 11);
    let pause = ledger.pause_dispatch(&h.txid, [2; 32]).unwrap();
    let resumed = ledger
        .resume_dispatch_with_operation(
            &h.txid,
            pause.dispatch_pause_generation,
            pause.generation,
            [3; 32],
            [4; 32],
        )
        .unwrap();
    assert!(!resumed.dispatch_paused);
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert!(ledger
        .resume_dispatch_with_operation(
            &h.txid,
            pause.dispatch_pause_generation,
            pause.generation,
            [3; 32],
            [4; 32]
        )
        .is_ok());
    ledger.pause_dispatch(&h.txid, [5; 32]).unwrap();
    // Completion of the first operation survives a later pause. Looking it up
    // cannot silently resume that new pause or accept another operation/review.
    let current = ledger.proposal_lifecycle(&h.txid).unwrap().unwrap();
    assert!(ledger
        .retained_resume_operation(&h.txid, &[3; 32], &[4; 32])
        .unwrap());
    assert!(!ledger
        .retained_resume_operation(&h.txid, &[6; 32], &[4; 32])
        .unwrap());
    assert!(!ledger
        .retained_resume_operation(&h.txid, &[3; 32], &[6; 32])
        .unwrap());
    assert!(!ledger
        .retained_resume_operation(&Txid::from_byte_array([7; 32]), &[3; 32], &[4; 32])
        .unwrap());
    assert_eq!(
        ledger.proposal_lifecycle(&h.txid).unwrap().unwrap(),
        current
    );
    assert_eq!(
        ledger.resume_dispatch_with_operation(
            &h.txid,
            pause.dispatch_pause_generation,
            pause.generation,
            [3; 32],
            [4; 32]
        ),
        Err(LedgerError::StaleProposal)
    );
}

fn retained(header: &Header, seed: u8) -> RetainedArtifact {
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    RetainedArtifact {
        logical_id: [seed; 32],
        txid: header.txid,
        author: Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[1; 32]).unwrap(),
        )
        .x_only_public_key()
        .0,
        seal_json: vec![seed; 150],
    }
}
fn queue(ledger: &mut Ledger, header: &Header, id: u8, control: bool) {
    ledger
        .enqueue_republication_classified(
            &header.txid,
            OutboxRow {
                event_id: &[id; 32],
                event_json: b"fixture outer",
                relay_list_hash: &[0; 32],
                size_class: 4096,
                created_at: 101,
            },
            control,
        )
        .unwrap();
}

#[test]
fn verified_index_recovery_journals_authority_without_fabricating_f2() {
    let (layout, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 14);
    let mut facts = index(&h, &p, true);
    let mut auth = authorization(&h, &p, &t);
    auth.recovered = true;
    auth.terms_id = None;
    facts.own_cells = true;
    facts.recovered_authorization = Some(auth);
    ledger.update_motion_index(&facts).unwrap();
    assert!(
        ledger
            .exact_authorization(&h.txid)
            .unwrap()
            .unwrap()
            .recovered
    );
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert!(
        ledger
            .proposal_lifecycle(&h.txid)
            .unwrap()
            .unwrap()
            .own_cells
    );
    assert!(ledger
        .motion(&h.txid)
        .unwrap()
        .unwrap()
        .signed_by_me_at
        .is_none());
}

#[test]
fn authorized_own_signature_evidence_still_appears_in_overlap_risk() {
    let (_, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 15);
    let auth = authorization(&h, &p, &t);
    ledger.update_motion_index(&index(&h, &p, true)).unwrap();
    ledger.f1_authorize_exact(&auth).unwrap();
    let risk = ledger
        .overlapping_motion_page(
            &auth.outpoints,
            &MotionPageRequest {
                filter: MotionFilter::OverlapRisk,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(risk.items.len(), 1);
    assert_eq!(risk.items[0].txid, h.txid);
}

#[test]
fn outbox_page_preserves_exact_rows_purpose_order_and_size_limits() {
    use crate::socket::outbox::PublicationPurpose;
    let (_, mut ledger) = fixture();
    let (header, _, _) = prepare(&mut ledger, 16);
    let artifact = retained(&header, 16);
    ledger
        .transaction(|tx| ledger.retain_artifact(tx, &artifact, 100))
        .unwrap();
    for id in (1..=70).rev() {
        queue(&mut ledger, &header, id, false);
    }
    ledger.connection().execute(
        "INSERT INTO maintenance_generations(generation,logical_id,event_id,enqueued_at,expires_at,relay_count,outcome) VALUES(1,?1,?2,100,200,2,'pending')",
        rusqlite::params![artifact.logical_id.as_slice(), [3u8; 32].as_slice()],
    ).unwrap();

    let due = ledger.due_proposal_outbox(110, 64, &[[1; 32]], 2).unwrap();
    assert_eq!(due.len(), 64);
    for (id, row) in (2u8..=65).zip(&due) {
        assert_eq!(row.event_id, [id; 32]);
        assert_eq!(row.txid, Some(header.txid));
        assert_eq!(
            (row.event_json.as_slice(), row.size_class, row.created_at),
            (b"fixture outer".as_slice(), 4096, 101)
        );
        assert_eq!((row.relay_list_hash, row.relay_ok_mask), ([0; 32], 0));
        assert_eq!(
            Some(row.clone()),
            ledger.owed_proposal(&row.event_id).unwrap()
        );
        assert_eq!(ledger.owed_unpaid(&row.event_id).unwrap(), None);
        let purpose = if id == 3 {
            PublicationPurpose::Maintenance {
                logical_id: artifact.logical_id,
                generation: 1,
                expires_at: 200,
            }
        } else {
            PublicationPurpose::Original
        };
        assert_eq!(row.purpose, purpose);
    }
    let observed = ledger.owed().unwrap();
    assert_eq!(&observed[1..65], due.as_slice());
    assert!(ledger
        .due_proposal_outbox(200, 64, &[], 2)
        .unwrap()
        .iter()
        .all(|w| w.event_id != [3; 32]));
    ledger
        .connection()
        .execute("UPDATE maintenance_generations SET outcome='expired'", [])
        .unwrap();
    assert_eq!(
        ledger.owed_proposal(&[3; 32]).unwrap().unwrap().purpose,
        PublicationPurpose::Original
    );

    let too_large = vec![7u8; crate::socket::event::MAX_EVENT_BYTES + 1];
    ledger
        .connection()
        .execute(
            "UPDATE outbox SET event_json=?1 WHERE event_id=?2",
            rusqlite::params![too_large, [1u8; 32].as_slice()],
        )
        .unwrap();
    assert_eq!(
        ledger.due_proposal_outbox(110, 1, &[], 2),
        Err(LedgerError::Capacity)
    );
    assert_eq!(ledger.owed_proposal(&[1; 32]), Err(LedgerError::Capacity));
    ledger
        .connection()
        .execute(
            "UPDATE outbox SET txid=NULL WHERE event_id=?1",
            [[1u8; 32].as_slice()],
        )
        .unwrap();
    assert_eq!(ledger.owed_unpaid(&[1; 32]).unwrap(), None);
    assert_eq!(ledger.owed().unwrap()[0].event_json, too_large);
    ledger
        .connection()
        .execute(
            "UPDATE outbox SET created_at=-1 WHERE event_id=?1",
            [[1u8; 32].as_slice()],
        )
        .unwrap();
    assert_eq!(ledger.owed_unpaid(&[1; 32]), Err(LedgerError::Io));
    ledger
        .connection()
        .execute(
            "UPDATE outbox SET created_at=101,size_class=-1 WHERE event_id=?1",
            [[1u8; 32].as_slice()],
        )
        .unwrap();
    assert_eq!(ledger.owed_unpaid(&[1; 32]), Err(LedgerError::Io));

    ledger
        .connection()
        .execute(
            "UPDATE outbox SET relay_list_hash=X'00' WHERE event_id=?1",
            [[2u8; 32].as_slice()],
        )
        .unwrap();
    assert_eq!(ledger.owed_proposal(&[2; 32]), Err(LedgerError::Io));
}

#[test]
fn bounded_outbox_windows_account_for_missing_targets_and_resident_exclusion() {
    let (_, mut ledger) = fixture();
    let (h, _p, _) = prepare(&mut ledger, 16);
    let artifact = retained(&h, 16);
    ledger
        .transaction(|tx| ledger.retain_artifact(tx, &artifact, 100))
        .unwrap();
    queue(&mut ledger, &h, 20, false);
    queue(&mut ledger, &h, 21, false);
    let updates = [
        PublicationUpdate {
            event_id: [20; 32],
            relay: 0,
            state: PublicationState::Blocked {
                reason: Rejection::Blocked,
            },
        },
        PublicationUpdate {
            event_id: [20; 32],
            relay: 1,
            state: PublicationState::Pending {
                not_before: 150,
                failures: 1,
                reason: None,
            },
        },
        PublicationUpdate {
            event_id: [21; 32],
            relay: 0,
            state: PublicationState::InFlight {
                sent_at: 101,
                failures: 0,
            },
        },
    ];
    ledger
        .commit_inbound(CommitBatch {
            updates: &updates,
            ..Default::default()
        })
        .unwrap();
    assert!(ledger
        .due_proposal_outbox(102, 64, &[[21; 32]], 2)
        .unwrap()
        .is_empty());
    let pending = ledger.proposal_outbox_status(102, &[[21; 32]], 2).unwrap();
    assert_eq!(pending.due, 0);
    assert_eq!(pending.next_due, Some(150));
    let missing_target = ledger.due_proposal_outbox(102, 64, &[[21; 32]], 3).unwrap();
    assert_eq!(missing_target.len(), 1);
    assert_eq!(missing_target[0].event_id, [20; 32]);
    let restored = ledger.due_proposal_outbox(102, 64, &[], 2).unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].event_id, [21; 32]);
    assert_eq!(
        ledger.publication_updates_for(&[[20; 32]]).unwrap().len(),
        2
    );
    assert!(ledger.owed_proposal(&[20; 32]).unwrap().is_some());
}

#[test]
fn a_queued_decline_stays_pending_until_ack_or_independent_relay_reception() {
    let (_, mut ledger) = fixture();
    let (h, _, _) = prepare(&mut ledger, 17);
    let artifact = retained(&h, 17);
    let proof = DeclineProof {
        slot: 1,
        proof: vec![17; 135],
    };
    let generation = ledger
        .proposal_lifecycle(&h.txid)
        .unwrap()
        .unwrap()
        .generation;
    ledger
        .commit_local_decline(
            &h.txid,
            &proof,
            [17; 32],
            generation,
            101,
            Some(OutboxRow {
                event_id: &[17; 32],
                event_json: b"decline",
                relay_list_hash: &[0; 32],
                size_class: 4096,
                created_at: 101,
            }),
            Some(&artifact),
        )
        .unwrap();
    assert!(ledger.decline_delivery_pending_at(&h.txid).unwrap());
    assert!(
        ledger
            .proposal_control_repair_candidates(32)
            .unwrap()
            .is_empty(),
        "the original complete decline carrier must not be synthesized again"
    );
    assert_eq!(ledger.retained_artifacts(&h.txid).unwrap().len(), 1);
    ledger
        .commit_inbound(CommitBatch {
            acknowledged: &[([17; 32], 1)],
            ..Default::default()
        })
        .unwrap();
    assert!(ledger.decline_delivery_pending_at(&h.txid).unwrap());
    ledger
        .commit_inbound(CommitBatch {
            acknowledged: &[([17; 32], 3)],
            published: &[[17; 32]],
            ..Default::default()
        })
        .unwrap();
    assert!(!ledger.decline_delivery_pending_at(&h.txid).unwrap());
    let (second, _, _) = prepare(&mut ledger, 18);
    let generation = ledger
        .proposal_lifecycle(&second.txid)
        .unwrap()
        .unwrap()
        .generation;
    ledger
        .commit_local_decline(&second.txid, &proof, [18; 32], generation, 101, None, None)
        .unwrap();
    assert!(ledger.decline_delivery_pending_at(&second.txid).unwrap());
    let update = ProposalControlUpdate {
        origin_carried: false,
        txid: second.txid,
        origin: None,
        origin_slot: 0,
        declines: vec![proof],
        now: 102,
        members: 2,
        threshold: 2,
        my_slot: 1,
        artifact: None,
    };
    ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            controls: &[update],
            ..Default::default()
        })
        .unwrap();
    assert!(!ledger.decline_delivery_pending_at(&second.txid).unwrap());
    assert!(!ledger.decline_delivery_pending_at(&second.txid).unwrap());
}

#[test]
fn a_released_exact_record_reserves_new_completion_before_resigning() {
    let (_, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 19);
    let auth = authorization(&h, &p, &t);
    ledger.f1_authorize_exact(&auth).unwrap();
    ledger
        .append_journal_payload(
            &crate::store::proposal_journal::Record::Authorization(ExactAuthorization {
                state: LatchState::Released,
                ..auth.clone()
            })
            .encode()
            .unwrap(),
        )
        .unwrap();
    let frame = crate::store::proposal_journal::JournalIndex::frame_size(
        &crate::store::proposal_journal::Record::Authorization(auth.clone()),
    )
    .unwrap();
    let current = std::fs::metadata(&ledger.log_path).unwrap().len() as usize;
    let sql_completion = ledger
        .with_journal_index(|index| Ok(index.admission.reserved))
        .unwrap();
    ledger.log_capacity = current + frame * 2 + sql_completion - 1;
    assert_eq!(ledger.f1_authorize_exact(&auth), Err(LedgerError::Capacity));
    ledger.log_capacity = current + frame * 2 + sql_completion;
    ledger.f1_authorize_exact(&auth).unwrap();
    assert_eq!(
        ledger.pause_dispatch(&h.txid, [1; 32]),
        Err(LedgerError::Capacity)
    );
    ledger
        .f2_commit_signed(
            &LatchRecord {
                txid: h.txid,
                outpoints: auth.outpoints.clone(),
                state: LatchState::Signed,
            },
            None,
            &p,
            101,
            None,
        )
        .unwrap();
    assert_eq!(
        ledger
            .latch()
            .unwrap()
            .authorization(&h.txid, &auth.outpoints[0])
            .unwrap()
            .state,
        LatchState::Released
    );
}

#[test]
fn complete_peer_carriers_deduplicate_by_proofs_and_supersede_partial_repairs() {
    let (_, mut ledger) = fixture();
    let (h, _, terms) = prepare(&mut ledger, 22);
    let first = retained(&h, 91);
    let decline = |slot| DeclineProof {
        slot,
        proof: vec![slot; 135],
    };
    let control =
        |declines: Vec<DeclineProof>, artifact: RetainedArtifact, now| ProposalControlUpdate {
            origin_carried: false,
            txid: h.txid,
            origin: Some(terms.clone()),
            origin_slot: 0,
            declines,
            now,
            members: 2,
            threshold: 2,
            my_slot: 1,
            artifact: Some(artifact),
        };
    ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            controls: &[control(vec![decline(0)], first.clone(), 101)],
            ..Default::default()
        })
        .unwrap();
    assert!(ledger
        .proposal_control_repair_candidates(32)
        .unwrap()
        .is_empty());
    ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            controls: &[control(vec![decline(0)], retained(&h, 92), 102)],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        ledger.retained_artifacts(&h.txid).unwrap().len(),
        1,
        "repacked equivalent proof must not grow the archive"
    );
    let now = 20_000;
    ledger
        .commit_maintenance(MaintenanceBatch {
            now,
            expired: &[],
            new: Some(NewGeneration {
                artifact: &first,
                row: OutboxRow {
                    event_id: &[91; 32],
                    event_json: b"older compact repair",
                    created_at: now,
                    relay_list_hash: &[0; 32],
                    size_class: 4096,
                },
                relay_count: 1,
            }),
            sends: &[],
        })
        .unwrap();
    // A packet containing only the newly learned decline is not a complete
    // repair carrier for the union, even though the packet is authenticated.
    ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            controls: &[control(vec![decline(1)], retained(&h, 93), now + 1)],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        ledger.proposal_control_repair_candidates(32).unwrap(),
        vec![h.txid]
    );
    assert_eq!(ledger.retained_artifacts(&h.txid).unwrap().len(), 1);
    let complete = retained(&h, 94);
    ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            controls: &[control(
                vec![decline(0), decline(1)],
                complete.clone(),
                now + 2,
            )],
            ..Default::default()
        })
        .unwrap();
    assert!(ledger
        .proposal_control_repair_candidates(32)
        .unwrap()
        .is_empty());
    assert_eq!(ledger.retained_artifacts(&h.txid).unwrap().len(), 2);
    assert_eq!(
        ledger.proposal_publication_policy(&[91; 32]).unwrap(),
        Some(false)
    );
    assert!(ledger
        .due_proposal_outbox(now + 2, 64, &[], 1)
        .unwrap()
        .is_empty());
    assert_eq!(
        ledger
            .proposal_outbox_status(now + 2, &[], 1)
            .unwrap()
            .pending_maintenance,
        0
    );
    assert_eq!(
        ledger.retire_proposal_publications(now + 2, 64).unwrap(),
        vec![[91; 32]]
    );
    assert_eq!(
        ledger
            .maintenance_view(now + 1_000)
            .unwrap()
            .artifact
            .unwrap()
            .logical_id,
        complete.logical_id
    );
}

#[test]
fn identical_verified_indices_are_true_no_ops_but_signature_and_input_changes_persist() {
    let (_, mut ledger) = fixture();
    let (h, p, _) = prepare(&mut ledger, 25);
    let mut metadata = index(&h, &p, true);
    metadata.inputs = (0..112)
        .map(|vout| OutPoint { txid: h.txid, vout })
        .collect();
    ledger.update_motion_index(&metadata).unwrap();
    let original = ledger.motion_summary(&h.txid).unwrap().unwrap();
    let changes = |ledger: &Ledger| {
        ledger
            .connection()
            .query_row("SELECT total_changes()", [], |row| row.get::<_, u64>(0))
            .unwrap()
    };
    let before_changes = changes(&ledger);
    let before_barriers = ledger.barriers().count();
    let before_log = ledger.log_length().unwrap();
    // None and false defaults must preserve existing verified display fields.
    let mut absent = metadata.clone();
    absent.summary = None;
    absent.recipient = None;
    absent.amount_sat = None;
    absent.details_available = false;
    absent.inputs.reverse();
    for _ in 0..10 {
        ledger.update_motion_index(&absent).unwrap();
        ledger.mark_proposal_details_checked(&h.txid).unwrap();
    }
    assert_eq!(changes(&ledger), before_changes);
    assert_eq!(ledger.barriers().count(), before_barriers);
    assert_eq!(ledger.log_length().unwrap(), before_log);
    assert_eq!(ledger.motion_summary(&h.txid).unwrap().unwrap(), original);
    // A signature-only update writes metadata and log high-water only: it
    // does not delete and rebuild the112 unchanged input-index entries.
    metadata.signatures = 1;
    ledger.update_motion_index(&metadata).unwrap();
    assert_eq!(changes(&ledger) - before_changes, 2);
    assert_eq!(
        ledger.motion_summary(&h.txid).unwrap().unwrap().revision,
        original.revision + 1
    );
    metadata.inputs[0].vout = 113;
    ledger.update_motion_index(&metadata).unwrap();
    assert_eq!(ledger.indexed_inputs(&h.txid).unwrap().len(), 112);
    assert!(ledger.indexed_inputs(&h.txid).unwrap().contains(&OutPoint {
        txid: h.txid,
        vout: 113
    }));
    assert_eq!(
        ledger.motion_summary(&h.txid).unwrap().unwrap().revision,
        original.revision + 2
    );
    let mut oversized = metadata.clone();
    oversized.inputs.push(OutPoint::null());
    assert_eq!(
        ledger.update_motion_index(&oversized),
        Err(LedgerError::Capacity)
    );
    ledger
        .connection()
        .execute_batch("PRAGMA synchronous=OFF")
        .unwrap();
    assert_eq!(
        ledger.update_motion_index(&metadata),
        Err(LedgerError::Undurable)
    );
}

#[test]
fn checked_unsupported_details_are_not_dirtied_again_by_identical_indices() {
    let (_, mut ledger) = fixture();
    let (h, p, _) = prepare(&mut ledger, 26);
    let metadata = index(&h, &p, false);
    ledger.update_motion_index(&metadata).unwrap();
    assert!(ledger.motion_summary(&h.txid).unwrap().unwrap().dirty);
    ledger.mark_proposal_details_checked(&h.txid).unwrap();
    let checked = ledger.motion_summary(&h.txid).unwrap().unwrap();
    let barriers = ledger.barriers().count();
    for _ in 0..10 {
        ledger.update_motion_index(&metadata).unwrap();
        ledger.mark_proposal_details_checked(&h.txid).unwrap();
    }
    assert_eq!(ledger.motion_summary(&h.txid).unwrap().unwrap(), checked);
    assert_eq!(ledger.barriers().count(), barriers);
    // A genuinely changed stored PSBT still invalidates the presentation.
    let mut changed = Psbt::deserialize(&p).unwrap();
    changed.inputs[0].sighash_type = Some(bitcoin::sighash::EcdsaSighashType::All.into());
    ledger
        .transaction(|tx| {
            tx.execute(
                "UPDATE motions SET psbt=?2 WHERE txid=?1",
                rusqlite::params![h.txid.to_byte_array().as_slice(), changed.serialize()],
            )
            .unwrap();
            Ok(())
        })
        .unwrap();
    ledger.update_motion_index(&metadata).unwrap();
    assert!(ledger.motion_summary(&h.txid).unwrap().unwrap().dirty);
    ledger.mark_proposal_details_checked(&h.txid).unwrap();
    assert!(!ledger.motion_summary(&h.txid).unwrap().unwrap().dirty);
}

#[test]
fn equal_index_metadata_does_not_skip_missing_recovered_authority() {
    let (layout, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 27);
    let mut metadata = index(&h, &p, true);
    metadata.own_cells = true;
    metadata.own_complete = true;
    metadata.signatures = 1;
    ledger.update_motion_index(&metadata).unwrap();
    let before = ledger.log_length().unwrap();
    assert!(ledger.exact_authorization(&h.txid).unwrap().is_none());
    let mut recovered = authorization(&h, &p, &t);
    recovered.recovered = true;
    recovered.terms_id = None;
    recovered.state = LatchState::Signed;
    metadata.recovered_authorization = Some(recovered.clone());
    ledger.update_motion_index(&metadata).unwrap();
    assert!(ledger.log_length().unwrap() > before);
    assert_eq!(
        ledger.exact_authorization(&h.txid).unwrap(),
        Some(recovered.clone())
    );
    let before = ledger.log_length().unwrap();
    let barriers = ledger.barriers().count();
    ledger.update_motion_index(&metadata).unwrap();
    assert_eq!(ledger.log_length().unwrap(), before);
    assert_eq!(ledger.barriers().count(), barriers);
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert_eq!(
        ledger.exact_authorization(&h.txid).unwrap(),
        Some(recovered)
    );
    assert_eq!(
        ledger.motion(&h.txid).unwrap().unwrap().signed_by_me_at,
        None
    );
}

#[test]
fn contribution_delivery_pending_clears_after_relay_acknowledgement() {
    use crate::store::orderings::{MaintenanceBatch, NewGeneration};
    let (_, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 21);
    assert!(
        !ledger.contribution_delivery_pending_at(&h.txid).unwrap(),
        "a motion this device has not contributed to owes nothing"
    );
    let auth = authorization(&h, &p, &t);
    ledger.f1_authorize_exact(&auth).unwrap();
    let artifact = retained(&h, 21);
    ledger
        .f2_commit_signed_with_artifact(
            &LatchRecord {
                txid: h.txid,
                outpoints: auth.outpoints.clone(),
                state: LatchState::Signed,
            },
            None,
            &p,
            101,
            Some(OutboxRow {
                event_id: &[21; 32],
                event_json: b"own contribution",
                relay_list_hash: &[0; 32],
                size_class: 4096,
                created_at: 101,
            }),
            Some(&artifact),
        )
        .unwrap();
    assert!(ledger.contribution_delivery_pending_at(&h.txid).unwrap());
    // One relay's answer is not delivery. The row leaves the outbox only when
    // every relay has taken it, and until then the contribution is still owed.
    ledger
        .commit_inbound(CommitBatch {
            acknowledged: &[([21; 32], 1)],
            ..Default::default()
        })
        .unwrap();
    assert!(ledger.contribution_delivery_pending_at(&h.txid).unwrap());
    ledger
        .commit_inbound(CommitBatch {
            acknowledged: &[([21; 32], 3)],
            published: &[[21; 32]],
            ..Default::default()
        })
        .unwrap();
    assert!(!ledger.contribution_delivery_pending_at(&h.txid).unwrap());
    // A later maintenance republication of the same retained contribution is
    // refresh work, not a first delivery, and never reopens sharing.
    ledger.select_proposal_policy([7; 32]).unwrap();
    ledger.set_maintenance_context([7; 32], 100);
    ledger
        .commit_maintenance(MaintenanceBatch {
            now: 20_000,
            expired: &[],
            sends: &[],
            new: Some(NewGeneration {
                artifact: &artifact,
                row: OutboxRow {
                    event_id: &[22; 32],
                    event_json: b"{}",
                    created_at: 19_000,
                    size_class: 2,
                    relay_list_hash: &[4; 32],
                },
                relay_count: 2,
            }),
        })
        .unwrap();
    assert!(
        !ledger.contribution_delivery_pending_at(&h.txid).unwrap(),
        "a maintenance republication is refresh work, not a first delivery"
    );
    // A control carrier for the same motion belongs to the decline projection.
    queue(&mut ledger, &h, 23, true);
    assert!(
        !ledger.contribution_delivery_pending_at(&h.txid).unwrap(),
        "a decline carrier is never this device's contribution"
    );
    // An ordinary re-send of the contribution itself is owed again.
    queue(&mut ledger, &h, 24, false);
    assert!(ledger.contribution_delivery_pending_at(&h.txid).unwrap());
    // A motion with a queued envelope this device never contributed a cell to.
    // Everything else about it matches the motion above — an ordinary, live,
    // unretired outbox row with no maintenance generation behind it — so the
    // only thing that can tell "your signature is still being shared" from
    // "some row for this motion is queued" is `own_cells`.
    let (other, other_psbt, other_terms) = prepare(&mut ledger, 25);
    let artifact = retained(&other, 25);
    ledger
        .transaction(|tx| ledger.retain_artifact(tx, &artifact, 100))
        .unwrap();
    queue(&mut ledger, &other, 26, false);
    let queued: i64 = ledger
        .store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM outbox WHERE txid=?1",
            [other.txid.to_byte_array().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        queued, 1,
        "the row this device never signed is really queued"
    );
    assert!(
        !ledger
            .contribution_delivery_pending_at(&other.txid)
            .unwrap(),
        "a queued row for a motion this device never contributed to is not its contribution"
    );
    // And the same motion, once this device's own cells are in it, does owe.
    let auth = authorization(&other, &other_psbt, &other_terms);
    ledger.f1_authorize_exact(&auth).unwrap();
    ledger
        .f2_commit_signed_with_artifact(
            &LatchRecord {
                txid: other.txid,
                outpoints: auth.outpoints.clone(),
                state: LatchState::Signed,
            },
            None,
            &other_psbt,
            101,
            Some(OutboxRow {
                event_id: &[27; 32],
                event_json: b"own contribution",
                relay_list_hash: &[0; 32],
                size_class: 4096,
                created_at: 101,
            }),
            Some(&artifact),
        )
        .unwrap();
    assert!(
        ledger
            .contribution_delivery_pending_at(&other.txid)
            .unwrap(),
        "the one thing that changed is that this device contributed"
    );
}

#[test]
fn payment_identity_and_eligibility_survive_time_reopen_and_nonfinal_locktimes() {
    let (layout, mut ledger) = fixture();
    let mut retained = Vec::new();
    for (i, lock) in [0, 900_000, 500_000_000].into_iter().enumerate() {
        let (header, psbt, terms) =
            preparation_locked(180 + i as u8, absolute::LockTime::from_consensus(lock));
        ledger
            .prepare_motion_with_origin(&header, &psbt, &terms)
            .unwrap();
        ledger.set_maintenance_context([7; 32], u32::MAX as u64);
        assert!(ledger
            .proposal_lifecycle(&header.txid)
            .unwrap()
            .unwrap()
            .permits_signing());
        retained.push((header.txid, terms.terms_id));
    }
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    for (txid, identity) in retained {
        let state = ledger.proposal_lifecycle(&txid).unwrap().unwrap();
        assert_eq!(state.origin.unwrap().terms_id, identity);
        assert!(!state.closed_by_declines);
        assert!(state.is_transaction);
    }
}

#[test]
fn signing_delivery_survives_reopen_and_checkpoint_without_granting_consent() {
    use crate::store::signing_delivery::{Action, Phase};
    let (layout, mut ledger) = fixture();
    let (header, _, _) = prepare(&mut ledger, 231);
    let episode = ledger
        .start_signing_delivery(&header.txid, 1, Action::Approval, 100)
        .unwrap();
    assert!(ledger.exact_authorization(&header.txid).unwrap().is_none());
    assert_eq!(episode.phase, Phase::Sending);
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert_eq!(
        ledger.signing_delivery_episode(&header.txid).unwrap(),
        Some(episode.clone())
    );
    assert!(ledger.exact_authorization(&header.txid).unwrap().is_none());
    ledger.expire_signing_delivery(episode.expires).unwrap();
    assert!(!ledger
        .signing_delivery_episode(&header.txid)
        .unwrap()
        .unwrap()
        .running());
    assert!(!ledger
        .proposal_lifecycle(&header.txid)
        .unwrap()
        .unwrap()
        .closed());
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert!(!ledger
        .signing_delivery_episode(&header.txid)
        .unwrap()
        .unwrap()
        .live(100));
    assert!(ledger.exact_authorization(&header.txid).unwrap().is_none());
}

#[test]
fn signing_delivery_stop_uses_reserved_space_when_new_work_cannot_fit() {
    use crate::store::signing_delivery::{Action, Record as D, Stop};
    let (_, mut ledger) = fixture();
    let (header, _, _) = prepare(&mut ledger, 232);
    let e = ledger
        .start_signing_delivery(&header.txid, 1, Action::Approval, 100)
        .unwrap();
    ledger.log_capacity = ledger
        .with_journal_index(|i| {
            Ok(i.journal_bytes()
                + i.pending_completion_bytes
                + i.fixed_acts.reserved
                + i.signing_delivery.reserved
                + i.admission.reserved)
        })
        .unwrap();
    let extra = crate::store::proposal_journal::Record::SigningDelivery(D::Opened {
        txid: [233; 32],
        generation: e.generation + 1,
        incarnation: 1,
        action: Action::Approval,
        at: 100,
    });
    assert_eq!(
        ledger.reserve_journal_records(&[extra]),
        Err(LedgerError::Capacity)
    );
    ledger
        .record_signing_delivery(D::Stopped {
            txid: header.txid.to_byte_array(),
            generation: e.generation,
            at: 101,
            reason: Stop::Unavailable,
        })
        .unwrap();
    assert_eq!(
        ledger
            .with_journal_index(|i| Ok(i.signing_delivery.reserved))
            .unwrap(),
        0
    );
    assert!(ledger.exact_authorization(&header.txid).unwrap().is_none());
}

#[test]
fn signing_delivery_requires_each_original_and_ignores_unknown_or_other_route_acks() {
    let (layout, mut ledger) = fixture();
    let (h, psbt, terms) = prepare(&mut ledger, 234);
    let e = ledger
        .start_signing_delivery(
            &h.txid,
            1,
            crate::store::signing_delivery::Action::Approval,
            100,
        )
        .unwrap();
    assert_eq!(
        ledger.signing_delivery_deadline(100).unwrap(),
        None,
        "a transport record is not consent"
    );
    let auth = authorization(&h, &psbt, &terms);
    ledger.f1_authorize_exact(&auth).unwrap();
    assert_eq!(
        ledger.signing_delivery_deadline(100).unwrap(),
        Some(e.expires)
    );
    let first = retained(&h, 234);
    let mut second = retained(&h, 235);
    second.author = first.author;
    let route = [40; 32];
    let originals = BTreeSet::from([first.logical_id, second.logical_id]);
    for (id, artifact) in [(41u8, &first), (42u8, &second)] {
        ledger
            .f2_commit_signed_with_artifact(
                &LatchRecord {
                    txid: h.txid,
                    outpoints: auth.outpoints.clone(),
                    state: LatchState::Signed,
                },
                None,
                &psbt,
                101,
                Some(OutboxRow {
                    event_id: &[id; 32],
                    event_json: b"own public data",
                    relay_list_hash: &route,
                    size_class: 4096,
                    created_at: 101,
                }),
                Some(artifact),
            )
            .unwrap();
    }
    let before = ledger
        .signing_outgoing(&h.txid, first.author, route, 7, &originals)
        .unwrap();
    assert_eq!(before.messages, 2);
    assert!(!before.handed_off);
    assert_eq!(
        (
            before.handed_off_messages,
            before.minimum_acknowledged_relays
        ),
        (0, 0)
    );
    ledger
        .commit_inbound(CommitBatch {
            acknowledged: &[([41; 32], 3), ([99; 32], 255)],
            ..Default::default()
        })
        .unwrap();
    assert!(
        !ledger
            .signing_outgoing(&h.txid, first.author, route, 7, &originals)
            .unwrap()
            .handed_off,
        "one fragment or an unknown ACK cannot stand in for the entire original set"
    );
    ledger
        .commit_inbound(CommitBatch {
            acknowledged: &[([42; 32], 1)],
            ..Default::default()
        })
        .unwrap();
    assert!(
        !ledger
            .signing_outgoing(&h.txid, first.author, route, 7, &originals)
            .unwrap()
            .handed_off
    );
    ledger
        .commit_inbound(CommitBatch {
            acknowledged: &[([42; 32], 4)],
            ..Default::default()
        })
        .unwrap();
    {
        assert_eq!(
            ledger
                .tally_event_acknowledgements([41; 32], route, 7)
                .unwrap(),
            2
        );
        assert_eq!(
            ledger
                .tally_event_acknowledgements([42; 32], route, 7)
                .unwrap(),
            2
        );
        assert_eq!(
            ledger
                .tally_event_acknowledgements([99; 32], route, 7)
                .unwrap(),
            0
        );
        assert_eq!(
            ledger
                .tally_event_acknowledgements([41; 32], [44; 32], 7)
                .unwrap(),
            0
        );
    }
    let sent = ledger
        .signing_outgoing(&h.txid, first.author, route, 7, &originals)
        .unwrap();
    assert!(sent.handed_off);
    assert_eq!(sent.digest, before.digest);
    assert_eq!(
        (sent.handed_off_messages, sent.minimum_acknowledged_relays),
        (2, 2)
    );
    assert!(ledger.contribution_delivery_pending_at(&h.txid).unwrap());
    ledger
        .record_signing_delivery(crate::store::signing_delivery::Record::Read {
            until: 162,
            txid: h.txid.to_byte_array(),
            generation: e.generation,
            at: 102,
            outbound: sent.digest,
            observation: 1,
            routes: 7,
        })
        .unwrap();
    ledger
        .record_signing_delivery(crate::store::signing_delivery::Record::Checked {
            txid: h.txid.to_byte_array(),
            generation: e.generation,
            at: 103,
            outbound: sent.digest,
            observation: 1,
            processed: 3,
        })
        .unwrap();
    assert_eq!(
        ledger.signing_delivery_deadline(103).unwrap(),
        None,
        "a remaining relay obligation alone must not hold execution after a checked quorum"
    );
    assert!(ledger.contribution_delivery_pending_at(&h.txid).unwrap());
    assert!(
        !ledger
            .signing_outgoing(&h.txid, first.author, [44; 32], 7, &originals)
            .unwrap()
            .handed_off
    );
    assert_eq!(
        ledger
            .tally_event_acknowledgements([42; 32], route, 7)
            .unwrap(),
        2,
        "the legacy any-ACK flag must not count as all relays"
    );
    // A late lower mask cannot erase acceptance, nor does deleting a fully
    // delivered outbox row lose the logical message's receipt.
    ledger
        .commit_inbound(CommitBatch {
            acknowledged: &[([41; 32], 1)],
            published: &[[41; 32], [42; 32]],
            ..Default::default()
        })
        .unwrap();
    assert!(
        ledger
            .signing_outgoing(&h.txid, first.author, route, 7, &originals)
            .unwrap()
            .handed_off
    );
    assert_eq!(
        ledger
            .tally_event_acknowledgements([42; 32], route, 7)
            .unwrap(),
        3
    );
    let mut missing = originals.clone();
    missing.insert([90; 32]);
    assert!(
        !ledger
            .signing_outgoing(&h.txid, first.author, route, 7, &missing)
            .unwrap()
            .handed_off,
        "a missing SQL projection cannot erase a saved original's delivery duty"
    );
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert!(
        ledger
            .signing_outgoing(&h.txid, first.author, route, 7, &originals)
            .unwrap()
            .handed_off
    );
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn signing_delivery_process_child() {
    use crate::store::signing_delivery::{Action, Record as D, Stop};
    let Ok(root) = std::env::var("MDK_DELIVERY_EPISODE_CHILD") else {
        return;
    };
    let cut: u8 = std::env::var("MDK_DELIVERY_EPISODE_CUT")
        .unwrap()
        .parse()
        .unwrap();
    let layout = StoreLayout::beside(std::path::Path::new(&root), "table");
    let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
    let (h, p, t) = preparation(240);
    let e = ledger
        .start_signing_delivery(&h.txid, 1, Action::Approval, 100)
        .unwrap();
    if cut == 1 {
        std::process::exit(81);
    }
    ledger
        .f1_authorize_exact(&authorization(&h, &p, &t))
        .unwrap();
    if cut == 2 {
        std::process::exit(81);
    }
    ledger
        .record_signing_delivery(D::Read {
            txid: h.txid.to_byte_array(),
            generation: e.generation,
            at: 101,
            until: (101 + 60).min(e.expires),
            outbound: [2; 32],
            observation: 1,
            routes: 7,
        })
        .unwrap();
    if cut == 3 {
        std::process::exit(81);
    }
    // A read's own limit (161) ends the read only; the window expires at 1000.
    ledger
        .record_signing_delivery(D::Stopped {
            txid: h.txid.to_byte_array(),
            generation: e.generation,
            at: 1000,
            reason: Stop::Expired,
        })
        .unwrap();
    std::process::exit(81);
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn signing_delivery_process_death_preserves_deadlines_and_only_real_f1() {
    use crate::store::signing_delivery::{Phase, Stop};
    for cut in 1..=4u8 {
        let (layout, mut ledger) = fixture();
        let (h, _, _) = prepare(&mut ledger, 240);
        let nonces = ledger.nonce_windows().unwrap();
        drop(ledger);
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "store::orderings::proposal_store_tests::signing_delivery_process_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(
                "MDK_DELIVERY_EPISODE_CHILD",
                layout.database.parent().unwrap(),
            )
            .env("MDK_DELIVERY_EPISODE_CUT", cut.to_string())
            .status()
            .unwrap();
        assert_eq!(result.code(), Some(81));
        let mut reopened = Ledger::open(&layout, &mut Random).unwrap();
        let e = reopened.signing_delivery_episode(&h.txid).unwrap().unwrap();
        assert_eq!((e.generation, e.started, e.expires), (1, 100, 1000));
        assert_eq!(
            reopened.exact_authorization(&h.txid).unwrap().is_some(),
            cut >= 2
        );
        assert_eq!(reopened.nonce_windows().unwrap(), nonces);
        match cut {
            1 | 2 => assert_eq!(e.phase, Phase::Sending),
            3 => assert!(matches!(
                e.phase,
                Phase::Reading {
                    observation: 1,
                    until: 161,
                    ..
                }
            )),
            4 => assert_eq!(e.phase, Phase::Stopped(Stop::Expired)),
            _ => unreachable!(),
        }
        reopened.checkpoint_journal_for_test().unwrap();
        drop(reopened);
        let again = Ledger::open(&layout, &mut Random).unwrap();
        assert_eq!(again.signing_delivery_episode(&h.txid).unwrap(), Some(e));
    }
}

#[test]
fn signing_delivery_payment_priority_excludes_activation_and_preserves_consent_and_deadlines() {
    use crate::store::signing_delivery::Action;
    let (layout, mut ledger) = fixture();
    let activation = ledger.activate_signing_delivery(100).unwrap();
    assert_eq!(
        ledger.signing_delivery_deadline(100).unwrap(),
        Some(activation.expires)
    );
    assert_eq!(ledger.payment_delivery_deadline(100).unwrap(), None);

    let (header, psbt, terms) = prepare(&mut ledger, 247);
    let episode = ledger
        .start_signing_delivery(&header.txid, 1, Action::Approval, 200)
        .unwrap();
    assert_eq!(
        ledger.payment_delivery_deadline(200).unwrap(),
        None,
        "neither app-open nor a transport record grants consent"
    );
    ledger
        .f1_authorize_exact(&authorization(&header, &psbt, &terms))
        .unwrap();
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut Random).unwrap();
    assert_eq!(
        ledger.signing_delivery_deadline(200).unwrap(),
        Some(activation.expires)
    );
    assert_eq!(
        ledger.payment_delivery_deadline(200).unwrap(),
        Some(episode.expires)
    );
    assert_eq!(
        ledger.payment_delivery_deadline(199).unwrap(),
        None,
        "an earlier clock cannot enable a later payment record"
    );
    assert_eq!(
        ledger
            .signing_delivery_deadline(activation.expires)
            .unwrap(),
        Some(episode.expires)
    );
    assert_eq!(
        ledger.payment_delivery_deadline(episode.expires).unwrap(),
        None
    );
    assert_eq!(
        ledger.signing_delivery_deadline(episode.expires).unwrap(),
        None
    );
    assert_eq!(
        ledger.signing_delivery_episode(&header.txid).unwrap(),
        Some(episode),
        "eligibility reads cannot renew or change an episode"
    );
}

#[test]
fn local_activation_renews_saved_intent_once_with_one_fixed_deadline_across_reopen() {
    use crate::store::signing_delivery::Action;
    let (layout, mut ledger) = fixture();
    let mut payments = Vec::new();
    for seed in [244u8, 245] {
        let (h, p, t) = prepare(&mut ledger, seed);
        ledger
            .start_signing_delivery(&h.txid, 1, Action::Approval, 100)
            .unwrap();
        let auth = authorization(&h, &p, &t);
        ledger.f1_authorize_exact(&auth).unwrap();
        payments.push((h.txid, auth));
    }
    ledger.expire_signing_delivery(1000).unwrap();
    let a = ledger.activate_signing_delivery(2000).unwrap();
    let first = ledger
        .progress_delivery_activation(None, 2001, false)
        .unwrap()
        .unwrap();
    let renewed = ledger
        .signing_delivery_episode(&Txid::from_byte_array(first))
        .unwrap()
        .unwrap();
    assert!(renewed.generation > a.through);
    assert_eq!((renewed.started, renewed.expires), (2000, 2900));
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
    // A lost in-memory cursor must not renew the already handled payment again.
    let second = ledger
        .progress_delivery_activation(None, 2005, false)
        .unwrap()
        .unwrap();
    assert_ne!(first, second);
    assert_eq!(
        ledger
            .signing_delivery_episode(&Txid::from_byte_array(first))
            .unwrap(),
        Some(renewed)
    );
    let next = ledger
        .signing_delivery_episode(&Txid::from_byte_array(second))
        .unwrap()
        .unwrap();
    assert_eq!((next.started, next.expires), (2000, 2900));
    ledger
        .progress_delivery_activation(Some(second), 2006, true)
        .unwrap();
    assert!(
        ledger
            .signing_delivery_activation()
            .unwrap()
            .unwrap()
            .closed
    );
    for (txid, auth) in payments {
        assert_eq!(ledger.exact_authorization(&txid).unwrap(), Some(auth));
    }
    ledger.checkpoint_journal_for_test().unwrap();
}

#[test]
fn activation_never_renews_an_orphan_or_manufactures_consent() {
    use crate::store::signing_delivery::Action;
    let (_, mut ledger) = fixture();
    let (h, _, _) = prepare(&mut ledger, 246);
    let orphan = ledger
        .start_signing_delivery(&h.txid, 1, Action::Approval, 100)
        .unwrap();
    ledger.activate_signing_delivery(200).unwrap();
    ledger
        .progress_delivery_activation(None, 201, true)
        .unwrap();
    assert_eq!(
        ledger.signing_delivery_episode(&h.txid).unwrap(),
        Some(orphan)
    );
    assert!(ledger.exact_authorization(&h.txid).unwrap().is_none());
    assert!(
        ledger
            .signing_delivery_activation()
            .unwrap()
            .unwrap()
            .closed
    );
}

// P29: a wall clock that steps back must not end, extend or refuse delivery work.
#[test]
fn a_backward_clock_step_pauses_delivery_without_ending_or_refusing_it() {
    use crate::store::signing_delivery::Action;
    let (_, mut ledger) = fixture();
    let (h, p, t) = prepare(&mut ledger, 247);
    ledger.activate_signing_delivery(1000).unwrap();
    let e = ledger
        .start_signing_delivery(&h.txid, 1, Action::Approval, 1000)
        .unwrap();
    ledger
        .f1_authorize_exact(&authorization(&h, &p, &t))
        .unwrap();
    // One second back: the window pauses. It is neither expired nor extended.
    ledger.expire_signing_delivery(999).unwrap();
    assert_eq!(ledger.signing_delivery_episode(&h.txid).unwrap(), Some(e));
    assert!(!ledger.signing_delivery_work_pending(&h.txid, 999).unwrap());
    assert!(ledger.signing_delivery_work_pending(&h.txid, 1001).unwrap());
    // Ten minutes back: explicit local actions still succeed, and each new
    // window is measured from the current clock.
    let a = ledger.activate_signing_delivery(400).unwrap();
    assert_eq!((a.started, a.expires), (400, 1300));
    let resumed = ledger
        .start_signing_delivery(&h.txid, 1, Action::Resume, 400)
        .unwrap();
    assert_eq!((resumed.started, resumed.expires), (400, 1300));
    ledger.expire_signing_delivery(1300).unwrap();
    assert!(!ledger
        .signing_delivery_episode(&h.txid)
        .unwrap()
        .unwrap()
        .running());
}

// P31: a read that runs out of time ends that read, not the delivery window.
#[test]
fn a_timed_out_read_keeps_the_window_and_releases_the_reader() {
    use crate::store::signing_delivery::{Action, Record};
    let (_, mut ledger) = fixture();
    let (a, pa, ta) = prepare(&mut ledger, 249);
    let (b, _, _) = prepare(&mut ledger, 250);
    let ea = ledger
        .start_signing_delivery(&a.txid, 1, Action::Approval, 100)
        .unwrap();
    ledger
        .f1_authorize_exact(&authorization(&a, &pa, &ta))
        .unwrap();
    ledger
        .start_signing_delivery(&b.txid, 1, Action::Approval, 100)
        .unwrap();
    let observation = ledger.next_signing_observation().unwrap();
    ledger
        .record_signing_delivery(Record::Read {
            until: 161,
            txid: a.txid.to_byte_array(),
            generation: ea.generation,
            at: 101,
            outbound: [2; 32],
            observation,
            routes: 7,
        })
        .unwrap();
    assert!(
        ledger.signing_delivery_other_read(&b.txid, 130).unwrap(),
        "a running read holds the single reader"
    );
    // The read's sixty seconds pass without a relay majority.
    ledger.expire_signing_delivery(170).unwrap();
    let after = ledger.signing_delivery_episode(&a.txid).unwrap().unwrap();
    assert!(
        after.running() && after.expires == 1000,
        "the window outlives its read"
    );
    assert!(
        !ledger.signing_delivery_other_read(&b.txid, 170).unwrap(),
        "a timed-out read releases the reader"
    );
    assert!(
        !ledger.signing_delivery_work_pending(&a.txid, 170).unwrap(),
        "nothing retries the same read by itself"
    );
    ledger.expire_signing_delivery(1000).unwrap();
    assert!(!ledger
        .signing_delivery_episode(&a.txid)
        .unwrap()
        .unwrap()
        .running());
}

#[test]
fn activation_waits_for_capacity_without_faulting_saved_approvals_or_extending_time() {
    use crate::store::signing_delivery::{Action, Record, Stop};
    let (layout, mut ledger) = fixture();
    let mut payments = Vec::new();
    for seed in 150..183 {
        let (h, p, t) = prepare(&mut ledger, seed);
        let at = if seed == 182 { 1000 } else { 100 };
        ledger
            .start_signing_delivery(&h.txid, 1, Action::Approval, at)
            .unwrap();
        let auth = authorization(&h, &p, &t);
        ledger.f1_authorize_exact(&auth).unwrap();
        payments.push((h.txid, auth));
    }
    ledger.expire_signing_delivery(1900).unwrap();
    ledger.activate_signing_delivery(2000).unwrap();
    let mut after = None;
    for _ in 0..32 {
        after = ledger
            .progress_delivery_activation(after, 2001, false)
            .unwrap();
    }
    let before = ledger.signing_delivery_activation().unwrap().unwrap();
    assert_eq!(
        ledger
            .progress_delivery_activation(after, 2002, false)
            .unwrap(),
        after
    );
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
    // Recovery may lose its cursor. Saturation still does not corrupt the journal.
    let cursor = ledger
        .progress_delivery_activation(None, 2003, false)
        .unwrap();
    assert!(
        !ledger
            .signing_delivery_activation()
            .unwrap()
            .unwrap()
            .closed
    );
    let freed = ledger
        .with_journal_index(|i| {
            let id = *i.signing_delivery.awaiting.iter().next().unwrap();
            Ok((id, i.signing_delivery.episodes[&id].generation))
        })
        .unwrap();
    ledger
        .record_signing_delivery(Record::Stopped {
            txid: freed.0,
            generation: freed.1,
            at: 2004,
            reason: Stop::Unavailable,
        })
        .unwrap();
    let renewed = ledger
        .progress_delivery_activation(cursor, 2005, false)
        .unwrap()
        .unwrap();
    let episode = ledger
        .signing_delivery_episode(&Txid::from_byte_array(renewed))
        .unwrap()
        .unwrap();
    assert_eq!(episode.expires, before.expires);
    for (txid, auth) in payments {
        assert_eq!(ledger.exact_authorization(&txid).unwrap(), Some(auth));
    }
    ledger.checkpoint_journal_for_test().unwrap();
}

#[test]
fn settlement_changes_history_before_cleanup_and_paging() {
    for hidden in [false, true] {
        let (layout, mut ledger) = fixture();
        let mut ids = Vec::new();
        for seed in 1..=3 {
            let (header, psbt, _) = prepare(&mut ledger, seed);
            ledger
                .update_motion_index(&index(&header, &psbt, true))
                .unwrap();
            if hidden {
                ledger.hide_proposal(&header.txid).unwrap();
            }
            ids.push(header.txid);
        }
        let req = MotionPageRequest {
            limit: 1,
            filter: if hidden {
                MotionFilter::Dismissed
            } else {
                MotionFilter::DisplayActive
            },
            ..Default::default()
        };
        let initial = ledger.proposal_collection_revision().unwrap();
        assert_eq!(
            ledger.motion_window_at(&req, false).unwrap().items[0].txid,
            ids[0]
        );
        assert_eq!(ledger.proposal_collection_revision().unwrap(), initial);
        let filtered_revision = ledger.proposal_window_revision(hidden).unwrap();
        let other_revision = ledger.proposal_window_revision(!hidden).unwrap();
        for index in [0, 2] {
            assert!(ledger
                .settle_payment(&ids[index], ids[index], 0, 150)
                .unwrap());
        }
        let settled = ledger.proposal_collection_revision().unwrap();
        assert_eq!(settled, initial + 2);
        assert_eq!(
            ledger.proposal_window_revision(hidden).unwrap(),
            filtered_revision + 2
        );
        assert_eq!(
            ledger.proposal_window_revision(!hidden).unwrap(),
            other_revision
        );
        for before in [false, true] {
            let w = ledger.motion_window_at(&req, before).unwrap();
            assert_eq!(w.items.len(), 1);
            assert_eq!(w.items[0].txid, ids[1]);
            assert!(!w.has_previous && !w.has_next);
        }
        assert_eq!(
            ledger.display_proposal_counts_at(0).unwrap().active,
            u64::from(!hidden)
        );
        ledger.clean_settled(ids[0].to_byte_array()).unwrap();
        assert_eq!(ledger.proposal_collection_revision().unwrap(), settled);
        drop(ledger);
        let reopened = Ledger::open(&layout, &mut Random).unwrap();
        assert_eq!(
            reopened.motion_window_at(&req, false).unwrap().items[0].txid,
            ids[1]
        );
    }
}

#[test]
fn signing_evidence_tracks_each_exact_payment_through_settlement_and_reopen() {
    let (layout, mut ledger) = fixture();
    let (header, psbt, terms) = prepare(&mut ledger, 96);
    let auth = authorization(&header, &psbt, &terms);
    let record = LatchRecord {
        txid: header.txid,
        outpoints: auth.outpoints.clone(),
        state: LatchState::Signing,
    };
    ledger.update_motion_index(&index(&header, &psbt, true)).unwrap();
    assert!(ledger.f2_commit_signed(&record, None, &psbt, 100, None).is_err());
    ledger.f1_authorize_exact(&auth).unwrap();
    let wrong = LatchRecord {outpoints: vec![OutPoint::null()], ..record.clone()};
    assert!(matches!(ledger.f2_commit_signed(&wrong, None, &psbt, 101, None), Err(LedgerError::LatchRefused)));
    ledger.f2_commit_signed(&record, None, &psbt, 102, None).unwrap();
    assert!(ledger.latch().unwrap().authorization(&header.txid, &auth.outpoints[0]).is_some());
    assert!(ledger.settle_payment(&header.txid, header.txid, 0, 150).unwrap());
    assert_eq!(
        ledger.f2_commit_signed(&record, None, &psbt, 151, None),
        Err(LedgerError::ProposalClosed)
    );
    assert!(ledger
        .latch()
        .unwrap()
        .authorization(&header.txid, &auth.outpoints[0])
        .is_none());
    assert!(ledger.is_settled(&header.txid).unwrap());
    assert!(ledger
        .with_journal_index(|j| Ok(!j.authorizations.contains_key(&header.txid)))
        .unwrap());
    ledger.clean_settled(header.txid.to_byte_array()).unwrap();
    drop(ledger);
    let reopened = Ledger::open(&layout, &mut Random).unwrap();
    assert!(reopened.is_settled(&header.txid).unwrap());
    assert!(reopened.latch().unwrap().authorization(&header.txid, &auth.outpoints[0]).is_none());
}

#[test]
fn unused_sql_latch_cannot_authorize_a_signature_commit() {
    let (_, mut ledger) = fixture();
    let (header, psbt, terms) = prepare(&mut ledger, 97);
    let auth = authorization(&header, &psbt, &terms);
    let db = ledger.connection();
    let exists: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='latch')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!exists);
    db.execute_batch("CREATE TABLE latch(outpoint BLOB, txid BLOB, state TEXT)")
        .unwrap();
    for coin in &auth.outpoints {
        db.execute(
            "INSERT INTO latch VALUES(?1,?2,'signed')",
            rusqlite::params![
                encode_outpoint(coin).as_slice(),
                header.txid.to_byte_array().as_slice()
            ],
        )
        .unwrap();
    }
    let record = LatchRecord {
        txid: header.txid,
        outpoints: auth.outpoints,
        state: LatchState::Signing,
    };
    let before = ledger.log_length().unwrap();
    assert_eq!(
        ledger.f2_commit_signed(&record, None, &psbt, 101, None),
        Err(LedgerError::LatchRefused)
    );
    assert_eq!(ledger.log_length().unwrap(), before);
    assert!(ledger.owed().unwrap().is_empty());
}
