use super::*;
use crate::store::{
    orderings::LedgerError,
    signing_blobs::{Blobs, Kind},
};
use crate::table::{fixed_signing, nonce_windows};

#[cfg(any(test, feature = "test-support"))]
#[test]
fn public_settlement_survives_process_death_and_reacquires_only_public_repair_capacity() {
    use crate::crypto::stream::{Plane, StreamKey};
    use crate::store::orderings::Ledger;
    use crate::table::{cut::Cut, fixed_completion, member::OsEntropy};
    for cut in [Cut::FixedPublicSqlSettled, Cut::FixedPublicWorkSettled] {
        let (mut rig, checked, layout, mut ledger, _) =
            durable_rig_with_authority(Scheme::Frost, "settle-crash", false);
        let txid = checked.manifest.proposal.txid().unwrap();
        let root = layout.database.parent().unwrap();
        let shares = [
            checked
                .verify_approval(approve(&mut rig, &checked, 2), 2)
                .unwrap(),
            checked
                .verify_approval(approve(&mut rig, &checked, 3), 3)
                .unwrap(),
        ];
        let final_tx = checked.complete(&shares).unwrap().unwrap();
        let windows = ledger.nonce_windows().unwrap();
        ledger.fixed_save_completion(&final_tx, 1).unwrap();
        let stream = StreamKey::derive(Plane::Table, &[45; 32], &checked.profile.wallet).unwrap();
        let signer = SealKey(rig.owners[1]);
        let publisher = SealKey(scalar(501));
        fixed_completion::queue(
            &mut ledger,
            &rig.context,
            &txid,
            &stream,
            &signer,
            &publisher,
            &[3; 32],
            1000,
            &mut FixedEntropy(74),
        )
        .unwrap();
        let payment = ledger.fixed_payment(&txid).unwrap().unwrap();
        let witness = ledger
            .fixed_read(payment.completion.as_ref().unwrap())
            .unwrap();
        let original = ledger
            .fixed_read(payment.publication.as_ref().unwrap())
            .unwrap();
        std::fs::write(
            root.join("capacity-root"),
            checked.manifest.encode().unwrap(),
        )
        .unwrap();
        drop(ledger);
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","motion::signing_context::tests::capacity_tests::fixed_capacity_allocation_crash_child","--nocapture"])
            .env("MDK_FIXED_CAPACITY_HOME",root).env("MDK_FIXED_CAPACITY_CUT",cut.name())
            .env("MDK_FIXED_PUBLIC_SETTLE","1").output().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{}: {}",
            cut.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        ledger.fixed_retire_private_work(&txid).unwrap();
        assert_eq!(
            ledger.fixed_payment(&txid).unwrap().unwrap().remaining,
            crate::store::fixed_capacity::FRAME
        );
        assert_eq!(
            ledger.fixed_test_journal().admission.local_actions[&payment.owner].active_bytes,
            0
        );
        let before = ledger.fixed_test_journal().fixed_acts;
        ledger.fixed_retire_private_work(&txid).unwrap();
        assert_eq!(ledger.fixed_test_journal().fixed_acts, before);
        // Repeated whole-database rollback can repair the same public result.
        // It must not recreate consent or reuse the settled credit generation.
        for generation in 2..=3u64 {
            drop(ledger);
            std::fs::copy(
                layout.database.with_extension("before-motion.db"),
                &layout.database,
            )
            .unwrap();
            ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            assert!(ledger.motion(&txid).unwrap().is_none());
            ledger.musig2_chain_checked(txid, true);
            fixed_completion::queue(
                &mut ledger,
                &rig.context,
                &txid,
                &stream,
                &signer,
                &publisher,
                &[3; 32],
                1000 + generation,
                &mut FixedEntropy(74 + generation as u8),
            )
            .unwrap();
            assert_eq!(
                ledger.fixed_test_journal().admission.local_actions[&payment.owner].generation,
                generation
            );
            ledger.fixed_retire_private_work(&txid).unwrap();
            assert_eq!(
                ledger.fixed_test_journal().admission.local_actions[&payment.owner].active_bytes,
                0
            );
            let payment = ledger.fixed_payment(&txid).unwrap().unwrap();
            assert_eq!(
                ledger
                    .fixed_read(payment.completion.as_ref().unwrap())
                    .unwrap(),
                witness
            );
            assert_eq!(
                ledger
                    .fixed_read(payment.publication.as_ref().unwrap())
                    .unwrap(),
                original
            );
            assert!(ledger.fixed_completion_delivery_projected(&txid).unwrap());
            assert!(ledger.exact_authorization(&txid).unwrap().is_none());
            assert_eq!(ledger.nonce_windows().unwrap(), windows);
            ledger.checkpoint_journal_for_test().unwrap();
        }
    }
}

#[test]
fn separate_approved_payments_keep_their_own_fixed_capacity_under_pressure() {
    use crate::store::{
        latch::LatchState,
        proposals::{ExactAuthorization, OriginTerms},
    };
    let (mut first, checked, _, mut ledger, marker) = durable_rig(Scheme::Frost, "two-payments");
    let first_txid = checked.manifest.proposal.txid().unwrap();
    ledger
        .fixed_prepare_signing_payment(first_txid, checked.profile(), checked.baseline(), 1)
        .unwrap();
    // A separate coin and proposer: neither payment reuses the other's nonce
    // context, even for the remote members represented by this fixture.
    let mut second = fixture(Scheme::Frost, 5, 3, 4, 1);
    let KeyPathPolicy::Frost(policy) = &second.context.backend else {
        unreachable!()
    };
    let (mut coins, mut psbt) =
        payment(1, |i| policy.script_pubkey(Keychain::External, i).unwrap());
    coins.0[0].outpoint.txid = Txid::from_byte_array([91; 32]);
    psbt.unsigned_tx.input[0].previous_output = coins.0[0].outpoint;
    let txid = psbt.unsigned_tx.compute_txid();
    let held = crate::motion::frost::hold(policy, &coins, &psbt.serialize(), &txid).unwrap();
    second.context = Context::for_policy(
        second.context.profile.clone(),
        crate::Network::Regtest,
        KeyPathPolicy::Frost(policy.clone()),
        &held,
    )
    .unwrap();
    second.proposal.psbt = held.psbt.serialize();
    let index = second
        .offers
        .iter()
        .position(|o| o.descriptor.scope.owner == second.context.profile.owners[1])
        .unwrap();
    let d = &second.offers[index].descriptor;
    let d = nonce_windows::open(&mut ledger, &marker, d.scope.clone(), d.salt, d.count).unwrap();
    second.offers[index] = factory(&second, 1).offer(d).unwrap();
    let next = propose(&second);
    let identity =
        crate::table::proposal_lifecycle::payment_identity(next.profile.configuration, txid);
    ledger
        .prepare_motion_with_origin(
            &crate::motion::header::Header {
                txid,
                proposer_slot: 4,
                memo: String::new(),
                replaces: None,
            },
            &second.proposal.psbt,
            &OriginTerms {
                proof: vec![2; 166],
                terms_id: identity,
                header_digest: identity,
            },
        )
        .unwrap();
    ledger
        .fixed_prepare_signing_payment(txid, next.profile(), next.baseline(), 1)
        .unwrap();
    ledger
        .f1_authorize_exact(&ExactAuthorization {
            txid,
            outpoints: vec![coins.0[0].outpoint],
            baseline_commitment: next.baseline(),
            review_commitment: next.review_commitment(),
            terms_id: Some(identity),
            incarnation: 1,
            recovered: false,
            state: LatchState::Signing,
        })
        .unwrap();
    let second_capacity = ledger.fixed_capacity(&txid).unwrap().unwrap();
    let windows = ledger.nonce_windows().unwrap();
    ledger
        .connection()
        .execute_batch("CREATE TABLE two_payment_pressure(body BLOB NOT NULL) STRICT")
        .unwrap();
    let used = ledger
        .measured_resource_usage(5)
        .unwrap()
        .accounted
        .sql
        .total;
    ledger
        .connection()
        .execute(
            "INSERT INTO two_payment_pressure VALUES(zeroblob(?1))",
            [56 * 1024 * 1024 - used - 4096],
        )
        .unwrap();
    assert_eq!(
        ledger.preflight_optional_sql(8192),
        Err(LedgerError::Capacity)
    );
    ledger.fixed_test_fill_journal_capacity();
    ledger.musig2_chain_checked(first_txid, true);
    let a = fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &own_groups(&checked, 1),
        b"first original",
        &factory(&first, 1),
    )
    .unwrap();
    assert_eq!(ledger.fixed_capacity(&txid).unwrap(), Some(second_capacity));
    for (id, window) in windows
        .windows
        .iter()
        .filter(|(_, w)| w.descriptor.scope.proposer == 4)
    {
        assert_eq!(ledger.nonce_windows().unwrap().windows[id], *window);
    }
    ledger.musig2_chain_checked(txid, true);
    let b = fixed_signing::approve(
        &mut ledger,
        &marker,
        &next,
        1,
        &own_groups(&next, 1),
        b"second original",
        &factory(&second, 1),
    )
    .unwrap();
    assert_ne!(a.manifest.execution, b.manifest.execution);
    for (rig, root, act) in [(&mut first, &checked, a), (&mut second, &next, b)] {
        let own =
            Approval::decode(&ledger.fixed_read(act.result.as_ref().unwrap()).unwrap()).unwrap();
        let peer = approve(rig, root, 2);
        let approvals = [
            root.verify_approval(own, 1).unwrap(),
            root.verify_approval(peer, 2).unwrap(),
        ];
        verify_final(&rig.context, &root.aggregate(&approvals).unwrap().unwrap());
        let witness = root.complete(&approvals).unwrap().unwrap();
        assert!(ledger
            .fixed_save_completion(&witness, 1)
            .unwrap()
            .completion
            .is_some());
        let consent = ledger
            .exact_authorization(&root.manifest.proposal.txid().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(consent.review_commitment, root.review_commitment());
        assert_eq!(consent.incarnation, 1);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn fixed_capacity_allocation_crash_child() {
    let Ok(home) = std::env::var("MDK_FIXED_CAPACITY_HOME") else {
        return;
    };
    let root = std::path::Path::new(&home);
    let rig = fixture(Scheme::Frost, 5, 3, 0, 1);
    let checked = rig
        .context
        .check(
            Manifest::decode(&std::fs::read(root.join("capacity-root")).unwrap()).unwrap(),
            0,
        )
        .unwrap();
    let mut ledger = crate::store::orderings::Ledger::open(
        &crate::table::seams::StoreLayout::beside(root, "member"),
        &mut crate::table::member::OsEntropy,
    )
    .unwrap();
    std::env::set_var(
        crate::table::cut::Cut::VARIABLE,
        std::env::var("MDK_FIXED_CAPACITY_CUT").unwrap(),
    );
    if std::env::var_os("MDK_FIXED_PUBLIC_SETTLE").is_some() {
        ledger
            .fixed_retire_private_work(&checked.manifest.proposal.txid().unwrap())
            .unwrap();
    } else if std::env::var_os("MDK_FIXED_CAPACITY_DISCARD").is_some() {
        ledger
            .discard_private_preparation(&checked.manifest.proposal.txid().unwrap(), 1)
            .unwrap();
    } else if std::env::var_os("MDK_FIXED_CAPACITY_ROOT").is_some() {
        let originals: Vec<Vec<u8>> =
            serde_json::from_slice(&std::fs::read(root.join("capacity-originals")).unwrap())
                .unwrap();
        ledger
            .fixed_register_child_manifest(&checked, &originals)
            .unwrap();
    } else {
        ledger
            .fixed_prepare_signing_payment(
                checked.manifest.proposal.txid().unwrap(),
                checked.profile(),
                checked.baseline(),
                1,
            )
            .unwrap();
    }
    panic!("allocation cut was not reached");
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn interrupted_fixed_discard_returns_capacity_once_and_cold_open_removes_unused_files() {
    use crate::store::{orderings::Ledger, proposals::OriginTerms};
    use crate::table::{cut::Cut, member::OsEntropy};
    for cut in [Cut::FixedDiscardJournal, Cut::FixedDiscardProjection] {
        let (rig, checked, layout, mut ledger, _) =
            durable_rig_with_authority(Scheme::Frost, "discard-crash", false);
        let txid = checked.manifest.proposal.txid().unwrap();
        let root = layout.database.parent().unwrap();
        let windows = ledger.nonce_windows().unwrap();
        let capacity = ledger
            .fixed_prepare_signing_payment(txid, checked.profile(), checked.baseline(), 1)
            .unwrap();
        let payment = ledger.fixed_payment(&txid).unwrap().unwrap();
        let owners = (0..capacity.members)
            .map(|s| capacity.owner(s))
            .chain([payment.owner])
            .collect::<Vec<_>>();
        let usage = ledger.measured_resource_usage(5).unwrap();
        std::fs::write(
            root.join("capacity-root"),
            checked.manifest.encode().unwrap(),
        )
        .unwrap();
        drop(ledger);
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","motion::signing_context::tests::capacity_tests::fixed_capacity_allocation_crash_child","--nocapture"])
            .env("MDK_FIXED_CAPACITY_HOME",root).env("MDK_FIXED_CAPACITY_CUT",cut.name())
            .env("MDK_FIXED_CAPACITY_DISCARD","1").output().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{}: {}",
            cut.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert!(ledger.fixed_payment(&txid).unwrap().is_none());
        assert!(ledger.fixed_capacity(&txid).unwrap().is_none());
        assert!(ledger.exact_authorization(&txid).unwrap().is_none());
        assert!(ledger.motion(&txid).unwrap().is_none());
        assert_eq!(ledger.nonce_windows().unwrap(), windows);
        assert_eq!(
            ledger.fixed_test_journal().admission.local_actions[&payment.owner].active_bytes,
            0
        );
        let allocated = Blobs::open(&layout.signing, ledger.history_identity(), false)
            .unwrap()
            .measured_usage_by_execution()
            .unwrap();
        assert!(owners.iter().all(|id| !allocated.contains_key(id)));
        let after = ledger.measured_resource_usage(5).unwrap();
        assert!(after.accounted.sql.total < usage.accounted.sql.total);
        assert!(after.accounted.blob_bytes.total < usage.accounted.blob_bytes.total);
        assert!(after.measured_journal_bytes < usage.measured_journal_bytes);
        let state = ledger.fixed_test_journal().fixed_acts;
        ledger.discard_private_preparation(&txid, 1).unwrap();
        assert_eq!(ledger.fixed_test_journal().fixed_acts, state);
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert!(ledger.motion(&txid).unwrap().is_none());
        // Recreating this never-signed transaction is a new local draft;
        // its new generation owns fresh credits, not an old partial refund.
        let identity =
            crate::table::proposal_lifecycle::payment_identity(checked.profile.configuration, txid);
        ledger
            .prepare_motion_with_origin(
                &crate::motion::header::Header {
                    txid,
                    proposer_slot: 0,
                    memo: String::new(),
                    replaces: None,
                },
                &rig.proposal.psbt,
                &OriginTerms {
                    proof: vec![2; 166],
                    terms_id: identity,
                    header_digest: identity,
                },
            )
            .unwrap();
        assert_eq!(
            ledger
                .proposal_lifecycle(&txid)
                .unwrap()
                .unwrap()
                .incarnation,
            2
        );
        ledger
            .fixed_prepare_signing_payment(txid, checked.profile(), checked.baseline(), 1)
            .unwrap();
        assert_eq!(
            ledger.fixed_test_journal().admission.local_actions[&payment.owner].generation,
            2
        );
        assert!(ledger.exact_authorization(&txid).unwrap().is_none());
        assert_eq!(ledger.nonce_windows().unwrap(), windows);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn interrupted_fixed_session_recording_keeps_exact_originals_and_existing_consent() {
    use crate::crypto::stream::{Plane, StreamKey};
    use crate::envelope::{build, payload::Payload};
    use crate::store::orderings::Ledger;
    use crate::table::{cut::Cut, member::OsEntropy};
    for cut in [
        Cut::FixedSessionManifestSlotSynced,
        Cut::FixedSessionEvidenceSlotSynced,
        Cut::FixedSessionManifestInstalled,
        Cut::FixedSessionEvidenceInstalled,
        Cut::FixedSessionRootSaved,
    ] {
        let (rig, checked, layout, mut ledger, _) = durable_rig(Scheme::Frost, "root-crash");
        let root = layout.database.parent().unwrap();
        let txid = checked.manifest.proposal.txid().unwrap();
        ledger
            .fixed_prepare_signing_payment(txid, checked.profile(), checked.baseline(), 1)
            .unwrap();
        let authority = ledger.exact_authorization(&txid).unwrap();
        let windows = ledger.nonce_windows().unwrap();
        let body = checked.manifest.encode().unwrap();
        let stream = StreamKey::derive(Plane::Table, &[45; 32], &checked.profile.wallet).unwrap();
        let originals = crate::motion::sign_protocol::Fragment::split(0, &body)
            .unwrap()
            .into_iter()
            .map(|fragment| {
                build::build_seal(
                    &stream,
                    &SealKey(rig.owners[0]),
                    &Payload::FixedSigning {
                        wallet_id: checked.profile.wallet,
                        unsigned_txid: txid,
                        body: fragment.encode().unwrap(),
                    },
                    &checked.profile.wallet,
                    1000,
                    &mut FixedEntropy(56),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        std::fs::write(root.join("capacity-root"), &body).unwrap();
        std::fs::write(
            root.join("capacity-originals"),
            serde_json::to_vec(&originals).unwrap(),
        )
        .unwrap();
        drop(ledger);
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","motion::signing_context::tests::capacity_tests::fixed_capacity_allocation_crash_child","--nocapture"])
            .env("MDK_FIXED_CAPACITY_HOME",root).env("MDK_FIXED_CAPACITY_CUT",cut.name())
            .env("MDK_FIXED_CAPACITY_ROOT","1").output().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{}: {}",
            cut.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        ledger
            .fixed_register_child_manifest(&checked, &originals)
            .unwrap();
        assert_eq!(ledger.exact_authorization(&txid).unwrap(), authority);
        assert_eq!(ledger.nonce_windows().unwrap(), windows);
        assert_eq!(
            ledger.fixed_session_manifest(&txid, 0).unwrap(),
            Some(body.clone())
        );
        let root = ledger.fixed_capacity(&txid).unwrap().unwrap().roots[&0].clone();
        assert_eq!(
            crate::table::fixed_proposing::decode_originals(
                &ledger.fixed_read(&root.evidence).unwrap()
            )
            .unwrap(),
            originals
        );
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert_eq!(ledger.fixed_session_manifest(&txid, 0).unwrap(), Some(body));
        assert_eq!(ledger.exact_authorization(&txid).unwrap(), authority);
        assert_eq!(ledger.nonce_windows().unwrap(), windows);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn interrupted_fixed_capacity_allocation_resumes_without_inventing_approval() {
    use crate::store::{latch::LatchState, orderings::Ledger, proposals::ExactAuthorization};
    use crate::table::{cut::Cut, member::OsEntropy};
    for (cut, hit) in [
        (Cut::FixedCapacityReserved, 1),
        (Cut::FixedCapacityChildAllocated, 1),
        (Cut::FixedCapacityChildAllocated, 3),
    ] {
        let (rig, checked, layout, ledger, marker) =
            durable_rig_with_authority(Scheme::Frost, "capacity-crash", false);
        let root = layout.database.parent().unwrap();
        let txid = checked.manifest.proposal.txid().unwrap();
        let windows = ledger.nonce_windows().unwrap();
        std::fs::write(
            root.join("capacity-root"),
            checked.manifest.encode().unwrap(),
        )
        .unwrap();
        drop(ledger);
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","motion::signing_context::tests::capacity_tests::fixed_capacity_allocation_crash_child","--nocapture"])
            .env("MDK_FIXED_CAPACITY_HOME",root).env("MDK_FIXED_CAPACITY_CUT",cut.name())
            .env("BITCOIN_MDK_ROUNDTABLE_CUT_HIT",hit.to_string()).output().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{} hit {}: {}",
            cut.name(),
            hit,
            String::from_utf8_lossy(&output.stderr)
        );
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert!(ledger.exact_authorization(&txid).unwrap().is_none());
        assert_eq!(ledger.nonce_windows().unwrap(), windows);
        let before = ledger.fixed_capacity(&txid).unwrap().unwrap();
        assert!(before.assigned.is_empty());
        let reserved = ledger.measured_resource_usage(5).unwrap();
        assert!(
            reserved.accounted.blob_bytes.total > reserved.measured_blob_bytes,
            "unfinished slots must still occupy the resource budget"
        );
        let after = ledger
            .fixed_prepare_signing_payment(txid, checked.profile(), checked.baseline(), 1)
            .unwrap();
        assert_eq!(after, before);
        assert!(ledger.exact_authorization(&txid).unwrap().is_none());
        assert_eq!(ledger.nonce_windows().unwrap(), windows);
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert_eq!(ledger.fixed_capacity(&txid).unwrap(), Some(before));
        let psbt = Psbt::deserialize(&rig.proposal.psbt).unwrap();
        ledger
            .f1_authorize_exact(&ExactAuthorization {
                txid,
                outpoints: psbt
                    .unsigned_tx
                    .input
                    .iter()
                    .map(|i| i.previous_output)
                    .collect(),
                baseline_commitment: checked.baseline(),
                review_commitment: checked.review_commitment(),
                terms_id: Some(crate::table::proposal_lifecycle::payment_identity(
                    checked.profile.configuration,
                    txid,
                )),
                incarnation: 1,
                recovered: false,
                state: LatchState::Signing,
            })
            .unwrap();
        ledger.musig2_chain_checked(txid, true);
        let act = fixed_signing::approve(
            &mut ledger,
            &marker,
            &checked,
            1,
            &own_groups(&checked, 1),
            b"original",
            &factory(&rig, 1),
        )
        .unwrap();
        assert!(act.result.is_some());
    }
}

#[test]
fn a_later_fixed_session_spends_its_payment_promise_under_resource_pressure() {
    let (first, checked, layout, mut ledger, marker) = durable_rig(Scheme::Frost, "child-capacity");
    let txid = checked.manifest.proposal.txid().unwrap();
    let initial = ledger.exact_authorization(&txid).unwrap().unwrap();
    let first_act = fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &own_groups(&checked, 1),
        b"first original",
        &factory(&first, 1),
    )
    .unwrap();
    assert!(first_act.result.is_some());
    // An independently authored session for the identical payment arrives
    // later. Its plan ID was not known when the payment allowance was reserved.
    let mut later = fixture(Scheme::Frost, 5, 3, 4, 1);
    let index = later
        .offers
        .iter()
        .position(|o| o.descriptor.scope.owner == later.context.profile.owners[1])
        .unwrap();
    let old = &later.offers[index].descriptor;
    let d =
        nonce_windows::open(&mut ledger, &marker, old.scope.clone(), old.salt, old.count).unwrap();
    later.offers[index] = factory(&later, 1).offer(d).unwrap();
    let next = propose(&later);
    assert_eq!(next.manifest.proposal.txid().unwrap(), txid);
    assert_eq!(checked.review_commitment(), next.review_commitment());
    let capacity = ledger.fixed_capacity(&txid).unwrap().unwrap();
    assert_eq!(capacity.assigned.len(), 1);
    assert!(!capacity.assigned.contains_key(&4));

    // Exhaust *optional* SQL headroom, retaining the already-promised room.
    ledger
        .connection()
        .execute_batch("CREATE TABLE capacity_pressure(body BLOB NOT NULL) STRICT")
        .unwrap();
    let used = ledger
        .measured_resource_usage(5)
        .unwrap()
        .accounted
        .sql
        .total;
    let fill = 56 * 1024 * 1024 - used - 4096;
    ledger
        .connection()
        .execute("INSERT INTO capacity_pressure VALUES(zeroblob(?1))", [fill])
        .unwrap();
    assert_eq!(
        ledger.preflight_optional_sql(8192),
        Err(LedgerError::Capacity)
    );
    // Physical child slots already exist. A new unrelated reservation cannot
    // fit, while the new child's result must consume those existing slots.
    let blobs = Blobs::open(&layout.signing, ledger.history_identity(), false).unwrap();
    ledger.signing_limits.quota = blobs.measured_usage().unwrap().bytes + 64 * 1024;
    let constrained = Blobs::open_with_limits(
        &layout.signing,
        ledger.history_identity(),
        false,
        ledger.signing_limits,
    )
    .unwrap();
    assert_eq!(
        constrained.reserve_owned([199; 32], &[Kind::FixedProposerOriginals]),
        Err(LedgerError::Capacity)
    );
    ledger.fixed_test_fill_journal_capacity();

    // Deliver real owner-authenticated fragments through the current inbox.
    // They get their own root allowance even when optional intake is full.
    use crate::crypto::stream::{Plane, StreamKey};
    use crate::envelope::{build, open, payload::Payload};
    use crate::store::orderings::fixed_inbox::{Candidate, Intake, Table};
    let stream = StreamKey::derive(Plane::Table, &[45; 32], &next.profile.wallet).unwrap();
    let owners = next
        .profile
        .owners
        .iter()
        .map(|k| bitcoin::secp256k1::XOnlyPublicKey::from_slice(k).unwrap())
        .collect::<Vec<_>>();
    let table = Table {
        wallet: next.profile.wallet,
        configuration: next.profile.configuration,
        scheme: Scheme::Frost,
        owners: &owners,
        local: Some(1),
    };
    for fragment in
        crate::motion::sign_protocol::Fragment::split(4, &next.manifest.encode().unwrap()).unwrap()
    {
        let payload = Payload::FixedSigning {
            wallet_id: next.profile.wallet,
            unsigned_txid: txid,
            body: fragment.encode().unwrap(),
        };
        let seal = build::build_seal(
            &stream,
            &SealKey(later.owners[4]),
            &payload,
            &next.profile.wallet,
            1000,
            &mut FixedEntropy(55),
        )
        .unwrap();
        let opened = open::open_seal(&stream, &next.profile.wallet, &seal).unwrap();
        let candidate = Candidate::prepare(&opened, &table).unwrap().unwrap();
        assert_eq!(
            ledger.fixed_intake(candidate, 5, 1000).unwrap(),
            Intake::Added
        );
    }
    ledger.musig2_chain_checked(txid, true);
    let act = fixed_signing::approve(
        &mut ledger,
        &marker,
        &next,
        1,
        &own_groups(&next, 1),
        b"later original",
        &factory(&later, 1),
    )
    .unwrap();
    assert_ne!(act.plan.id().unwrap(), first_act.plan.id().unwrap());
    assert_ne!(act.manifest.execution, first_act.manifest.execution);
    let own = Approval::decode(&ledger.fixed_read(act.result.as_ref().unwrap()).unwrap()).unwrap();
    let other = approve(&mut later, &next, 2);
    let verified = [
        next.verify_approval(own, 1).unwrap(),
        next.verify_approval(other, 2).unwrap(),
    ];
    verify_final(&later.context, &next.aggregate(&verified).unwrap().unwrap());
    assert_eq!(
        ledger
            .exact_authorization(&txid)
            .unwrap()
            .unwrap()
            .incarnation,
        initial.incarnation
    );
    assert_eq!(
        ledger
            .fixed_capacity(&txid)
            .unwrap()
            .unwrap()
            .assigned
            .len(),
        2
    );
}
