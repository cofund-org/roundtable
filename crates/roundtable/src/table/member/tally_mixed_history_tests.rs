//! One rebuilt member against a peer retaining newer authenticated evidence.
//! This models the formed state after recovery, not the archive picker/parser.
use super::*;
use crate::table::member::{TallyProposalReadiness as R, TallyReason, TallyWorkState};

fn checkpoint(member: &mut Member, now: &mut u64) -> crate::envelope::tally::Original {
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let owner = member.identity.my_slot;
    let runtime = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    *now += 2;
    let cp = runtime
        .next_checkpoint(
            &member.ledger,
            &policy,
            owner,
            &[],
            *now as u32,
            &mut OsEntropy,
        )
        .unwrap();
    let event = crate::envelope::tally::build_original(
        &member.stream,
        &policy,
        owner,
        &member.seal,
        &member.publisher,
        &cp,
        &mut OsEntropy,
    )
    .unwrap();
    let original = open(member, &event.event, *now);
    member.ledger.prepare_tally_checkpoint(&original).unwrap();
    member
        .ledger
        .record_tally_confirmation(
            (policy.id().unwrap(), policy.roster[owner as usize].0),
            original.id(),
        )
        .unwrap();
    original
}

fn open(member: &Member, event: &[u8], now: u64) -> crate::envelope::tally::Original {
    crate::envelope::tally::open_original(
        event,
        &member.stream,
        &member.ledger.tally_policy().unwrap().unwrap(),
        member.identity.my_slot,
        member.publisher.public(),
        crate::socket::event::Window {
            table_created: member.identity.table_created,
            backdate_margin: 0,
            now,
        },
    )
    .unwrap()
}

// Rebuild only public formation/configuration facts. Keep the same member keys
// and descriptor but none of its old nonce domain, checkpoints, plans or consent.
// The old live state is closed before replacing its ledger; never run two owners.
fn empty_history(member: &mut Member, layout: &StoreLayout) {
    assert!(!member.storage_pending());
    member.set_transport_authority(Authority::adopted());
    member.tally = None;
    let mut ledger = Ledger::open(layout, &mut OsEntropy).unwrap();
    ledger
        .f0_context(&member.context.to_bytes(), "mixed-history recovery fixture")
        .unwrap();
    ledger
        .select_proposal_policy(agreed_envelope().id())
        .unwrap();
    assert_ne!(ledger.history_identity(), member.ledger.history_identity());
    member.ledger = ledger;
}

fn conflict(
    member: &Member,
    policy: &crate::motion::tally_policy::Policy,
    higher: &crate::motion::tally_checkpoint::Checkpoint,
    restarted: &crate::motion::tally_checkpoint::Checkpoint,
) {
    let (_, heads) = member
        .ledger
        .tally_session_heads(policy, &member.stream, 1)
        .unwrap();
    assert!(
        heads.iter().any(|h| h.checkpoint() == higher),
        "new history discarded retained higher proof"
    );
    assert!(
        heads.iter().any(|h| h.checkpoint() == restarted),
        "missing restarted-sequence proof"
    );
    assert!(heads.iter().enumerate().any(|(i, h)| heads[i + 1..]
        .iter()
        .any(|other| h.compatible(other) == Ok(false))));
}

#[test]
fn tally_mixed_history_new_domain_sequence_restart_preserves_peer_conflict_both_schemes() {
    for musig in [false, true] {
        let setup = if musig {
            setup_mode(true)
        } else {
            setup_quorum(2, 2)
        };
        let mut f = approval_fixture_from_setup(setup, None);
        let policy = f.members[0].ledger.tally_policy().unwrap().unwrap();
        let checked = f.members[0]
            .fixed_held_session(&f.wallet, &f.txid)
            .unwrap()
            .unwrap();
        let original_manifest = checked.manifest().encode().unwrap();
        let old_offer = checked
            .manifest()
            .offers
            .iter()
            .find_map(|o| match o {
                crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner == 1 => {
                    Some(o.clone())
                }
                _ => None,
            })
            .unwrap();
        let old = checkpoint(&mut f.members[1], &mut f.now);
        let higher = checkpoint(&mut f.members[1], &mut f.now);
        assert!(higher.checkpoint().sequence >= 3);
        let stream = f.members[0].stream.clone();
        for original in [&old, &higher] {
            f.members[0]
                .ledger
                .tally_peer_original(&policy, &stream, 0, original)
                .unwrap();
        }
        sample(&mut f.members[0], 150);
        let status = f.members[0]
            .tally_payment_status(&f.wallet, &f.txid)
            .unwrap()
            .unwrap();
        assert_eq!(status.work, TallyWorkState::Pending);
        assert_eq!(status.signatures, 1);
        assert!(!f.members[1]
            .approval_saved_for_review(&f.members[1].review_motion(&f.wallet, &f.txid).unwrap())
            .unwrap());

        let fresh_root = f.layouts[1]
            .database
            .parent()
            .unwrap()
            .with_extension("empty-recovery");
        std::fs::create_dir(&fresh_root).unwrap();
        let fresh_layout = StoreLayout::beside(&fresh_root, "member");
        empty_history(&mut f.members[1], &fresh_layout);
        // The relay has lost its old records; the other member's history survives.
        f.history.lock().unwrap().events.clear();
        attach(&mut f.members, &f.history);
        assert_eq!(f.members[1].ledger.tally_policy().unwrap().unwrap(), policy);
        assert!(f.members[1]
            .ledger
            .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
            .unwrap()
            .latest()
            .unwrap()
            .is_none());
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let mut replacement = None;
        for _ in 0..100 {
            f.now += 1;
            tick(&mut f.members[1], &f.wallet, &f.history, None, f.now);
            replacement = f.members[1]
                .ledger
                .tally_supply()
                .unwrap()
                .windows
                .values()
                .find(|w| w.activated.is_some() && !w.retired)
                .map(|w| w.decoded().unwrap());
            if replacement.is_some() {
                break;
            }
        }
        let replacement = replacement.expect("fresh history did not publish replacement supply");
        assert_ne!(replacement.header.domain, old_offer.header.domain);
        assert_ne!(
            replacement.header.id().unwrap(),
            old_offer.header.id().unwrap()
        );
        let owner = &f.members[1];
        let slot = owner
            .ledger
            .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
            .unwrap();
        let head = slot.latest().unwrap().unwrap();
        let restarted = open(
            owner,
            &owner.ledger.tally_checkpoint_event(head).unwrap(),
            f.now,
        );
        assert_eq!(restarted.checkpoint().sequence, 1);
        assert!(restarted.checkpoint().sequence < higher.checkpoint().sequence);
        assert!(restarted.checkpoint().timestamp > higher.checkpoint().timestamp);
        assert!(!restarted
            .checkpoint()
            .windows
            .iter()
            .any(|w| w.header == old_offer.header.id().unwrap()));

        // An actual new proposal drives authenticated peer discovery. The empty
        // relay does not erase the old peer's independent retained proof.
        let original =
            Psbt::deserialize(&f.members[0].ledger.motion(&f.txid).unwrap().unwrap().psbt).unwrap();
        let mut new_psbt = paying(
            &original,
            ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([19; 20])),
        );
        // Use a disjoint input: the existing payment's overlap-review hold is
        // independent of the missing/conflicting nonce evidence tested here.
        let mut new_coin = f.wallet.0.clone();
        new_coin.outpoint.vout += 1;
        new_psbt.unsigned_tx.input[0].previous_output = new_coin.outpoint;
        let wallet = CrashWallet(vec![f.wallet.0.clone(), new_coin]);
        let review = f.members[0]
            .review_payment_at(&wallet, &new_psbt.serialize(), "after peer restore", f.now)
            .unwrap();
        let mut refused = false;
        for _ in 0..100 {
            if f.members[0]
                .tally_proposal_readiness(&wallet, &review.txid())
                .unwrap()
                == Some(R::EvidenceUnavailable)
            {
                refused = true;
                break;
            }
            f.now += 1;
            tick(
                &mut f.members[0],
                &wallet,
                &f.history,
                Some(review.txid()),
                f.now,
            );
        }
        assert!(
            refused,
            "restarted sequence was not reported as unavailable evidence: draft={:?}, read={:?}, held={:?}, heads={:?}",
            f.members[0].tally_proposal_readiness(&wallet, &review.txid()),
            f.members[0].tally_test_peer_read_state(1),
            f.members[0].tally_payment_status(&f.wallet, &f.txid),
            f.members[0].ledger.tally_session_heads(&policy, &stream, 1).unwrap().1.iter().map(|h| (h.checkpoint().sequence, h.checkpoint().timestamp)).collect::<Vec<_>>()
        );
        let m = &mut f.members[0];
        conflict(m, &policy, higher.checkpoint(), restarted.checkpoint());
        assert_eq!(
            m.tally_approval_preflight(&wallet, &review),
            Err(SpendError::SigningDataNotReady(R::EvidenceUnavailable))
        );
        assert_eq!(
            m.commit_approval(&wallet, &Chain, &review, f.now),
            Err(SpendError::SigningDataNotReady(R::EvidenceUnavailable))
        );
        assert!(m
            .ledger
            .exact_authorization(&review.txid())
            .unwrap()
            .is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&review.txid(), 0)
            .unwrap()
            .is_none());
        let status = m.tally_payment_status(&f.wallet, &f.txid).unwrap().unwrap();
        assert_eq!(status.work, TallyWorkState::Blocked);
        assert_eq!(
            status.signatures, 1,
            "checkpoint evidence is not a signature"
        );
        let author = &status.sessions[0].authors[0];
        assert_eq!(author.owner, 1);
        assert!(author.unavailable && author.reasons.contains(&TallyReason::HistoryConflict));
        assert!(
            !author.reasons.contains(&TallyReason::Retired),
            "sequence restart is not an ordered retirement"
        );
        assert_eq!(
            m.fixed_held_session(&f.wallet, &f.txid)
                .unwrap()
                .unwrap()
                .manifest()
                .encode()
                .unwrap(),
            original_manifest
        );
        assert!(capture.entries().is_empty());

        // Both originals remain authenticated after reopening, and replaying a
        // formerly healthy head cannot clear the conflict or restore selection.
        m.set_transport_authority(Authority::adopted());
        restart(m, &f.layouts[0], "mixed-history-observer");
        conflict(m, &policy, higher.checkpoint(), restarted.checkpoint());
        m.ledger
            .tally_peer_original(&policy, &stream, 0, &higher)
            .unwrap();
        conflict(m, &policy, higher.checkpoint(), restarted.checkpoint());
        sample(m, 150);
        assert!(m
            .ledger
            .tally_peer_candidates(
                &policy,
                &stream,
                0,
                m.tally.as_ref().unwrap().view.as_ref().unwrap()
            )
            .unwrap()
            .is_empty());
        assert_eq!(
            m.tally_payment_status(&f.wallet, &f.txid)
                .unwrap()
                .unwrap()
                .work,
            TallyWorkState::Blocked
        );
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
        std::fs::remove_dir_all(fresh_root).unwrap();
    }
}
