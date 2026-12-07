//! A completed cosigner must yield to its original public handoff.
//! Exercise genuine saved vectors while the final required signer stays offline.
use super::*;

#[test]
fn tally_completed_cosigner_releases_handoff_priority_frost() {
    completed_cosigner(false, false);
}

#[test]
fn tally_completed_cosigner_releases_handoff_priority_musig2() {
    completed_cosigner(true, false);
}

#[test]
fn tally_completed_cosigner_public_handoff_without_fresh_chain_frost() {
    completed_cosigner(false, true);
}

#[test]
fn tally_completed_cosigner_public_handoff_without_fresh_chain_musig2() {
    completed_cosigner(true, true);
}

fn completed_cosigner(musig: bool, check_public_handoff: bool) {
    let setup = setup_profile(3, if musig { 3 } else { 5 }, musig);
    let mut f = approval_fixture_from_setup(setup, None);
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    let mut saved = None;
    for _ in 0..80 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        drain_storage(&mut f.members[1]).unwrap();
        let act = f.members[1].ledger.fixed_act_lookup(id).unwrap();
        if act.as_ref().is_some_and(|a| {
            a.tally.as_ref().is_some_and(|t| t.complete())
                && a.result.is_some()
                && a.released.is_some()
        }) {
            saved = act;
            break;
        }
    }
    let saved = saved.expect("original cosigner must save and publish its complete vector");
    let m = &mut f.members[1];
    assert!(!m.storage_pending());
    assert!(matches!(
        m.tally_test_approval_ready(),
        Some((crate::store::orderings::ApprovalPhase::Delivery, _))
    ));
    assert_eq!(m.tally_test_signing_stage(), "idle");
    assert!(
        m.ledger
            .fixed_payment(&f.txid)
            .unwrap()
            .unwrap()
            .completion
            .is_none(),
        "the other required signer must remain offline"
    );
    let entries = capture.entries();
    assert_eq!(
        entries.len(),
        saved.tally.as_ref().unwrap().components.len()
    );
    eprintln!("Completed cosigner priority: musig={musig} components={} retained_approval=Delivery live_signing=false pending={}",
        entries.len(), m.tally_payment_continuation_pending());
    assert!(!m.tally_payment_continuation_pending(),
        "retained public approval preparation incorrectly owns a payment continuation after all components are saved");
    assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
    assert_eq!(capture.entries(), entries);
    if check_public_handoff {
        use crate::store::signing_delivery::Phase;
        let mut original = None;
        for _ in 0..40 {
            let m = &mut f.members[1];
            m.progress_signing_delivery(f.now).unwrap();
            let episode = m.ledger.signing_delivery_episode(&f.txid).unwrap().unwrap();
            if matches!(episode.phase, Phase::Reading { .. }) && episode.reading(f.now) {
                original = Some(episode);
                break;
            }
            assert!(
                !matches!(episode.phase, Phase::Checked { .. }),
                "fixture must capture the actual original read before completion"
            );
            f.now += 1;
            tick(
                &mut f.members[1],
                &f.wallet,
                &f.history,
                Some(f.txid),
                f.now,
            );
            drain_storage(&mut f.members[1]).unwrap();
        }
        let original = original.expect("saved cosigner must reach its original public read");
        let Phase::Reading {
            observation,
            until,
            outbound,
            ..
        } = original.phase
        else {
            unreachable!()
        };
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, std::sync::atomic::Ordering::Relaxed);
        let m = &mut f.members[1];
        assert!(
            !m.tally_queue_dependency(id, f.now).unwrap(),
            "all exact original dependency publications must already be projected"
        );
        let supply = m.ledger.tally_supply().unwrap();
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        m.ledger.musig2_chain_checked(f.txid, false);
        m.clear_tally_chain();
        assert!(!m.ledger.musig2_chain_fresh(&f.txid));
        let queued = m.tally_queue_dependency(id, f.now);
        eprintln!("Completed dependency gate: musig={musig} fresh=false result={queued:?}");
        assert_eq!(
            queued,
            Ok(false),
            "already-projected dependencies must not require fresh private-signing authority"
        );
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        // The real recovery scheduler replenishes its request allowance from
        // the clock. Advance only fixture time, within the original read; never
        // refresh the chain or replace the observation to finish the history.
        while f.now < until {
            for _ in 0..8 {
                if !m.poll_tally_delivery_read(f.now).unwrap() {
                    break;
                }
                run_receive(m, &f.wallet)
                    .unwrap()
                    .expect("original public receive");
            }
            let progress = m.courier.observation_progress(observation).unwrap();
            if progress.processed_routes == progress.requested_routes {
                break;
            }
            f.now += 1;
            f.history
                .lock()
                .unwrap()
                .time
                .store(f.now, std::sync::atomic::Ordering::Relaxed);
        }
        let progress = m.courier.observation_progress(observation).unwrap();
        if progress.processed_routes != progress.requested_routes {
            eprintln!("Completed dependency public read: musig={musig} now={} until={until} storage={} reduction={} retry={:?} pollable={}",
                f.now, m.storage_pending(), m.ledger.signing_reduction_pending(&f.txid).unwrap(),
                m.receive_retry_at, m.courier.observation_pollable(observation));
            m.courier.trace_observation(observation, f.now);
        }
        assert_eq!(progress.processed_routes, progress.requested_routes);
        // Any authenticated inbox reduction still has to finish; the read is
        // not enough by itself and must not manufacture a saved approval.
        for _ in 0..16 {
            if !m.ledger.signing_reduction_pending(&f.txid).unwrap() {
                break;
            }
            m.fixed_progress_inbox(&f.wallet, f.now).unwrap();
            drain_storage(m).unwrap();
        }
        assert!(!m.ledger.signing_reduction_pending(&f.txid).unwrap());
        assert!(f.now < until);
        m.progress_signing_delivery(f.now).unwrap();
        let completed = m.ledger.signing_delivery_episode(&f.txid).unwrap().unwrap();
        assert_eq!(completed.generation, original.generation);
        assert_eq!(completed.started, original.started);
        assert_eq!(completed.expires, original.expires);
        assert!(matches!(completed.phase,
            Phase::Checked { observation: current, outbound: current_outbound, .. }
                if current == observation && current_outbound == outbound));
        assert!(!m.ledger.musig2_chain_fresh(&f.txid));
        assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
        assert_eq!(m.ledger.tally_supply().unwrap(), supply);
        assert_eq!(capture.entries(), entries);

        // Lose only one publication projection. The protected original remains,
        // but queueing it again still requires current signing authority.
        let bundle = m.ledger.tally_dependencies(id).unwrap().unwrap();
        let item = &bundle.items()[0];
        let artifact = &bundle
            .artifacts(&m.stream, m.identity.wallet_id, m.publisher.public())
            .unwrap()[0];
        let sql = m.ledger.connection();
        sql.execute("DELETE FROM outbox WHERE event_id=?1", [item.id.as_slice()])
            .unwrap();
        sql.execute(
            "DELETE FROM tally_delivery_receipts WHERE event=?1",
            [item.id.as_slice()],
        )
        .unwrap();
        assert!(!m
            .ledger
            .tally_dependency_projected(id, item.id, artifact.logical_id, m.relay_list_hash,)
            .unwrap());
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        assert_eq!(
            m.tally_queue_dependency(id, f.now),
            Err(SpendError::Signing)
        );
        assert!(!m
            .ledger
            .tally_dependency_projected(id, item.id, artifact.logical_id, m.relay_list_hash,)
            .unwrap());
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
        assert_eq!(m.ledger.tally_supply().unwrap(), supply);
        assert_eq!(capture.entries(), entries);
        m.ledger.musig2_chain_checked(f.txid, true);
        assert!(m.tally_queue_dependency(id, f.now).unwrap());
        assert!(m
            .ledger
            .tally_dependency_projected(id, item.id, artifact.logical_id, m.relay_list_hash,)
            .unwrap());
        let queued: Vec<u8> = m
            .ledger
            .connection()
            .query_row(
                "SELECT event_json FROM outbox WHERE event_id=?1",
                [item.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(queued, item.event);
        assert!(!m.tally_queue_dependency(id, f.now).unwrap());
        assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
        assert_eq!(m.ledger.tally_supply().unwrap(), supply);
        assert_eq!(capture.entries(), entries);
    }
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_approval_preparation_and_private_actors_keep_handoff_priority_both_schemes() {
    use crate::store::orderings::ApprovalPhase;
    for musig in [false, true] {
        let setup = setup_profile(3, if musig { 3 } else { 5 }, musig);
        let mut f = approval_fixture_from_setup(setup, None);
        let checked = f.members[1]
            .fixed_held_session(&f.wallet, &f.txid)
            .unwrap()
            .unwrap();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        m.commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        assert!(m.tally_test_approval_ready().is_none());
        assert!(
            m.tally_payment_continuation_pending(),
            "unadopted consent owns its continuation"
        );
        drain_storage(m).unwrap();
        for _ in 0..4096 {
            if m.tally_test_approval_ready()
                .is_some_and(|v| v.0 == ApprovalPhase::Delivery)
            {
                break;
            }
            assert!(
                m.tally_payment_continuation_pending(),
                "unfinished public preparation keeps priority"
            );
            assert!(m
                .tally_prepare_approval(&review, &checked, &groups, f.now)
                .unwrap()
                .is_none());
            // Both a yielded public unit and an owed append retain the same
            // priority. Merely keeping Prepared must not lose the next turn.
            assert!(m.tally_payment_continuation_pending());
            drain_storage(m).unwrap();
        }
        assert_eq!(
            m.tally_test_approval_ready().map(|v| v.0),
            Some(ApprovalPhase::Delivery)
        );
        assert!(
            !m.tally_payment_continuation_pending(),
            "the public Delivery stage has no running private owner yet"
        );
        assert_eq!(
            m.tally_private_target().unwrap(),
            Some((f.txid, 0)),
            "rotating to another payment here would discard the unconsumed Delivery"
        );
        assert!(
            m.tally.as_ref().unwrap().approval_needs_chain(),
            "the first delivery turn still needs evidence"
        );
        // The chain check can decline work before the prepared result is
        // read. That turn must still leave the cursor free for other payments.
        let prior_chain = m.ledger.musig2_chain_fresh(&f.txid);
        m.ledger.musig2_chain_checked(f.txid, false);
        assert!(!m.ledger.musig2_chain_fresh(&f.txid));
        assert!(!m.tally_delivery_read_pending(f.now).unwrap());
        m.fixed_progress_pending(&f.wallet, f.now).unwrap();
        assert!(
            m.tally_private_target().unwrap().is_none(),
            "an ineligible prepared payment must yield its turn to the next payment"
        );
        assert!(
            !m.tally.as_ref().unwrap().approval_needs_chain(),
            "retaining the reviewed payment after dispatch must not fetch headers"
        );
        assert!(capture.entries().is_empty());
        m.ledger.musig2_chain_checked(f.txid, prior_chain);
        assert!(m
            .tally_prepare_approval(&review, &checked, &groups, f.now)
            .unwrap()
            .is_some());
        assert!(
            m.tally_private_target().unwrap().is_none(),
            "a consumed public cache must not monopolize the next payment turn"
        );
        assert!(
            capture.entries().is_empty(),
            "a public scheduling hint cannot enter signing"
        );
        // The ordinary path, with a fresh view and every original admission
        // check, starts the private owner. Its presence must independently win
        // priority even though the retained approval stays in Delivery.
        sample(m, 150);
        assert!(m
            .tally_approval(&checked, &groups, f.now)
            .unwrap()
            .is_none());
        assert!(
            m.tally_payment_continuation_pending(),
            "actual signing owner lost priority"
        );
        m.clear_tally_chain();
        assert!(
            m.tally_payment_continuation_pending(),
            "an owner awaiting fresh evidence or refusal remains owned"
        );
        assert!(capture.entries().is_empty());
        drain_storage(m).unwrap();
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}
