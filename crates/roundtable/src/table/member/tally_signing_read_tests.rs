//! Queued public work must not spend a signing exchange's life waiting for Bitcoin.
use super::*;

fn at_read(musig: bool, phase: &str) -> ApprovalFixture {
    let setup = if musig {
        setup_mode(true)
    } else {
        setup_quorum(2, 2)
    };
    let mut f = approval_fixture_from_setup(setup, None);
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[1]
            .tally_test_signing_read()
            .is_some_and(|r| r.3 == phase)
        {
            // This scripted link delivers Written through the next poll, which
            // also takes the reply already queued behind it.
            // The physical native control separately requires an actor-flushed
            // request and already-queued reply before holding Bitcoin I/O.
            return f;
        }
    }
    panic!("original cosigner did not reach {phase}");
}

#[test]
fn tally_signing_saved_receipt_resumes_before_another_courier_pass() {
    for musig in [false, true] {
        for phase in ["recovery", "readback"] {
            let mut f = at_read(musig, phase);
            let m = &mut f.members[1];
            let original = m.tally_test_signing_read().unwrap();
            assert!(
                m.tally_payment_continuation_pending(),
                "a waiting signing exchange keeps ordinary service priority"
            );
            let act = m.ledger.fixed_act_lookup(original.0).unwrap();
            let supply = m.ledger.tally_supply().unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            m.clear_tally_chain();
            assert!(
                !m.tally_signing_receipt_ready(),
                "wire work alone has no saved receipt priority"
            );
            for _ in 0..20 {
                assert!(m.poll_tally_signing_read(f.now).unwrap());
                if m.storage_pending() {
                    break;
                }
            }
            assert!(
                m.storage_pending(),
                "the actual original checkpoint must await storage"
            );
            assert!(
                !m.tally_signing_receipt_ready(),
                "the original worker still owns its completion"
            );
            drain_storage(m).unwrap();
            assert!(!m.storage_pending());
            assert!(m.tally_signing_receipt_ready());
            assert!(
                m.tally_payment_continuation_pending(),
                "a saved receipt still owes the original signing continuation"
            );
            assert!(
                !m.tally_peer_receipt_ready(),
                "this turn must exercise the signing receipt"
            );
            let before = f.history.lock().unwrap().ordinary_steps;
            let turn = m
                .drive_once_until(
                    &f.wallet,
                    &At,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
                )
                .unwrap();
            assert_eq!(f.history.lock().unwrap().ordinary_steps, before,
                "completed signing receipt must resume before another ordinary courier pass; musig={musig} phase={phase}");
            assert!(turn.cooperative_yield);
            drain_storage(m).unwrap();
            let current = m.tally_test_signing_read().unwrap();
            assert_eq!(
                (current.0, current.1, current.2),
                (original.0, original.1, original.2)
            );
            assert!(current.4);
            assert_eq!(m.ledger.fixed_act_lookup(original.0).unwrap(), act);
            assert_eq!(m.ledger.tally_supply().unwrap(), supply);
            assert!(capture.entries().is_empty());
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

#[test]
fn tally_signing_saved_receipt_priority_preserves_original_fences() {
    for musig in [false, true] {
        for phase in ["recovery", "readback"] {
            for revoked in [false, true] {
                let mut f = at_read(musig, phase);
                let m = &mut f.members[1];
                let original = m.tally_test_signing_read().unwrap();
                let act = m.ledger.fixed_act_lookup(original.0).unwrap();
                let supply = m.ledger.tally_supply().unwrap();
                let capture =
                    crate::motion::signing_context::private_entry_observer::Capture::start();
                m.clear_tally_chain();
                for _ in 0..20 {
                    assert!(m.poll_tally_signing_read(f.now).unwrap());
                    if m.storage_pending() {
                        break;
                    }
                }
                assert!(m.storage_pending());
                assert!(!m.tally_signing_receipt_ready());
                drain_storage(m).unwrap();
                assert!(m.tally_signing_receipt_ready());
                let before = m.tally_test_signing_read();
                let turn = m
                    .drive_once_until(
                        &f.wallet,
                        &At,
                        f.now,
                        crate::elapsed::Deadline::expired(),
                    )
                    .unwrap();
                assert!(turn.cooperative_yield);
                assert_eq!(m.tally_test_signing_read(), before);
                assert!(
                    m.tally_signing_receipt_ready(),
                    "expired host turn must leave the original receipt owed"
                );
                f.history.lock().unwrap().synchronous = true;
                assert!(!m.tally_signing_receipt_ready());
                assert!(!m.poll_tally_signing_read(f.now).unwrap());
                assert_eq!(m.tally_test_signing_read(), before);
                f.history.lock().unwrap().synchronous = false;
                assert!(m.tally_signing_receipt_ready());
                if revoked {
                    m.runtime.tally_authority().unwrap().revoke();
                } else {
                    m.tally_test_expire_signing_read();
                }
                assert!(!m.tally_signing_receipt_ready());
                let refused_original = m.tally_test_signing_read().unwrap();
                assert!(m.poll_tally_signing_read(f.now).unwrap());
                assert!(!m.tally_signing_receipt_ready());
                let current = m.tally_test_signing_read().unwrap();
                assert_eq!(
                    (current.0, current.1, current.2),
                    (refused_original.0, refused_original.1, refused_original.2)
                );
                assert_eq!(current.3, "failed");
                assert!(!current.4);
                assert_eq!(m.ledger.fixed_act_lookup(original.0).unwrap(), act);
                assert_eq!(m.ledger.tally_supply().unwrap(), supply);
                assert!(capture.entries().is_empty());
                drop(f.members);
                for layout in f.layouts {
                    std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
                }
            }
        }
    }
}

#[test]
fn tally_signing_public_poll_keeps_original_receipts_and_private_fences() {
    for musig in [false, true] {
        for (phase, end) in [("recovery", "recovered"), ("readback", "confirmed")] {
            let mut f = at_read(musig, phase);
            let m = &mut f.members[1];
            let original = m.tally_test_signing_read().unwrap();
            let act = m.ledger.fixed_act_lookup(original.0).unwrap();
            let supply = m.ledger.tally_supply().unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            m.clear_tally_chain();
            f.history.lock().unwrap().synchronous = true;
            assert!(!m.poll_tally_signing_read(f.now).unwrap());
            assert_eq!(m.tally_test_signing_read(), Some(original));
            f.history.lock().unwrap().synchronous = false;
            let mut writes = 0;
            for _ in 0..100 {
                assert!(m.poll_tally_signing_read(f.now).unwrap());
                if m.tally.as_ref().unwrap().completion_pending() {
                    writes += 1;
                    let current = m.tally_test_signing_read().unwrap();
                    for _ in 0..3 {
                        assert!(!m.poll_tally_signing_read(f.now).unwrap());
                        assert_eq!(m.tally_test_signing_read(), Some(current));
                    }
                    drain_storage(m).unwrap();
                }
                let current = m.tally_test_signing_read().unwrap();
                assert_eq!(
                    (current.0, current.1, current.2),
                    (original.0, original.1, original.2)
                );
                assert!(
                    current.4,
                    "original live authority must survive the public poll"
                );
                if current.3 == end {
                    break;
                }
            }
            assert_eq!(m.tally_test_signing_read().unwrap().3, end);
            assert!(
                writes > 0,
                "authenticated checkpoint must use its actual storage receipt"
            );
            assert!(
                !m.poll_tally_signing_read(f.now).unwrap(),
                "stop before the caller's next step"
            );
            assert!(m.tally_chain_refresh_needed().unwrap());
            assert_eq!(m.ledger.fixed_act_lookup(original.0).unwrap(), act);
            assert_eq!(m.ledger.tally_supply().unwrap(), supply);
            assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_some());
            assert!(capture.entries().is_empty());
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

#[test]
fn tally_signing_public_poll_poisoned_original_cannot_restart() {
    for musig in [false, true] {
        for revoked in [false, true] {
            let mut f = at_read(musig, "readback");
            let m = &mut f.members[1];
            m.clear_tally_chain();
            if revoked {
                m.runtime.tally_authority().unwrap().revoke();
            } else {
                m.tally_test_expire_signing_read();
            }
            let original = m.tally_test_signing_read().unwrap();
            let act = m.ledger.fixed_act_lookup(original.0).unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            assert!(m.poll_tally_signing_read(f.now).unwrap());
            for _ in 0..3 {
                assert!(!m.poll_tally_signing_read(f.now).unwrap());
            }
            let current = m.tally_test_signing_read().unwrap();
            assert_eq!(
                (current.0, current.1, current.2),
                (original.0, original.1, original.2)
            );
            assert_eq!(current.3, "failed");
            assert!(!current.4);
            assert_eq!(m.ledger.fixed_act_lookup(original.0).unwrap(), act);
            assert!(capture.entries().is_empty());
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

#[test]
fn tally_signing_public_poll_takes_the_reply_behind_its_write_notice() {
    for musig in [false, true] {
        for (phase, end, step) in [
            ("recovery", "recovered", "answered"),
            ("readback", "confirmed", "confirmed"),
        ] {
            let mut f = at_read(musig, phase);
            let m = &mut f.members[1];
            let original = m.tally_test_signing_read().unwrap();
            m.clear_tally_chain();
            assert!(!m.storage_pending());
            assert!(m.tally_signing_read_pollable());
            // A receive that owns the member's next storage work holds the read.
            m.receive_job = Some(crate::table::member::receive::Job::Finished(Err(
                DriveError::Ledger(LedgerError::Pending),
            )));
            assert!(!m.tally_signing_read_pollable());
            assert!(!m.poll_tally_signing_read(f.now).unwrap());
            assert_eq!(m.tally_test_signing_read(), Some(original));
            m.receive_job = None;
            assert!(m.tally_signing_read_pollable());
            // The relay has answered in full. One poll takes the request's
            // write notice and the checkpoint behind it, and starts its save.
            assert!(m.poll_tally_signing_read(f.now).unwrap());
            assert!(
                m.storage_pending(),
                "one poll reaches the reply behind the write notice; musig={musig} phase={phase}"
            );
            // The save holds the read until it completes.
            assert!(!m.tally_signing_read_pollable());
            assert!(!m.poll_tally_signing_read(f.now).unwrap());
            drain_storage(m).unwrap();
            assert!(m.tally_signing_receipt_ready());
            assert!(m.tally_signing_read_pollable());
            // One poll resumes the saved receipt and stops: the relay is not
            // read again in that poll, so its end of results is still queued.
            assert!(m.poll_tally_signing_read(f.now).unwrap());
            assert!(!m.tally_signing_receipt_ready());
            assert!(!m.storage_pending());
            let current = m.tally_test_signing_read().unwrap();
            assert_eq!(
                (current.0, current.1, current.2),
                (original.0, original.1, original.2)
            );
            assert_eq!(current.3, phase, "musig={musig}");
            assert!(current.4);
            assert!(m.tally_test_signing_reply_queued());
            // The next poll reads the end of results, and the attempt's record
            // notes the step that poll reached.
            assert!(m.poll_tally_signing_read(f.now).unwrap());
            let current = m.tally_test_signing_read().unwrap();
            assert_eq!(
                (current.0, current.1, current.2),
                (original.0, original.1, original.2)
            );
            assert_eq!(current.3, end, "musig={musig}");
            assert!(current.4);
            assert_eq!(m.tally_test_attempt_steps().last(), Some(&step));
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}
