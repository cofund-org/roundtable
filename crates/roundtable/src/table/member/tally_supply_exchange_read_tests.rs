//! Supply checkpoint reads can finish while Bitcoin acquisition is pending.
use super::*;

fn at_read(musig: bool, phase: &str) -> ApprovalFixture {
    let mut f = approval_fixture_mode(musig, None);
    let m = &mut f.members[1];
    let inherited = m.tally_test_supply_exchange().map(|r| r.0);
    // A new height requests ordinary maintenance; no exchange deadline changes.
    sample(m, 151);
    for _ in 0..500 {
        if m.tally_test_supply_exchange()
            .is_some_and(|r| r.2 == phase && Some(r.0) != inherited)
            && !m.tally_supply_receipt_ready()
        {
            let policy = m.ledger.tally_policy().unwrap().unwrap();
            if m.ledger
                .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
                .unwrap()
                .confirmed
                .is_some()
            {
                return f;
            }
        }
        f.now += 1;
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, Ordering::Relaxed);
        sample(m, 151);
        m.prime_test_supply(f.now).unwrap();
    }
    panic!("supply did not reach {phase}");
}

#[test]
fn tally_supply_public_read_preserves_original_and_cannot_activate_without_chain() {
    for musig in [false, true] {
        for (phase, end) in [("recovery", "recovered"), ("readback", "confirmed")] {
            let mut f = at_read(musig, phase);
            let m = &mut f.members[1];
            let original = m.tally_test_supply_exchange().unwrap();
            let supply = m.ledger.tally_supply().unwrap();
            let windows = m.ledger.nonce_windows().unwrap();
            let consent = m.ledger.exact_authorization(&f.txid).unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            m.clear_tally_chain();
            f.history.lock().unwrap().synchronous = true;
            assert!(!m.poll_tally_supply_exchange_read(f.now).unwrap());
            assert_eq!(m.tally_test_supply_exchange(), Some(original));
            f.history.lock().unwrap().synchronous = false;
            let mut writes = 0;
            for _ in 0..100 {
                assert!(m.poll_tally_supply_exchange_read(f.now).unwrap());
                if m.storage_pending() {
                    writes += 1;
                    let before = m.tally_test_supply_exchange();
                    assert!(!m.tally_supply_receipt_ready());
                    for _ in 0..3 {
                        assert!(!m.poll_tally_supply_exchange_read(f.now).unwrap());
                    }
                    assert_eq!(m.tally_test_supply_exchange(), before);
                    drain_storage(m).unwrap();
                }
                let current = m.tally_test_supply_exchange().unwrap();
                assert_eq!((current.0, current.1), (original.0, original.1));
                assert!(current.3);
                if current.2 == end {
                    break;
                }
            }
            assert!(writes > 0);
            assert_eq!(m.tally_test_supply_exchange().unwrap().2, end);
            for _ in 0..3 {
                assert!(!m.poll_tally_supply_exchange_read(f.now).unwrap());
            }
            assert!(m.tally_chain_refresh_needed().unwrap());
            assert_eq!(m.ledger.tally_supply().unwrap(), supply);
            assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
            assert_eq!(m.ledger.exact_authorization(&f.txid).unwrap(), consent);
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_supply_saved_receipt_precedes_courier_and_keeps_original_fences() {
    for musig in [false, true] {
        for phase in ["recovery", "readback"] {
            for refuse in [None, Some(false), Some(true)] {
                let mut f = at_read(musig, phase);
                let m = &mut f.members[1];
                let supply = m.ledger.tally_supply().unwrap();
                let capture =
                    crate::motion::signing_context::private_entry_observer::Capture::start();
                m.clear_tally_chain();
                assert!(!m.tally_supply_receipt_ready());
                for _ in 0..20 {
                    assert!(m.poll_tally_supply_exchange_read(f.now).unwrap());
                    if m.storage_pending() {
                        break;
                    }
                }
                assert!(m.storage_pending());
                assert!(!m.tally_supply_receipt_ready());
                drain_storage(m).unwrap();
                assert!(m.tally_supply_receipt_ready());
                let original = m.tally_test_supply_exchange().unwrap();
                let turn = m
                    .drive_once_until(
                        &f.wallet,
                        &At,
                        f.now,
                        crate::elapsed::Deadline::expired(),
                    )
                    .unwrap();
                assert!(turn.cooperative_yield);
                assert_eq!(m.tally_test_supply_exchange(), Some(original));
                assert!(m.tally_supply_receipt_ready());
                f.history.lock().unwrap().synchronous = true;
                assert!(!m.tally_supply_receipt_ready());
                assert!(!m.poll_tally_supply_exchange_read(f.now).unwrap());
                f.history.lock().unwrap().synchronous = false;
                if let Some(revoke) = refuse {
                    if revoke {
                        m.runtime.tally_authority().unwrap().revoke();
                    } else {
                        m.tally_test_expire_supply_exchange();
                    }
                    assert!(!m.tally_supply_receipt_ready());
                    let refused = m.tally_test_supply_exchange().unwrap();
                    assert!(m.poll_tally_supply_exchange_read(f.now).unwrap());
                    for _ in 0..3 {
                        assert!(!m.poll_tally_supply_exchange_read(f.now).unwrap());
                    }
                    let current = m.tally_test_supply_exchange().unwrap();
                    assert_eq!((current.0, current.1), (refused.0, refused.1));
                    assert_eq!((current.2, current.3), ("failed", false));
                } else {
                    let before = f.history.lock().unwrap().ordinary_steps;
                    let turn = m
                        .drive_once_until(
                            &f.wallet,
                            &At,
                            f.now,
                            crate::elapsed::Deadline::after(Duration::from_secs(2))
                                .unwrap(),
                        )
                        .unwrap();
                    assert!(turn.cooperative_yield);
                    assert_eq!(
                        f.history.lock().unwrap().ordinary_steps,
                        before,
                        "the original saved receipt must precede a broad courier pass"
                    );
                    drain_storage(m).unwrap();
                    let current = m.tally_test_supply_exchange().unwrap();
                    assert_eq!((current.0, current.1), (original.0, original.1));
                    assert!(current.3);
                }
                assert_eq!(m.ledger.tally_supply().unwrap(), supply);
                assert!(capture.entries().is_empty());
            }
        }
    }
}
