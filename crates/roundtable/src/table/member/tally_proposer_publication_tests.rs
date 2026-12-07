//! Real Member public-original persistence and release, independent of signing.
use super::*;
use roundtable_core::runtime::proposer_publication::Action as PubAction;
fn signed(musig: bool) -> ApprovalFixture {
    let mut f = prepared(musig);
    progress(&mut f);
    drain_storage(&mut f.members[0]).unwrap();
    let p = f.members[0]
        .ledger
        .fixed_proposer_for_payment(&f.txid, 0)
        .unwrap()
        .unwrap();
    assert!(p.manifest.is_some() && p.originals.is_none() && p.released.is_none());
    f
}
fn start_publication(f: &mut ApprovalFixture) -> (Vec<u8>, Receiver<()>, SyncSender<()>) {
    let (lane, observed, release) = journal_worker::Reservation::gated();
    f.members[0].tally_test_next_publication_lane(lane);
    progress(f);
    assert!(f.members[0].storage_pending());
    (
        f.members[0].tally_test_publication_bytes(),
        observed,
        release,
    )
}
fn hold(
    f: &mut ApprovalFixture,
    observed: &Receiver<()>,
    release: &SyncSender<()>,
    release_phase: bool,
) {
    wait_output(f, observed);
    assert_eq!(
        f.members[0].tally_test_publication_action(),
        Some(PubAction::Originals)
    );
    if release_phase {
        release.send(()).unwrap();
        wait_output(f, observed);
        assert_eq!(
            f.members[0].tally_test_publication_action(),
            Some(PubAction::Release)
        );
    }
}
fn originals(ledger: &Ledger, txid: &Txid, bytes: &[u8], released: bool) {
    let p = ledger.fixed_proposer_for_payment(txid, 0).unwrap().unwrap();
    assert_eq!(
        ledger.fixed_read(p.originals.as_ref().unwrap()).unwrap(),
        bytes
    );
    assert_eq!(p.released.is_some(), released);
    assert!(
        ledger.owed().unwrap().iter().all(|r| r.txid != Some(*txid)),
        "adoption cannot enqueue"
    );
}
#[test]
fn tally_proposer_publication_close_adopts_only_invoked_originals_or_release_both_schemes() {
    for musig in [false, true] {
        for release_phase in [false, true] {
            let mut f = signed(musig);
            let old = f.members[0].ledger.nonce_windows().unwrap();
            let auth = f.members[0].ledger.exact_authorization(&f.txid).unwrap();
            let events = f.history.lock().unwrap().events.clone();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (bytes, observed, release) = start_publication(&mut f);
            hold(&mut f, &observed, &release, release_phase);
            assert!(f.members[0].snapshot_at(f.now).storage_pending);
            let mut retired = f.members.remove(0).retire_tally_completion().unwrap();
            assert_eq!(retired.poll(), R::Pending);
            assert!(matches!(
                Ledger::open(&f.layouts[0], &mut OsEntropy),
                Err(crate::store::open::OpenRefusal::AlreadyLeased)
            ));
            release.send(()).unwrap();
            assert_eq!(drain_retirement(&mut retired), R::Released);
            assert!(!retired.has_public_result());
            let ledger = Ledger::open(&f.layouts[0], &mut OsEntropy).unwrap();
            originals(&ledger, &f.txid, &bytes, release_phase);
            assert_eq!(ledger.nonce_windows().unwrap(), old);
            assert_eq!(ledger.exact_authorization(&f.txid).unwrap(), auth);
            assert_eq!(f.history.lock().unwrap().events, events);
            assert!(capture.entries().is_empty());
        }
    }
}
#[test]
fn tally_proposer_publication_failed_or_stale_write_retains_exact_originals_both_schemes() {
    for musig in [false, true] {
        for case in 0..5 {
            let mut f = signed(musig);
            let release_phase = case == 1 || case == 3;
            let stale = case == 2 || case == 3;
            let slot = case == 4;
            let p = f.members[0]
                .ledger
                .fixed_proposer_for_payment(&f.txid, 0)
                .unwrap()
                .unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (bytes, observed, release) = start_publication(&mut f);
            hold(&mut f, &observed, &release, release_phase);
            let path = if slot {
                f.layouts[0].signing.join("slots").join(format!(
                    "{}.{}",
                    crate::socket::event::lower_hex(&p.plan.execution),
                    crate::store::signing_blobs::Kind::FixedProposerOriginals as u8
                ))
            } else {
                f.layouts[0].log.clone()
            };
            let held = path.with_extension("held-publication");
            if stale {
                f.members[0].ledger.connection().execute_batch("CREATE TABLE publication_drift(x); INSERT INTO publication_drift VALUES(1)").unwrap();
            } else {
                std::fs::rename(&path, &held).unwrap();
                if slot {
                    std::fs::create_dir(&path).unwrap();
                }
            }
            release.send(()).unwrap();
            assert!(
                matches!(
                    drain_storage(&mut f.members[0]),
                    Err(SpendError::Store(LedgerError::ReopenRequired))
                ),
                "failed/stale originals cannot be adopted"
            );
            let mut retired = f.members.remove(0).retire_tally_completion().unwrap();
            assert_eq!(drain_retirement(&mut retired), R::ReopenRequired);
            assert!(retired.has_public_result());
            if !stale {
                if slot {
                    std::fs::remove_dir(&path).unwrap();
                }
                std::fs::rename(&held, &path).unwrap();
            }
            assert!(retired.reconcile(&mut f.members[0]).is_err());
            f.members[0].ledger = Ledger::open(&f.layouts[0], &mut OsEntropy).unwrap();
            f.members[0].clear_tally_chain();
            f.members[0].frost_share = None;
            retired.reconcile(&mut f.members[0]).unwrap();
            originals(
                &f.members[0].ledger,
                &f.txid,
                &bytes,
                release_phase && stale,
            );
            let once = f.members[0].ledger.fixed_test_journal().journal_bytes();
            retired.reconcile(&mut f.members[0]).unwrap();
            assert_eq!(
                f.members[0].ledger.fixed_test_journal().journal_bytes(),
                once
            );
            assert!(capture.entries().is_empty());
        }
    }
}
#[test]
fn tally_proposer_publication_revocation_before_or_during_originals_cannot_release() {
    for musig in [false, true] {
        for invoked in [false, true] {
            let mut f = signed(musig);
            let (bytes, observed, release) = start_publication(&mut f);
            if invoked {
                hold(&mut f, &observed, &release, false);
            }
            f.members[0].set_transport_authority(Authority::adopted());
            if invoked {
                release.send(()).unwrap();
            }
            drain_storage(&mut f.members[0]).unwrap();
            let p = f.members[0]
                .ledger
                .fixed_proposer_for_payment(&f.txid, 0)
                .unwrap()
                .unwrap();
            assert_eq!(p.originals.is_some(), invoked);
            assert!(p.released.is_none());
            if invoked {
                originals(&f.members[0].ledger, &f.txid, &bytes, false);
            }
            assert!(!f.members[0].tally_test_publication_retained());
        }
    }
}
#[test]
fn tally_proposer_publication_capacity_is_pending_and_healthy_completion_does_not_queue() {
    for musig in [false, true] {
        let mut f = signed(musig);
        let mut lanes = Vec::new();
        while let Ok(lane) = journal_worker::Reservation::new() {
            lanes.push(lane);
        }
        assert!(!lanes.is_empty());
        progress(&mut f);
        assert!(!f.members[0].storage_pending());
        assert!(f.members[0]
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .unwrap()
            .originals
            .is_none());
        f.members[0].tally_test_next_publication_lane(lanes.pop().unwrap());
        progress(&mut f);
        let bytes = f.members[0].tally_test_publication_bytes();
        drop(lanes);
        drain_storage(&mut f.members[0]).unwrap();
        originals(&f.members[0].ledger, &f.txid, &bytes, true);
        assert!(!f.members[0].tally_test_publication_retained());
        assert_eq!(
            f.members[0].tally.as_ref().unwrap().proposer_to_publish,
            Some(f.txid)
        );
        progress(&mut f);
        assert!(f.members[0].tally_proposer_queue_deadline().is_some());
        assert!(!f.members[0].take_tally_proposer_outbox_turn());
        drain_storage(&mut f.members[0]).unwrap();
        assert!(f.members[0].take_tally_proposer_outbox_turn());
        assert!(!f.members[0].take_tally_proposer_outbox_turn());
        assert!(
            f.members[0]
                .ledger
                .owed()
                .unwrap()
                .iter()
                .any(|r| r.txid == Some(f.txid)),
            "a separate live turn queues the saved originals"
        );
        let p = f.members[0]
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .unwrap();
        assert_eq!(
            f.members[0]
                .ledger
                .fixed_read(p.originals.as_ref().unwrap())
                .unwrap(),
            bytes
        );
    }
}

#[test]
fn tally_proposer_publication_revocation_at_dispatch_keeps_exact_public_recovery() {
    for musig in [false, true] {
        for release_phase in [false, true] {
            let mut f = signed(musig);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            progress(&mut f);
            let bytes = f.members[0].tally_test_publication_bytes();
            if release_phase {
                let until = Instant::now() + Duration::from_secs(5);
                loop {
                    assert!(!f.members[0].poll_tally_storage_completion().unwrap());
                    if f.members[0]
                        .ledger
                        .fixed_proposer_for_payment(&f.txid, 0)
                        .is_ok_and(|p| p.is_some_and(|p| p.originals.is_some()))
                    {
                        break;
                    }
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            // Revoke after the final metadata/file preparation, immediately
            // before the nonblocking handoff. No write may cross this gap.
            f.members[0].tally_test_revoke_publication_before_dispatch();
            assert!(
                matches!(
                    drain_storage(&mut f.members[0]),
                    Err(SpendError::Store(LedgerError::ReopenRequired))
                ),
                "revocation during preparation must prevent dispatch"
            );
            let mut retired = f.members.remove(0).retire_tally_completion().unwrap();
            assert_eq!(drain_retirement(&mut retired), R::ReopenRequired);
            assert!(retired.has_public_result());
            let ledger = Ledger::open(&f.layouts[0], &mut OsEntropy).unwrap();
            let p = ledger
                .fixed_proposer_for_payment(&f.txid, 0)
                .unwrap()
                .unwrap();
            assert_eq!(p.originals.is_some(), release_phase);
            assert!(p.released.is_none());
            f.members[0].ledger = ledger;
            f.members[0].clear_tally_chain();
            f.members[0].frost_share = None;
            retired.reconcile(&mut f.members[0]).unwrap();
            originals(&f.members[0].ledger, &f.txid, &bytes, false);
            assert!(capture.entries().is_empty());
        }
    }
}

#[path = "tally_proposer_queue_member_tests.rs"]
mod queue_tests;
