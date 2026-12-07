//! Real allocation interrupted before generation, then real Member cleanup.
use super::*;
use crate::{
    store::orderings::journal_worker,
    table::nonce_marker::{self, MarkerKey, MemoryMarker, NonceMarker},
};
use std::sync::mpsc::{Receiver, SyncSender};

fn interrupted(musig: bool, reopen: bool) -> SupplyFixture {
    let (mut f, release) = held(musig, 2);
    f.members[1].set_transport_authority(Authority::adopted());
    release.send(()).unwrap();
    drain_storage(&mut f.members[1]).unwrap();
    assert!(f.members[1]
        .ledger
        .tally_supply()
        .unwrap()
        .windows
        .is_empty());
    assert_eq!(
        f.members[1].ledger.nonce_windows().unwrap().windows.len(),
        1
    );
    if reopen {
        restart(&mut f.members[1], &f.layouts[1], "orphan-before-cleanup");
    }
    f
}
fn begin(f: &mut SupplyFixture) -> (Receiver<()>, SyncSender<()>) {
    let (lane, observed, release) = journal_worker::Reservation::gated();
    f.members[1].tally_test_next_maintenance_lane(lane);
    f.sample();
    f.members[1].tally_prime_supply(NOW, None).unwrap();
    assert!(f.members[1].storage_pending());
    (observed, release)
}
fn wait(f: &mut SupplyFixture, observed: &Receiver<()>) {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(!f.members[1].poll_tally_storage_completion().unwrap());
        if observed.try_recv().is_ok() {
            return;
        }
        assert!(
            Instant::now() < until,
            "cleanup did not reach original append"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn key(f: &SupplyFixture) -> MarkerKey {
    let ledger = &f.members[1].ledger;
    MarkerKey {
        history: crate::motion::nonce_window::digest(
            b"consumption-marker",
            &ledger.history_identity(),
        ),
        stream: *ledger
            .nonce_windows()
            .unwrap()
            .windows
            .keys()
            .next()
            .unwrap(),
    }
}

#[test]
fn tally_orphan_member_closure_at_both_appends_keeps_original_marker_and_lease_both_schemes() {
    for musig in [false, true] {
        for stop in 0..2 {
            let mut f = interrupted(musig, false);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let scope = f.scope();
            let reference = f.members[1].ledger.nonce_domain_reference(&scope).unwrap();
            let generation = f.members[1].ledger.nonce_windows().unwrap().last_generation;
            let k = key(&f);
            let original = nonce_marker::installed().unwrap();
            let (observed, release) = begin(&mut f);
            for stage in 0..=stop {
                wait(&mut f, &observed);
                if stage < stop {
                    release.send(()).unwrap();
                }
            }
            assert_eq!(
                original.read(k).unwrap(),
                if stop == 0 { Some(1 << 32) } else { None }
            );
            for _ in 0..3 {
                assert!(f.members[1].snapshot_at(NOW).storage_pending);
                assert!(
                    f.members[1]
                        .drive_once_until(
                            &f.wallet,
                            &At,
                            NOW,
                            crate::elapsed::Deadline::expired()
                        )
                        .unwrap()
                        .cooperative_yield
                );
                assert!(!f.members[1].poll_tally_storage_completion().unwrap());
            }
            let replacement = Arc::new(MemoryMarker::default());
            nonce_marker::install_for_this_thread(replacement.clone());
            let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
            assert_eq!(retired.poll(), TallyRetirementStatus::Pending);
            assert!(matches!(
                Ledger::open(&f.layouts[1], &mut OsEntropy),
                Err(crate::store::open::OpenRefusal::AlreadyLeased)
            ));
            release.send(()).unwrap();
            let until = Instant::now() + Duration::from_secs(5);
            loop {
                let status = retired.poll();
                if observed.try_recv().is_ok() {
                    release.send(()).unwrap();
                }
                if status == TallyRetirementStatus::Released {
                    break;
                }
                assert_eq!(status, TallyRetirementStatus::Pending);
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
            nonce_marker::install_for_this_thread(original.clone());
            assert_eq!(original.read(k).unwrap(), None);
            assert_eq!(replacement.read(k).unwrap(), None);
            assert!(!retired.has_public_result());
            let ledger = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
            assert!(ledger.nonce_windows().unwrap().windows.is_empty());
            assert_eq!(ledger.nonce_windows().unwrap().last_generation, generation);
            assert_eq!(ledger.nonce_domain_reference(&scope).unwrap(), reference);
            assert!(ledger.tally_supply().unwrap().windows.is_empty());
            assert!(f.history.lock().unwrap().events.is_empty());
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_orphan_member_restart_missing_marker_then_fresh_intent_uses_new_generation_both_schemes() {
    for musig in [false, true] {
        for missing in [false, true] {
            let mut f = interrupted(musig, true);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let scope = f.scope();
            let reference = f.members[1].ledger.nonce_domain_reference(&scope).unwrap();
            let generation = f.members[1].ledger.nonce_windows().unwrap().last_generation;
            let k = key(&f);
            let marker = nonce_marker::installed().unwrap();
            if missing {
                marker.remove(k).unwrap();
            }
            let (observed, release) = begin(&mut f);
            for _ in 0..2 {
                wait(&mut f, &observed);
                release.send(()).unwrap();
            }
            drain_storage(&mut f.members[1]).unwrap();
            assert_eq!(marker.read(k).unwrap(), None);
            assert!(f.members[1]
                .ledger
                .nonce_windows()
                .unwrap()
                .windows
                .is_empty());
            assert_eq!(
                f.members[1].ledger.nonce_windows().unwrap().last_generation,
                generation
            );
            assert!(
                f.members[1]
                    .ledger
                    .tally_supply()
                    .unwrap()
                    .windows
                    .is_empty(),
                "cleanup completion cannot generate supply"
            );
            let until = Instant::now() + Duration::from_secs(8);
            loop {
                f.sample();
                f.members[1].prime_test_supply(NOW + 1).unwrap();
                let supply = f.members[1].ledger.tally_supply().unwrap();
                if let Some(window) = supply.windows.values().next() {
                    assert_ne!(window.allocation, k.stream);
                    assert!(window.decoded().unwrap().header.generation > generation);
                    assert!(window.activated.is_none());
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "fresh intent must make progress after cleanup"
                );
            }
            assert_eq!(
                f.members[1].ledger.nonce_domain_reference(&scope).unwrap(),
                reference
            );
            assert!(f.history.lock().unwrap().events.is_empty());
            assert!(capture.entries().is_empty());
        }
    }
}
