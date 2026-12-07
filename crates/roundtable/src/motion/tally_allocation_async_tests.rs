use super::*;
use crate::{
    store::orderings::journal_worker,
    table::tally_supply::{Allocated, AllocationFlight, Step},
};
use std::{
    task::Poll,
    time::{Duration, Instant},
};
fn drain(
    flight: &mut AllocationFlight,
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
) -> Allocated {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(ledger, marker) {
            Poll::Ready(result) => return result.unwrap(),
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
#[test]
fn tally_allocation_finish_requires_original_owner_opening_and_current_view() {
    for mode in 0..6 {
        for scheme in [Scheme::Musig2, Scheme::Frost] {
            let rig = fixture(scheme, 3, if scheme == Scheme::Frost { 2 } else { 3 }, 0, 1);
            let p = policy(&rig);
            let source = factory(&rig, 1);
            let supplier = Supplier {
                policy: &p,
                owner: 1,
                seal: &rig.owners[1],
                preprocessor: &source,
            };
            let root = Root::new();
            let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
            let marker = MemoryMarker::default();
            let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
            let facts = facts(2, 100);
            owner
                .prepare_domain(&mut ledger, &supplier, &facts, &mut SequenceEntropy(2))
                .unwrap()
                .unwrap()
                .write(&mut ledger)
                .unwrap();
            let Step::Ready(request) = owner
                .prepare_allocation(
                    &mut ledger,
                    &marker,
                    &supplier,
                    &facts,
                    &mut SequenceEntropy(3),
                )
                .unwrap()
            else {
                panic!("maintenance");
            };
            let mut flight = request
                .dispatch(&ledger, journal_worker::Reservation::new().unwrap())
                .unwrap();
            if mode == 1 {
                owner.close();
            }
            let allocated = drain(&mut flight, &mut ledger, &marker);
            assert!(
                ledger.tally_supply().unwrap().windows.is_empty(),
                "allocation has no Generated offer"
            );
            assert_eq!(ledger.nonce_windows().unwrap().windows.len(), 1);
            drop(flight);
            if mode == 2 {
                drop(ledger);
                ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
            }
            if mode == 3 {
                std::thread::sleep(Duration::from_millis(3100));
            }
            if mode == 4 {
                ledger
                    .connection()
                    .execute_batch(
                        "CREATE TEMP TABLE peer_update(value); INSERT INTO peer_update VALUES(1);",
                    )
                    .unwrap();
            }
            if mode == 5 {
                let window = *ledger
                    .nonce_windows()
                    .unwrap()
                    .windows
                    .keys()
                    .next()
                    .unwrap();
                ledger
                    .nonce_window_record(crate::store::nonce_windows::Record::Skipped {
                        window,
                        mask: 1,
                    })
                    .unwrap();
            }
            let result = owner.finish_creation(&mut ledger, &supplier, allocated);
            if mode == 0 || mode == 4 {
                let mut generation = result
                    .unwrap()
                    .dispatch(journal_worker::Reservation::new().unwrap());
                let until = Instant::now() + Duration::from_secs(3);
                loop {
                    match generation.poll(&mut ledger) {
                        Poll::Ready(result) => {
                            assert!(result.unwrap().is_some());
                            break;
                        }
                        Poll::Pending => {
                            assert!(Instant::now() < until);
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                }
                assert_eq!(ledger.tally_supply().unwrap().windows.len(), 1);
            } else {
                assert!(
                    result.is_err(),
                    "old allocation cannot renew its permission"
                );
                assert!(ledger.tally_supply().unwrap().windows.is_empty());
            }
        }
    }
}
