//! Real journal/marker boundaries; no live Creation comes back from stored rows.
use super::*;
use crate::store::orderings::{journal_worker, LedgerError};
use std::{
    task::Poll,
    time::{Duration, Instant},
};

// These cases start at the Generated boundary. Domain-specific cases exercise
// the earlier asynchronous ciphertext/reference duty separately.
fn prepare_generation(
    owner: &Owner,
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    supplier: &Supplier<'_, '_>,
    facts: CreationFacts,
    entropy: &mut impl Entropy,
) -> Result<crate::table::tally_supply::Generation, crate::table::tally_supply::Error> {
    if let Some(write) = owner.prepare_domain(ledger, supplier, &facts, entropy)? {
        write.write(ledger)?;
    }
    match owner.prepare_creation(ledger, marker, supplier, &facts, entropy)? {
        crate::table::tally_supply::Step::Ready(generation) => Ok(generation),
        crate::table::tally_supply::Step::Maintenance(_) => {
            Err(crate::table::tally_supply::Error::Binding)
        }
    }
}

fn drain_generation(
    flight: &mut crate::table::tally_supply::GenerationFlight,
    ledger: &mut Ledger,
) -> Option<Creation> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(ledger) {
            Poll::Ready(result) => return result.unwrap(),
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn tally_domain_async_generation_refuses_before_domain_is_recorded() {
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
        let scope = crate::store::nonce_domain::Scope::from_policy(&p, 1).unwrap();
        assert!(owner
            .prepare_creation(
                &mut ledger,
                &marker,
                &supplier,
                &facts(2, 100),
                &mut SequenceEntropy(10)
            )
            .is_err());
        assert!(ledger
            .nonce_domain(&scope, supplier.seal)
            .unwrap()
            .is_none());
        assert!(ledger.nonce_windows().unwrap().windows.is_empty());
        assert!(ledger.tally_supply().unwrap().windows.is_empty());
        let write = owner
            .prepare_domain(
                &mut ledger,
                &supplier,
                &facts(2, 100),
                &mut SequenceEntropy(20),
            )
            .unwrap()
            .unwrap();
        let (lane, observed, release) = journal_worker::Reservation::gated();
        let mut flight = write.dispatch(lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(owner
            .prepare_creation(
                &mut ledger,
                &marker,
                &supplier,
                &facts(2, 100),
                &mut SequenceEntropy(30)
            )
            .is_err());
        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            match flight.poll(&mut ledger) {
                Poll::Ready(result) => {
                    result.unwrap();
                    break;
                }
                Poll::Pending => {
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert!(ledger.nonce_windows().unwrap().windows.is_empty());
        let domain = ledger
            .nonce_domain(&scope, supplier.seal)
            .unwrap()
            .unwrap()
            .id();
        let crate::table::tally_supply::Step::Ready(generation) = owner
            .prepare_creation(
                &mut ledger,
                &marker,
                &supplier,
                &facts(2, 100),
                &mut SequenceEntropy(40),
            )
            .unwrap()
        else {
            panic!("fresh supply unexpectedly required maintenance");
        };
        let mut generation = generation.dispatch(journal_worker::Reservation::new().unwrap());
        let creation = drain_generation(&mut generation, &mut ledger).unwrap();
        assert_eq!(creation.offer().header.domain, domain);
        assert!(owner.accepts_creation(&ledger, &creation));
        assert_eq!(ledger.nonce_windows().unwrap().windows.len(), 1);
    }
}

#[test]
fn tally_supply_async_generation_requires_the_original_receipt_before_checkpoint_naming() {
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
        let other = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut foreign = Ledger::open(&other.layout(), &mut OsEntropy).unwrap();
        let marker = MemoryMarker::default();
        let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
        let (lane, observed, release) = journal_worker::Reservation::gated();
        let generation = prepare_generation(
            &owner,
            &mut ledger,
            &marker,
            &supplier,
            facts(2, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
        assert!(matches!(ledger.tally_supply(), Err(LedgerError::Pending)));
        let mut flight = generation.dispatch(lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(
            flight.poll(&mut foreign),
            Poll::Ready(Err(crate::table::tally_supply::Error::Storage(
                LedgerError::ContextMismatch
            )))
        ));
        assert!(matches!(flight.poll(&mut ledger), Poll::Pending));
        assert!(owner
            .next_checkpoint(&ledger, &p, 1, &[], 1_700_000_000, &mut SequenceEntropy(90))
            .is_err());
        release.send(()).unwrap();
        let creation = drain_generation(&mut flight, &mut ledger).unwrap();
        assert!(owner.accepts_creation(&ledger, &creation));
        let id = creation.offer().header.id().unwrap();
        let supply = ledger.tally_supply().unwrap();
        assert_eq!(supply.windows.len(), 1);
        assert!(supply.windows[&id].activated.is_none());
        let checkpoint = owner
            .next_checkpoint(
                &ledger,
                &p,
                1,
                &[&creation],
                1_700_000_000,
                &mut SequenceEntropy(100),
            )
            .unwrap();
        assert_eq!(checkpoint.windows.len(), 1);
        assert_eq!(checkpoint.windows[0].header, id);
        assert!(matches!(flight.poll(&mut ledger), Poll::Ready(Err(_))));
        assert_eq!(ledger.tally_supply().unwrap(), supply);
    }
}

#[test]
fn tally_supply_async_late_generation_records_the_fact_without_reviving_creation() {
    let rig = fixture(Scheme::Musig2, 3, 3, 0, 1);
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
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = prepare_generation(
        &owner,
        &mut ledger,
        &marker,
        &supplier,
        facts(2, 100),
        &mut SequenceEntropy(10),
    )
    .unwrap()
    .dispatch(lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    owner.close();
    release.send(()).unwrap();
    assert!(drain_generation(&mut flight, &mut ledger).is_none());
    let old = ledger.tally_supply().unwrap();
    assert_eq!(old.windows.len(), 1);
    let old_id = *old.windows.keys().next().unwrap();
    assert!(old.windows[&old_id].activated.is_none());
    drop(flight);
    drop(ledger);
    let mut reopened = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let fresh = Owner::new(&mut SequenceEntropy(200)).unwrap();
    let creation = fresh
        .create(
            &mut reopened,
            &marker,
            &supplier,
            facts(2, 100),
            &mut SequenceEntropy(30),
        )
        .unwrap();
    assert_ne!(creation.offer().header.id().unwrap(), old_id);
    assert!(reopened.tally_supply().unwrap().windows[&old_id].retired);
}

#[test]
fn tally_supply_async_abandoned_generation_keeps_the_native_lease_through_write() {
    let rig = fixture(Scheme::Musig2, 3, 3, 0, 1);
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
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let flight = prepare_generation(
        &owner,
        &mut ledger,
        &marker,
        &supplier,
        facts(2, 100),
        &mut SequenceEntropy(10),
    )
    .unwrap()
    .dispatch(lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(flight);
    drop(owner);
    drop(ledger);
    assert!(matches!(
        Ledger::open(&root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    let reopened = loop {
        match Ledger::open(&root.layout(), &mut OsEntropy) {
            Ok(ledger) => break ledger,
            Err(crate::store::open::OpenRefusal::AlreadyLeased) => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("unexpected reopen failure: {error:?}"),
        }
    };
    let supply = reopened.tally_supply().unwrap();
    assert_eq!(supply.windows.len(), 1);
    assert!(supply.windows.values().all(|w| w.activated.is_none()));
}

#[test]
fn tally_supply_async_failed_generation_requires_reopen_and_never_returns_creation() {
    let rig = fixture(Scheme::Musig2, 3, 3, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let layout = root.layout();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = prepare_generation(
        &owner,
        &mut ledger,
        &marker,
        &supplier,
        facts(2, 100),
        &mut SequenceEntropy(10),
    )
    .unwrap()
    .dispatch(lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let held = root.0.join("held-journal");
    std::fs::rename(&layout.log, &held).unwrap();
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(&mut ledger) {
            Poll::Ready(Err(crate::table::tally_supply::Error::Storage(
                LedgerError::ReopenRequired,
            ))) => break,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
            _ => panic!("failed append must not return a creation token"),
        }
    }
    assert!(matches!(
        ledger.tally_supply(),
        Err(LedgerError::ReopenRequired)
    ));
    std::fs::rename(&held, &layout.log).unwrap();
    drop(flight);
    drop(ledger);
    let reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(reopened.tally_supply().unwrap().windows.is_empty());
    assert_eq!(
        reopened.nonce_windows().unwrap().windows.len(),
        1,
        "the interrupted allocation prefix remains unavailable"
    );
}
