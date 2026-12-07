use super::*;
use crate::{
    runtime::{
        identity::{OperationId, OperationKey, OwnerGeneration, Scope as RuntimeScope},
        time::Deadline,
        SharedClock,
    },
    socket::hub::Authority,
    store::orderings::{
        nonce_domain_read::{DomainObservation, DomainRead, Reader},
        LedgerError,
    },
};
use std::{
    task::Poll,
    time::{Duration, Instant},
};

fn setup() -> (Root, Ledger, Scope) {
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    ledger
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(30))
        .unwrap();
    (root, ledger, scope)
}
fn start(
    ledger: &Ledger,
    scope: &Scope,
    reader: Reader,
    authority: Authority,
    clock: SharedClock,
) -> DomainRead {
    let operation = OperationKey::new(
        RuntimeScope::new(
            crate::Network::Regtest,
            scope.wallet,
            scope.owner,
            ledger.history_identity(),
        )
        .unwrap(),
        OwnerGeneration::from_fresh_id([4; 32]).unwrap(),
        OperationId::from_id([5; 32]).unwrap(),
    );
    let deadline =
        Deadline::after(clock.sample().unwrap().monotonic, Duration::from_secs(10)).unwrap();
    ledger
        .read_nonce_domain(
            scope,
            operation,
            b"exact-plan-and-component",
            authority,
            clock,
            deadline,
            reader,
        )
        .unwrap()
}
fn drain(read: &mut DomainRead, ledger: &Ledger) -> Result<DomainObservation, LedgerError> {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        match read.poll(ledger) {
            Poll::Ready(value) => return value,
            Poll::Pending => {
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn tally_domain_read_healthy_restart_reuses_exact_secret_without_writes() {
    let (root, ledger, scope) = setup();
    let expected = ledger.nonce_domain(&scope, &owner()).unwrap().unwrap().id();
    let sequence = ledger.with_journal_index(|i| Ok(i.next_sequence)).unwrap();
    drop(ledger);
    let ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let barriers = ledger.barriers().count();
    let mut read = start(
        &ledger,
        &scope,
        Reader::new().unwrap(),
        Authority::adopted(),
        SharedClock::new().unwrap(),
    );
    let observation = drain(&mut read, &ledger).unwrap();
    assert_eq!(
        observation.open(&ledger, &scope, &owner()).unwrap().id(),
        expected
    );
    assert_eq!(
        ledger.with_journal_index(|i| Ok(i.next_sequence)).unwrap(),
        sequence
    );
    assert_eq!(ledger.barriers().count(), barriers);
    assert!(ledger.nonce_windows().unwrap().windows.is_empty());
    assert!(matches!(read.poll(&ledger), Poll::Ready(Err(_))));
}

#[test]
fn tally_domain_read_cannot_cross_opening_scope_or_custody() {
    for mode in 0..3 {
        let (_root, ledger, scope) = setup();
        let mut read = start(
            &ledger,
            &scope,
            Reader::new().unwrap(),
            Authority::adopted(),
            SharedClock::new().unwrap(),
        );
        let observation = drain(&mut read, &ledger).unwrap();
        match mode {
            0 => {
                let (_other, foreign, _) = setup();
                assert!(observation.open(&foreign, &scope, &owner()).is_err());
            }
            1 => {
                let mut other = scope.clone();
                other.history[0] ^= 1;
                assert!(observation.open(&ledger, &other, &owner()).is_err());
            }
            _ => {
                assert!(observation
                    .open(&ledger, &scope, &SecretKey::from_slice(&[7; 32]).unwrap())
                    .is_err());
            }
        }
        assert!(ledger.nonce_domain(&scope, &owner()).unwrap().is_some());
    }
}

#[test]
fn tally_domain_read_held_revision_revocation_and_deadline_refuse_without_poisoning() {
    for mode in 0..4 {
        let (_root, ledger, scope) = setup();
        let authority = Authority::adopted();
        let clock = SharedClock::new().unwrap();
        let (reader, observed, release) = Reader::gated();
        let mut read = start(&ledger, &scope, reader, authority.clone(), clock.clone());
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..10 {
            assert!(!read.ready());
            assert!(matches!(read.poll(&ledger), Poll::Pending));
        }
        match mode {
            0 => ledger
                .connection()
                .execute_batch("CREATE TABLE read_revision_probe (v INTEGER)")
                .unwrap(),
            1 => authority.revoke(),
            2 => clock.advance_for_test(Duration::from_secs(20)),
            _ => clock.invalidate().unwrap(),
        }
        release.send(()).unwrap();
        assert!(drain(&mut read, &ledger).is_err());
        assert!(ledger.nonce_domain(&scope, &owner()).unwrap().is_some());
    }
}

#[test]
fn tally_domain_read_rechecks_revision_and_authority_after_adoption() {
    for mode in 0..2 {
        let (_root, ledger, scope) = setup();
        let authority = Authority::adopted();
        let mut read = start(
            &ledger,
            &scope,
            Reader::new().unwrap(),
            authority.clone(),
            SharedClock::new().unwrap(),
        );
        let observation = drain(&mut read, &ledger).unwrap();
        if mode == 0 {
            ledger.connection().execute_batch("CREATE TABLE read_revision_probe (v INTEGER); INSERT INTO read_revision_probe VALUES (1)").unwrap();
        } else {
            authority.revoke();
        }
        assert!(observation.open(&ledger, &scope, &owner()).is_err());
        assert!(ledger.nonce_domain(&scope, &owner()).unwrap().is_some());
    }
}

#[test]
fn tally_domain_read_drop_retains_original_lease_until_worker_stops() {
    let (root, ledger, scope) = setup();
    let (reader, observed, release) = Reader::gated();
    let read = start(
        &ledger,
        &scope,
        reader,
        Authority::adopted(),
        SharedClock::new().unwrap(),
    );
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(read);
    drop(ledger);
    assert!(matches!(
        Ledger::open(&root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    let end = Instant::now() + Duration::from_secs(3);
    let ledger = loop {
        match Ledger::open(&root.layout(), &mut OsEntropy) {
            Ok(ledger) => break ledger,
            Err(crate::store::open::OpenRefusal::AlreadyLeased) => {
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("unexpected refusal: {error:?}"),
        }
    };
    assert!(ledger.nonce_domain(&scope, &owner()).unwrap().is_some());
}

#[test]
fn tally_domain_read_missing_and_corrupt_object_refuse_without_replacement() {
    for missing in [false, true] {
        let (root, mut ledger, scope) = setup();
        let record = ledger
            .with_journal_index(|i| Ok(i.nonce_domains.domains[&scope.id()].clone()))
            .unwrap();
        let (reader, observed, release) = Reader::gated();
        let mut read = start(
            &ledger,
            &scope,
            reader,
            Authority::adopted(),
            SharedClock::new().unwrap(),
        );
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        let file = root
            .layout()
            .signing
            .join("objects")
            .join(crate::socket::event::lower_hex(&record.sealed.digest));
        if missing {
            std::fs::remove_file(file).unwrap();
        } else {
            std::fs::write(file, vec![0; record.sealed.length as usize]).unwrap();
        }
        release.send(()).unwrap();
        assert!(drain(&mut read, &ledger).is_err());
        assert!(ledger
            .prepare_nonce_domain(&scope, &owner(), &mut Counter(50))
            .is_err());
        assert_eq!(
            ledger
                .with_journal_index(|i| Ok(i.nonce_domains.domains[&scope.id()].clone()))
                .unwrap(),
            record
        );
    }
}

#[test]
fn tally_domain_read_pool_is_bounded_and_independent_of_reserved_save_workers() {
    let (_root, ledger, scope) = setup();
    let until = Instant::now() + Duration::from_secs(3);
    let mut writers = Vec::new();
    while writers.len() < 4 {
        match crate::store::orderings::journal_worker::Reservation::new() {
            Ok(lane) => writers.push(lane),
            Err(LedgerError::Capacity) => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("unexpected failure: {error:?}"),
        }
    }
    let mut reads = Vec::new();
    for _ in 0..4 {
        let (reader, observed, release) = Reader::gated();
        let read = start(
            &ledger,
            &scope,
            reader,
            Authority::adopted(),
            SharedClock::new().unwrap(),
        );
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        reads.push((read, release));
    }
    assert!(matches!(Reader::new(), Err(LedgerError::Capacity)));
    for (mut read, release) in reads {
        release.send(()).unwrap();
        assert!(drain(&mut read, &ledger)
            .unwrap()
            .open(&ledger, &scope, &owner())
            .is_ok());
    }
    assert_eq!(writers.len(), 4);
}

#[test]
fn tally_domain_read_absence_can_initialize_once_but_never_supplies_signing_material() {
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut read = start(
        &ledger,
        &scope,
        Reader::new().unwrap(),
        Authority::adopted(),
        SharedClock::new().unwrap(),
    );
    assert!(drain(&mut read, &ledger)
        .unwrap()
        .open(&ledger, &scope, &owner())
        .is_err());
    let mut read = start(
        &ledger,
        &scope,
        Reader::new().unwrap(),
        Authority::adopted(),
        SharedClock::new().unwrap(),
    );
    let observation = drain(&mut read, &ledger).unwrap();
    let write = match ledger
        .prepare_observed_nonce_domain(&scope, &owner(), observation, &mut Counter(30))
        .unwrap()
    {
        crate::store::orderings::DomainPreparation::Initialize(write) => write,
        _ => panic!("absence is not an existing secret"),
    };
    write.write(&mut ledger).unwrap();
    let expected = ledger.nonce_domain(&scope, &owner()).unwrap().unwrap().id();
    let sequence = ledger.with_journal_index(|i| Ok(i.next_sequence)).unwrap();
    let mut read = start(
        &ledger,
        &scope,
        Reader::new().unwrap(),
        Authority::adopted(),
        SharedClock::new().unwrap(),
    );
    let observation = drain(&mut read, &ledger).unwrap();
    match ledger
        .prepare_observed_nonce_domain(&scope, &owner(), observation, &mut NoEntropy)
        .unwrap()
    {
        crate::store::orderings::DomainPreparation::Existing(secret) => {
            assert_eq!(secret.id(), expected)
        }
        _ => panic!("an existing domain must not be replaced"),
    }
    assert_eq!(
        ledger.with_journal_index(|i| Ok(i.next_sequence)).unwrap(),
        sequence
    );
    assert!(ledger.nonce_windows().unwrap().windows.is_empty());
    assert!(ledger.tally_supply().unwrap().windows.is_empty());
}

#[test]
fn tally_domain_read_stale_absence_and_wrong_initializing_key_cannot_replace_a_domain() {
    for replaced in [false, true] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let scope = Scope::from_policy(&policy(), 1).unwrap();
        let (reader, observed, release) = Reader::gated();
        let mut read = start(
            &ledger,
            &scope,
            reader,
            Authority::adopted(),
            SharedClock::new().unwrap(),
        );
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        let expected = if replaced {
            Some(
                ledger
                    .initialize_nonce_domain(&scope, &owner(), &mut Counter(30))
                    .unwrap()
                    .id(),
            )
        } else {
            None
        };
        release.send(()).unwrap();
        if replaced {
            assert!(drain(&mut read, &ledger).is_err());
        } else {
            let observation = drain(&mut read, &ledger).unwrap();
            assert!(ledger
                .prepare_observed_nonce_domain(
                    &scope,
                    &SecretKey::from_slice(&[7; 32]).unwrap(),
                    observation,
                    &mut Counter(40)
                )
                .is_err());
        }
        assert_eq!(
            ledger
                .nonce_domain(&scope, &owner())
                .unwrap()
                .map(|secret| secret.id()),
            expected
        );
    }
}
