//! Actual blob/journal ordering, ownership and process-death boundaries.
use super::*;
use crate::store::orderings::{journal_worker, DomainFlight, LedgerError};
use std::{
    task::Poll,
    time::{Duration, Instant},
};

fn drain(flight: &mut DomainFlight, ledger: &mut Ledger) -> Result<(), LedgerError> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(ledger) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn tally_domain_async_receipt_requires_original_opening_and_preserves_one_domain() {
    let root = Root::new();
    let foreign = Root::new();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut other = Ledger::open(&foreign.layout(), &mut OsEntropy).unwrap();
    let position = ledger.with_journal_index(|i| Ok(i.next_sequence)).unwrap();
    let write = ledger
        .prepare_nonce_domain(&scope, &owner(), &mut Counter(30))
        .unwrap()
        .unwrap();
    assert!(matches!(
        ledger.nonce_domain(&scope, &owner()),
        Err(LedgerError::Pending)
    ));
    let blobs = crate::store::signing_blobs::Blobs::open(
        &root.layout().signing,
        ledger.history_identity(),
        false,
    )
    .unwrap();
    let secret = Secret::fixture([31; 32]);
    let cipher = secret
        .seal(
            &scope,
            ledger.history_identity(),
            &owner(),
            &mut Counter(31),
        )
        .unwrap();
    let (reference, _) = blobs
        .encode(secret.id(), Kind::NonceDomain, &cipher)
        .unwrap();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = write.dispatch(lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        blobs.read(&reference).is_err(),
        "preparation did not install ciphertext"
    );
    assert!(matches!(
        flight.poll(&mut other),
        Poll::Ready(Err(LedgerError::ContextMismatch))
    ));
    assert!(matches!(flight.poll(&mut ledger), Poll::Pending));
    release.send(()).unwrap();
    drain(&mut flight, &mut ledger).unwrap();
    assert_eq!(
        ledger.nonce_domain(&scope, &owner()).unwrap().unwrap().id(),
        secret.id()
    );
    assert_eq!(blobs.read(&reference).unwrap(), cipher);
    assert!(ledger
        .prepare_nonce_domain(&scope, &owner(), &mut NoEntropy)
        .unwrap()
        .is_none());
    assert_eq!(
        ledger.with_journal_index(|i| Ok(i.next_sequence)).unwrap(),
        position + 1
    );
    assert!(ledger.nonce_windows().unwrap().windows.is_empty());
    assert!(ledger.tally_supply().unwrap().windows.is_empty());
    assert!(matches!(
        flight.poll(&mut ledger),
        Poll::Ready(Err(LedgerError::ReopenRequired))
    ));
    drop(ledger);
    let mut reopened = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    assert!(reopened
        .prepare_nonce_domain(&scope, &owner(), &mut NoEntropy)
        .unwrap()
        .is_none());
    assert_eq!(
        reopened
            .nonce_domain(&scope, &owner())
            .unwrap()
            .unwrap()
            .id(),
        secret.id()
    );
}

#[test]
fn tally_domain_async_abandoned_write_keeps_lease_without_allocating_nonces() {
    let root = Root::new();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let flight = ledger
        .prepare_nonce_domain(&scope, &owner(), &mut Counter(30))
        .unwrap()
        .unwrap()
        .dispatch(lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(flight);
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
    assert_eq!(
        reopened
            .nonce_domain(&scope, &owner())
            .unwrap()
            .unwrap()
            .id(),
        Secret::fixture([31; 32]).id()
    );
    assert!(reopened.nonce_windows().unwrap().windows.is_empty());
    assert!(reopened.tally_supply().unwrap().windows.is_empty());
}

#[test]
fn tally_domain_async_failed_reference_never_adopts_the_orphan_ciphertext() {
    let root = Root::new();
    let layout = root.layout();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = ledger
        .prepare_nonce_domain(&scope, &owner(), &mut Counter(30))
        .unwrap()
        .unwrap()
        .dispatch(lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let blobs =
        crate::store::signing_blobs::Blobs::open(&layout.signing, ledger.history_identity(), false)
            .unwrap();
    let secret = Secret::fixture([31; 32]);
    let cipher = secret
        .seal(
            &scope,
            ledger.history_identity(),
            &owner(),
            &mut Counter(31),
        )
        .unwrap();
    let (reference, _) = blobs
        .encode(secret.id(), Kind::NonceDomain, &cipher)
        .unwrap();
    let held = root.0.join("held-journal");
    std::fs::rename(&layout.log, &held).unwrap();
    release.send(()).unwrap();
    assert_eq!(
        drain(&mut flight, &mut ledger),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(
        blobs.read(&reference).unwrap(),
        cipher,
        "ciphertext must precede the attempted reference"
    );
    assert!(matches!(
        ledger.nonce_domain(&scope, &owner()),
        Err(LedgerError::ReopenRequired)
    ));
    std::fs::rename(&held, &layout.log).unwrap();
    drop(flight);
    drop(ledger);
    let mut reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(reopened.nonce_domain(&scope, &owner()).unwrap().is_none());
    assert!(
        blobs.read(&reference).is_err(),
        "reopen removes an unreferenced object instead of adopting it"
    );
    let fresh = reopened
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(60))
        .unwrap();
    assert_ne!(fresh.id(), secret.id());
    assert!(reopened.nonce_windows().unwrap().windows.is_empty());
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_domain_async_crash_child() {
    let Ok(root) = std::env::var("TALLY_DOMAIN_ASYNC_CHILD_ROOT") else {
        return;
    };
    let layout = StoreLayout::beside(std::path::Path::new(&root), "member");
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let write = ledger
        .prepare_nonce_domain(&scope, &owner(), &mut Counter(30))
        .unwrap()
        .unwrap();
    let mut flight = write.dispatch(journal_worker::Reservation::new().unwrap());
    drain(&mut flight, &mut ledger).unwrap();
    panic!("armed domain cut was not reached");
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_domain_async_process_death_keeps_ciphertext_before_reference_order() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    for cut in [Cut::TallyNonceDomainStored, Cut::TallyNonceDomainRecorded] {
        let root = Root::new();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::nonce_domain::tests::async_domain::tally_domain_async_crash_child",
                "--nocapture",
            ])
            .env("TALLY_DOMAIN_ASYNC_CHILD_ROOT", &root.0)
            .env(Cut::VARIABLE, cut.name())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(9), "{cut:?}");
        let mut reopened = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let domain = reopened.nonce_domain(&scope, &owner()).unwrap();
        assert_eq!(domain.is_some(), cut == Cut::TallyNonceDomainRecorded);
        if let Some(domain) = domain {
            assert_eq!(domain.id(), Secret::fixture([31; 32]).id());
            assert!(reopened
                .prepare_nonce_domain(&scope, &owner(), &mut NoEntropy)
                .unwrap()
                .is_none());
        } else {
            assert_ne!(
                reopened
                    .initialize_nonce_domain(&scope, &owner(), &mut Counter(60))
                    .unwrap()
                    .id(),
                Secret::fixture([31; 32]).id()
            );
        }
        assert!(reopened.nonce_windows().unwrap().windows.is_empty());
        assert!(reopened.tally_supply().unwrap().windows.is_empty());
    }
}
