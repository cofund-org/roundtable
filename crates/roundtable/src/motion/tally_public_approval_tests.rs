use super::*;
use crate::store::{
    fixed_acts::Act,
    orderings::{journal_worker, FixedApprovalFlight},
    LedgerError,
};
use std::{
    task::Poll,
    time::{Duration, Instant},
};

fn id(f: &Fixture) -> [u8; 32] {
    f.checked
        .plan(1, &own_groups(&f.checked, 1))
        .unwrap()
        .id()
        .unwrap()
}
fn component<T>(mut poll: impl FnMut() -> Poll<Result<T, tally_signing::Error>>) -> T {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match poll() {
            Poll::Ready(result) => return result.unwrap(),
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn saved(f: &Fixture) -> usize {
    let (_writer, mut private) = f.confirmed_private().unwrap();
    let count = f
        .ledger
        .borrow()
        .fixed_act(id(f))
        .unwrap()
        .tally
        .unwrap()
        .components
        .len();
    let domain = f.domain();
    for ordinal in 0..count {
        f.ledger
            .borrow()
            .musig2_chain_checked(f.checked.manifest.proposal.txid().unwrap(), true);
        let mut entering = private
            .prepare_enter(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                &chain_view(100, &[100]),
            )
            .unwrap()
            .dispatch(journal_worker::Reservation::new().unwrap());
        let (written, lane) = component(|| entering.poll());
        let entered = private
            .complete_enter(&mut f.ledger.borrow_mut(), written)
            .unwrap();
        let computed = private
            .compute(
                &f.ledger.borrow(),
                &f.checked,
                Signer {
                    source: &factory(&f.rig, 1),
                    domain: &domain,
                },
                &chain_view(100, &[100]),
                entered,
            )
            .unwrap();
        let mut saving = private
            .prepare_save(&mut f.ledger.borrow_mut(), computed)
            .unwrap()
            .dispatch(lane);
        let (written, _lane) = component(|| saving.poll());
        let fact = written
            .complete(&mut f.ledger.borrow_mut())
            .unwrap_or_else(|_| panic!("component save"));
        assert_eq!(
            private
                .accept_saved_component(&mut f.ledger.borrow_mut(), fact)
                .unwrap(),
            ordinal + 1 == count
        );
    }
    let act = f.ledger.borrow().fixed_act(id(f)).unwrap();
    assert!(act.result.is_none() && act.tally.unwrap().complete());
    count
}
fn prepare(
    ledger: &mut Ledger,
    checked: &Checked,
    lane: journal_worker::Reservation,
) -> FixedApprovalFlight {
    let tally_signing::Recovery::Unsaved { id, approval } =
        tally_signing::inspect_complete(ledger, checked, 1, &own_groups(checked, 1)).unwrap()
    else {
        panic!("complete unsaved vector");
    };
    ledger.prepare_fixed_approval(id, &approval, lane).unwrap()
}
fn drain(ledger: &mut Ledger, flight: &mut FixedApprovalFlight) -> Result<Act, LedgerError> {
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
fn verify(ledger: &Ledger, checked: &Checked) -> Act {
    let tally_signing::Recovery::Ready(act) =
        tally_signing::inspect_complete(ledger, checked, 1, &own_groups(checked, 1)).unwrap()
    else {
        panic!("stored complete approval");
    };
    assert!(act.tally.as_ref().unwrap().complete());
    act
}

#[test]
fn tally_public_approval_healthy_both_schemes_remain_public_after_owner_loss() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t) = if scheme == Scheme::Musig2 {
            (2, 2)
        } else {
            (5, 3)
        };
        let f = Fixture::new(scheme, n, t, 2);
        saved(&f);
        let capture = private_entry_observer::Capture::start();
        f.owner.close();
        let (lane, observed, release) = journal_worker::Reservation::gated_once();
        let mut flight = prepare(&mut f.ledger.borrow_mut(), &f.checked, lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(!flight.ready());
        assert!(flight.poll(&mut f.ledger.borrow_mut()).is_pending());
        release.send(()).unwrap();
        let act = drain(&mut f.ledger.borrow_mut(), &mut flight).unwrap();
        assert_eq!(act, verify(&f.ledger.borrow(), &f.checked));
        assert!(flight.poll(&mut f.ledger.borrow_mut()).is_ready());
        assert!(capture.entries().is_empty());
    }
}
#[test]
fn tally_public_approval_sql_drift_refuses_adoption_but_reopen_recovers_exact_vector() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 2);
    saved(&f);
    let capture = private_entry_observer::Capture::start();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut flight = prepare(&mut f.ledger.borrow_mut(), &f.checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    f.ledger
        .borrow()
        .connection()
        .execute_batch("CREATE TEMP TABLE public_drift(x); INSERT INTO public_drift VALUES(1)")
        .unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        drain(&mut f.ledger.borrow_mut(), &mut flight),
        Err(LedgerError::ReopenRequired)
    ));
    drop(flight);
    let f = f.reopen(None, None);
    verify(&f.ledger.borrow(), &f.checked);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_public_approval_foreign_opening_cannot_consume_original_receipt() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    saved(&f);
    let foreign = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let mut flight = prepare(
        &mut f.ledger.borrow_mut(),
        &f.checked,
        journal_worker::Reservation::new().unwrap(),
    );
    assert!(matches!(
        flight.poll(&mut foreign.ledger.borrow_mut()),
        Poll::Ready(Err(LedgerError::ContextMismatch))
    ));
    drain(&mut f.ledger.borrow_mut(), &mut flight).unwrap();
    verify(&f.ledger.borrow(), &f.checked);
}
#[test]
fn tally_public_approval_lost_receipt_requires_reopen_and_never_resigns() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    saved(&f);
    let capture = private_entry_observer::Capture::start();
    let mut flight = prepare(
        &mut f.ledger.borrow_mut(),
        &f.checked,
        journal_worker::Reservation::new().unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(3);
    while !flight.ready() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(flight);
    assert!(f.ledger.borrow().ensure_usable().is_err());
    let f = f.reopen(None, None);
    verify(&f.ledger.borrow(), &f.checked);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_public_approval_failed_worker_retains_saved_vector_for_public_retry() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    saved(&f);
    let capture = private_entry_observer::Capture::start();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut flight = prepare(&mut f.ledger.borrow_mut(), &f.checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(release);
    assert!(matches!(
        drain(&mut f.ledger.borrow_mut(), &mut flight),
        Err(LedgerError::ReopenRequired)
    ));
    drop(flight);
    let f = f.reopen(None, None);
    let mut retry = prepare(
        &mut f.ledger.borrow_mut(),
        &f.checked,
        journal_worker::Reservation::new().unwrap(),
    );
    drain(&mut f.ledger.borrow_mut(), &mut retry).unwrap();
    verify(&f.ledger.borrow(), &f.checked);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_public_approval_incomplete_vector_never_starts_an_approval_write() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 2);
    assert!(f.sign_components(1).unwrap().is_none());
    let capture = private_entry_observer::Capture::start();
    assert!(matches!(
        tally_signing::inspect_complete(
            &f.ledger.borrow(),
            &f.checked,
            1,
            &own_groups(&f.checked, 1)
        )
        .unwrap(),
        tally_signing::Recovery::Incomplete
    ));
    assert!(f
        .ledger
        .borrow()
        .fixed_act(id(&f))
        .unwrap()
        .result
        .is_none());
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_public_approval_ready_probe_performs_no_sql_or_journal_io() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    saved(&f);
    let mut flight = prepare(
        &mut f.ledger.borrow_mut(),
        &f.checked,
        journal_worker::Reservation::new().unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(3);
    while !flight.ready() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    // This helper denies SQL and temporarily hides the original journal name.
    receipt_tests::without_store_io(&f, || {
        for _ in 0..100 {
            assert!(flight.ready());
        }
    });
    drain(&mut f.ledger.borrow_mut(), &mut flight).unwrap();
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_public_approval_crash_child() {
    let Some(info) = std::env::var_os("TALLY_PUBLIC_APPROVAL_CHILD_INFO") else {
        return;
    };
    let scheme = if std::env::var("TALLY_PUBLIC_APPROVAL_CHILD_SCHEME").as_deref() == Ok("frost") {
        Scheme::Frost
    } else {
        Scheme::Musig2
    };
    let (n, t) = if scheme == Scheme::Musig2 {
        (2, 2)
    } else {
        (5, 3)
    };
    let f = Fixture::new(scheme, n, t, 2);
    saved(&f);
    std::fs::write(
        info,
        f.layout
            .database
            .parent()
            .unwrap()
            .to_string_lossy()
            .as_bytes(),
    )
    .unwrap();
    let mut flight = prepare(
        &mut f.ledger.borrow_mut(),
        &f.checked,
        journal_worker::Reservation::new().unwrap(),
    );
    drain(&mut f.ledger.borrow_mut(), &mut flight).unwrap();
    panic!("requested public approval cut was not reached");
}
#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_public_approval_process_death_preserves_file_before_reference_and_saved_vector() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t, count) = if scheme == Scheme::Musig2 {
            (2, 2, 2)
        } else {
            (5, 3, 6)
        };
        for cut in [
            Cut::FixedApprovalSlotSynced,
            Cut::FixedApprovalInstalled,
            Cut::FixedAfterApprovalSaved,
        ] {
            let tag = format!(
                "tally-public-approval-{}-{}-{}",
                std::process::id(),
                n,
                cut.name()
            );
            let info = std::env::temp_dir().join(format!("{tag}.root"));
            let trace = std::env::temp_dir().join(format!("{tag}.entries"));
            let status=Command::new(std::env::current_exe().unwrap())
                .args(["--exact","motion::signing_context::tests::tally_private_tests::public_approval_tests::tally_public_approval_crash_child","--nocapture"])
                .env("TALLY_PUBLIC_APPROVAL_CHILD_INFO",&info)
                .env("TALLY_PUBLIC_APPROVAL_CHILD_SCHEME",if scheme==Scheme::Frost {"frost"} else {"musig2"})
                .env("TALLY_PRIVATE_ENTRY_LOG",&trace).env(Cut::VARIABLE,cut.name())
                .stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
            // These established fixed-approval cuts use abort (SIGABRT),
            // without unwinding; the Tally-only cuts use SIGKILL instead.
            assert_eq!(status.signal(), Some(6), "{scheme:?} {cut:?}");
            assert_eq!(
                std::fs::read_to_string(&trace)
                    .unwrap()
                    .lines()
                    .filter(|l| l.starts_with("1:"))
                    .count(),
                count
            );
            let root = std::path::PathBuf::from(std::fs::read_to_string(&info).unwrap());
            let layout = StoreLayout::beside(&root, "member");
            let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            let act = ledger
                .fixed_test_journal()
                .fixed_acts
                .acts
                .values()
                .find(|a| a.tally_profile)
                .unwrap()
                .clone();
            assert_eq!(act.tally.as_ref().unwrap().saved.len(), count);
            assert_eq!(act.result.is_some(), cut == Cut::FixedAfterApprovalSaved);
            let rig = fixture(scheme, n, t, 0, 2);
            let policy = super::tally_supply_tests::policy(&rig);
            let manifest = Manifest::decode(&ledger.fixed_read(&act.manifest).unwrap()).unwrap();
            let checked = rig.context.check_tally(manifest, 0, &policy).unwrap();
            let capture = private_entry_observer::Capture::start();
            if act.result.is_none() {
                let mut flight = prepare(
                    &mut ledger,
                    &checked,
                    journal_worker::Reservation::new().unwrap(),
                );
                drain(&mut ledger, &mut flight).unwrap();
            }
            let recovered = verify(&ledger, &checked);
            assert_eq!(recovered.tally, act.tally);
            assert!(capture.entries().is_empty());
            assert!(ledger.checkpoint_journal_for_test().unwrap());
            drop(ledger);
            let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            assert_eq!(verify(&ledger, &checked), recovered);
            drop(ledger);
            std::fs::remove_file(info).unwrap();
            std::fs::remove_file(trace).unwrap();
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}

#[path = "tally_saved_approval_tests.rs"]
mod inspection_tests;
