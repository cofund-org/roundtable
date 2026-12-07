use super::*;
use crate::store::{orderings::journal_worker, LedgerError};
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
fn prepare(
    f: &Fixture,
    lane: journal_worker::Reservation,
) -> (
    Writer,
    tally_signing::Confirming<Link>,
    tally_signing::ConfirmationFlight,
) {
    let (writer, reserved, proof) = f.confirmed_reservation().unwrap();
    let (confirming, flight) = reserved
        .prepare_confirmation(&mut f.ledger.borrow_mut(), proof, lane)
        .unwrap();
    (writer, confirming, flight)
}
fn drain(
    f: &Fixture,
    flight: &mut tally_signing::ConfirmationFlight,
) -> Result<tally_signing::ConfirmedRecord, tally_signing::Error> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(&mut f.ledger.borrow_mut()) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn confirmed_only(ledger: &Ledger, id: [u8; 32]) {
    let act = ledger.fixed_act(id).unwrap();
    assert!(act.result.is_none());
    let state = act.tally.unwrap();
    assert!(state.confirmed.is_some());
    assert_eq!(state.entered, 0);
    assert!(state.saved.is_empty());
}

#[test]
fn tally_private_confirmation_healthy_original_receipt_allows_one_component_for_both_schemes() {
    for scheme in [
        Scheme::Musig2,
        Scheme::Frost,
    ] {
        let f = Fixture::new(scheme, 2, 2, 1);
        let capture = private_entry_observer::Capture::start();
        let (lane, observed, release) = journal_worker::Reservation::gated_once();
        let (_writer, confirming, mut flight) = prepare(&f, lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(!flight.ready());
        assert!(flight.poll(&mut f.ledger.borrow_mut()).is_pending());
        assert!(capture.entries().is_empty());
        release.send(()).unwrap();
        let record = drain(&f, &mut flight).unwrap();
        confirmed_only(&f.ledger.borrow(), id(&f));
        let mut private = confirming.complete(&f.ledger.borrow(), record).unwrap();
        assert!(capture.entries().is_empty());
        let domain = f.domain();
        assert!(private
            .step(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                Signer {
                    source: &factory(&f.rig, 1),
                    domain: &domain
                },
                &chain_view(100, &[100])
            )
            .unwrap()
            .is_some());
        assert_eq!(capture.entries().len(), 1);
        assert!(private
            .step(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                Signer {
                    source: &factory(&f.rig, 1),
                    domain: &domain
                },
                &chain_view(100, &[100])
            )
            .is_err());
        assert_eq!(capture.entries().len(), 1);
    }
}

#[test]
fn tally_private_confirmation_closed_proof_cannot_resume_after_successful_write() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let capture = private_entry_observer::Capture::start();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let (writer, confirming, mut flight) = prepare(&f, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    f.owner.close();
    release.send(()).unwrap();
    let record = drain(&f, &mut flight).unwrap();
    assert!(matches!(
        confirming.complete(&f.ledger.borrow(), record),
        Err(tally_signing::Error::Closed)
    ));
    let act = id(&f);
    confirmed_only(&f.ledger.borrow(), act);
    let layout = f.layout.clone();
    drop(flight);
    drop(writer);
    drop(f);
    let reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
    confirmed_only(&reopened, act);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_private_confirmation_sql_drift_requires_reopen_before_adoption() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let capture = private_entry_observer::Capture::start();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let (writer, confirming, mut flight) = prepare(&f, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    f.ledger
        .borrow()
        .connection()
        .execute_batch(
            "CREATE TEMP TABLE confirmation_drift(x); INSERT INTO confirmation_drift VALUES(1)",
        )
        .unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        drain(&f, &mut flight),
        Err(tally_signing::Error::Store(LedgerError::ReopenRequired))
    ));
    let act = id(&f);
    assert!(f.ledger.borrow().fixed_act(act).is_err());
    let layout = f.layout.clone();
    drop(confirming);
    drop(flight);
    drop(writer);
    drop(f);
    let reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
    confirmed_only(&reopened, act);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_private_confirmation_foreign_opening_cannot_take_receipt() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let foreign = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, confirming, mut flight) =
        prepare(&f, journal_worker::Reservation::new().unwrap());
    assert!(matches!(
        flight.poll(&mut foreign.ledger.borrow_mut()),
        Poll::Ready(Err(tally_signing::Error::Store(
            LedgerError::ContextMismatch
        )))
    ));
    let record = drain(&f, &mut flight).unwrap();
    assert!(confirming.complete(&f.ledger.borrow(), record).is_ok());
    confirmed_only(&f.ledger.borrow(), id(&f));
}

#[test]
fn tally_private_confirmation_adopted_record_cannot_cross_same_history_reopen() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let foreign = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, confirming, mut flight) =
        prepare(&f, journal_worker::Reservation::new().unwrap());
    let record = drain(&f, &mut flight).unwrap();
    let history = f.ledger.borrow().history_identity();
    // Release the original opening while deliberately retaining its live proof.
    // The foreign handle is only a temporary slot filler; never a second owner
    // of the same history and never used to execute this continuation.
    f.ledger.swap(&foreign.ledger);
    drop(foreign);
    let reopened = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert_eq!(reopened.history_identity(), history);
    assert!(matches!(
        confirming.complete(&reopened, record),
        Err(tally_signing::Error::Closed)
    ));
    confirmed_only(&reopened, id(&f));
}

#[test]
fn tally_private_confirmation_lost_receipt_recovers_fact_without_private_entry() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let capture = private_entry_observer::Capture::start();
    let (writer, confirming, mut flight) = prepare(&f, journal_worker::Reservation::new().unwrap());
    let until = Instant::now() + Duration::from_secs(3);
    while !flight.ready() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(flight);
    let act = id(&f);
    assert!(f.ledger.borrow().fixed_act(act).is_err());
    let layout = f.layout.clone();
    drop(confirming);
    drop(writer);
    drop(f);
    let reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
    confirmed_only(&reopened, act);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_private_confirmation_still_requires_current_chain_and_approval_before_entry() {
    for stop_approval in [false, true] {
        let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
        let capture = private_entry_observer::Capture::start();
        let (_writer, confirming, mut flight) =
            prepare(&f, journal_worker::Reservation::new().unwrap());
        let record = drain(&f, &mut flight).unwrap();
        let mut private = confirming.complete(&f.ledger.borrow(), record).unwrap();
        if stop_approval {
            f.ledger
                .borrow_mut()
                .stop_payment_work(&f.checked.manifest.proposal.txid().unwrap())
                .unwrap();
        }
        let view = chain_view(if stop_approval { 100 } else { 10000 }, &[100]);
        assert!(private
            .prepare_enter(&mut f.ledger.borrow_mut(), &f.checked, &view)
            .is_err());
        confirmed_only(&f.ledger.borrow(), id(&f));
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_private_confirmation_rejects_changed_reservation_before_dispatch() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, _reserved, proof) = f.confirmed_reservation().unwrap();
    let act = f.ledger.borrow().fixed_act(id(&f)).unwrap();
    let mut state = act.tally.unwrap();
    state.entered = 1;
    assert!(matches!(
        f.ledger.borrow_mut().prepare_tally_confirm_private(
            &act.plan,
            &state,
            &proof,
            journal_worker::Reservation::new().unwrap()
        ),
        Err(LedgerError::ContextMismatch)
    ));
    let act = f.ledger.borrow().fixed_act(id(&f)).unwrap();
    assert!(act.tally.unwrap().confirmed.is_none());
}
