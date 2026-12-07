use super::*;
use crate::store::LedgerError;

fn binding(
    f: &Fixture,
    exchange: &Exchange<Link>,
    view: &crate::table::tally_chain::View,
    lane: journal_worker::Reservation,
) -> tally_signing::BindingFlight {
    let mut preparation = prepare(f, exchange, view, lane);
    let reconciled = drain(f, exchange, &mut preparation).unwrap().unwrap();
    let domain = f.domain();
    reconciled
        .bind(
            &mut f.ledger.borrow_mut(),
            exchange,
            &f.checked,
            &own_groups(&f.checked, 1),
            view,
            &domain,
        )
        .unwrap()
}
fn complete(
    f: &Fixture,
    exchange: Option<&Exchange<Link>>,
    view: Option<&crate::table::tally_chain::View>,
    flight: &mut tally_signing::BindingFlight,
) -> Result<Option<tally_signing::ReservationFlight>, tally_signing::Error> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(&mut f.ledger.borrow_mut(), exchange, view) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn id(f: &Fixture) -> [u8; 32] {
    f.checked
        .plan(1, &own_groups(&f.checked, 1))
        .unwrap()
        .id()
        .unwrap()
}
fn bound_only(ledger: &Ledger, id: [u8; 32]) {
    let act = ledger.fixed_act(id).unwrap();
    let state = act.tally.unwrap();
    assert!(state.confirmed.is_none());
    assert_eq!(state.entered, 0);
    assert!(state.saved.is_empty());
    let windows = ledger.nonce_windows().unwrap();
    for binding in state.bindings {
        assert!(windows.windows[&binding.allocation].claims.is_empty());
        assert_eq!(windows.windows[&binding.allocation].used(), 0);
    }
}

#[test]
fn tally_binding_close_during_write_keeps_bound_but_cannot_restore_continuation() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let act = id(&f);
    let capture = private_entry_observer::Capture::start();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut flight = binding(&f, &exchange, &view, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!flight.ready());
    assert!(flight
        .poll(&mut f.ledger.borrow_mut(), Some(&exchange), Some(&view))
        .is_pending());
    f.owner.close();
    release.send(()).unwrap();
    assert!(complete(&f, Some(&exchange), Some(&view), &mut flight)
        .unwrap()
        .is_none());
    bound_only(&f.ledger.borrow(), act);
    for (window, _) in allocations(&f) {
        assert_eq!(
            f.marker
                .read(window_key(f.ledger.borrow().history_identity(), window))
                .unwrap(),
            Some(0)
        );
    }
    drop(flight);
    let layout = f.layout.clone();
    drop(exchange);
    drop(_writer);
    drop(f);
    let reopened = Ledger::open(&layout, &mut SequenceEntropy(55)).unwrap();
    bound_only(&reopened, act);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_binding_foreign_opening_cannot_steal_original_receipt() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let foreign = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let mut flight = binding(
        &f,
        &exchange,
        &view,
        journal_worker::Reservation::new().unwrap(),
    );
    assert!(matches!(
        flight.poll(
            &mut foreign.ledger.borrow_mut(),
            Some(&exchange),
            Some(&view)
        ),
        Poll::Ready(Err(tally_signing::Error::Store(
            LedgerError::ContextMismatch
        )))
    ));
    assert!(complete(&f, Some(&exchange), Some(&view), &mut flight)
        .unwrap()
        .is_some());
    bound_only(&f.ledger.borrow(), id(&f));
    no_binding_or_claims(&foreign);
}

#[test]
fn tally_binding_sql_change_before_receipt_adoption_requires_reopen() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let act = id(&f);
    let capture = private_entry_observer::Capture::start();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut flight = binding(&f, &exchange, &view, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    f.ledger
        .borrow()
        .connection()
        .execute_batch("CREATE TEMP TABLE binding_drift(x); INSERT INTO binding_drift VALUES(1)")
        .unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        complete(&f, Some(&exchange), Some(&view), &mut flight),
        Err(tally_signing::Error::Store(LedgerError::ReopenRequired))
    ));
    assert!(f.ledger.borrow().fixed_act(act).is_err());
    drop(flight);
    let layout = f.layout.clone();
    drop(exchange);
    drop(_writer);
    drop(f);
    let reopened = Ledger::open(&layout, &mut SequenceEntropy(55)).unwrap();
    bound_only(&reopened, act);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_binding_adoption_rechecks_original_and_current_chain_before_claims() {
    for mode in 0..3 {
        let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
        let (_writer, exchange) = recovered(&f);
        let view = chain_view(100, &[100]);
        let capture = private_entry_observer::Capture::start();
        let (lane, observed, release) = journal_worker::Reservation::gated_once();
        let mut flight = binding(&f, &exchange, &view, lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        if mode == 2 {
            std::thread::sleep(Duration::from_millis(3100));
        }
        let current = chain_view(if mode == 1 { 10000 } else { 100 }, &[100]);
        release.send(()).unwrap();
        assert!(matches!(
            complete(
                &f,
                Some(&exchange),
                (mode != 0).then_some(&current),
                &mut flight
            ),
            Err(tally_signing::Error::Chain)
        ));
        bound_only(&f.ledger.borrow(), id(&f));
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_binding_missing_prepared_record_cannot_start_hidden_preparation() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let domain = f.domain();
    assert!(f
        .ledger
        .borrow()
        .fixed_act_lookup(id(&f))
        .unwrap()
        .is_none());
    let mut flight = tally_signing::prepare_vector(
        &mut f.ledger.borrow_mut(),
        &exchange,
        Request {
            checked: &f.checked,
            groups: &own_groups(&f.checked, 1),
            evidence: b"authenticated fixture manifest",
            view: &view,
        },
        Signer {
            source: &factory(&f.rig, 1),
            domain: &domain,
        },
        journal_worker::Reservation::new().unwrap(),
    )
    .unwrap();
    let reconciled = drain(&f, &exchange, &mut flight).unwrap().unwrap();
    assert!(matches!(
        reconciled.bind(
            &mut f.ledger.borrow_mut(),
            &exchange,
            &f.checked,
            &own_groups(&f.checked, 1),
            &view,
            &domain
        ),
        Err(tally_signing::Error::Store(LedgerError::ContextMismatch))
    ));
    assert!(f
        .ledger
        .borrow()
        .fixed_act_lookup(id(&f))
        .unwrap()
        .is_none());
    no_binding_or_claims(&f);
}

#[test]
fn tally_binding_retains_worker_through_claims_when_all_other_lanes_are_full() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let lane = journal_worker::Reservation::new().unwrap();
    let worker = lane.worker_id();
    let mut flight = binding(&f, &exchange, &view, lane);
    let mut held = Vec::new();
    while let Ok(lane) = journal_worker::Reservation::new() {
        held.push(lane);
    }
    assert!(matches!(
        journal_worker::Reservation::new(),
        Err(LedgerError::Capacity)
    ));
    let mut claims = complete(&f, Some(&exchange), Some(&view), &mut flight)
        .unwrap()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    let claimed = loop {
        match claims.poll(
            &mut f.ledger.borrow_mut(),
            &f.marker,
            Some(&exchange),
            Some(&view),
        ) {
            Poll::Ready(result) => break result.unwrap().unwrap(),
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    };
    assert_eq!(
        claimed
            .finish(&f.ledger.borrow(), &exchange, &view)
            .unwrap()
            .1
            .worker_id(),
        worker
    );
}
