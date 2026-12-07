use super::*;
use crate::store::orderings::journal_worker;
use std::{
    task::Poll,
    time::{Duration, Instant},
};
fn prepare(
    f: &Fixture,
    exchange: &Exchange<Link>,
    view: &crate::table::tally_chain::View,
    lane: journal_worker::Reservation,
) -> tally_signing::ReservationFlight {
    let domain = f.domain();
    tally_signing::prepare_reservation(
        &mut f.ledger.borrow_mut(),
        &f.marker,
        exchange,
        Request {
            checked: &f.checked,
            groups: &own_groups(&f.checked, 1),
            evidence: b"authenticated fixture manifest",
            view,
        },
        Signer {
            source: &factory(&f.rig, 1),
            domain: &domain,
        },
        lane,
    )
    .unwrap()
}
fn complete(
    f: &Fixture,
    exchange: &Exchange<Link>,
    view: &crate::table::tally_chain::View,
    flight: &mut tally_signing::ReservationFlight,
) -> tally_signing::ClaimedVector {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(
            &mut f.ledger.borrow_mut(),
            &f.marker,
            Some(exchange),
            Some(view),
        ) {
            Poll::Ready(result) => return result.unwrap().unwrap(),
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn recovered(f: &Fixture) -> (Writer, Exchange<Link>) {
    let mut writer = Writer::for_owner(&f.owner).unwrap();
    let mut entropy = SequenceEntropy(110);
    let mut exchange = f.begin(&mut writer, &mut entropy);
    drive(
        &mut exchange,
        &mut f.ledger.borrow_mut(),
        &f.publisher,
        &mut entropy,
        Progress::Recovered,
    )
    .unwrap();
    (writer, exchange)
}
#[test]
fn tally_vector_ready_slice_reaches_real_claim_barrier_then_honors_close() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let f = Fixture::new(scheme, 2, 2, 1);
        let (_writer, exchange) = recovered(&f);
        let view = chain_view(100, &[100]);
        let capture = private_entry_observer::Capture::start();
        // Bound is the first append; hold the original subsequent claim write.
        let (lane, observed, release) = journal_worker::Reservation::gated_after(1);
        let mut flight = prepare(&f, &exchange, &view, lane);
        let plan = f.checked.plan(1, &own_groups(&f.checked, 1)).unwrap();
        let id = plan.id().unwrap();
        let state = f.ledger.borrow().fixed_act(id).unwrap().tally.unwrap();
        let binding = &state.bindings[0];
        for _ in 0..2 {
            assert!(flight
                .poll(
                    &mut f.ledger.borrow_mut(),
                    &f.marker,
                    Some(&exchange),
                    Some(&view)
                )
                .is_pending());
        }
        observed
            .recv_timeout(Duration::from_secs(1))
            .expect("ready steps should reach the real journal barrier");
        assert!(!flight.ready());
        assert!(flight
            .poll(
                &mut f.ledger.borrow_mut(),
                &f.marker,
                Some(&exchange),
                Some(&view)
            )
            .is_pending());
        assert!(matches!(
            f.ledger.borrow().nonce_windows(),
            Err(crate::store::LedgerError::Pending)
        ));
        f.owner.close();
        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match flight.poll(
                &mut f.ledger.borrow_mut(),
                &f.marker,
                Some(&exchange),
                Some(&view),
            ) {
                Poll::Ready(result) => {
                    assert!(result.unwrap().is_none());
                    break;
                }
                Poll::Pending => {
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        // The invoked consume still owes its exact durable claim after close;
        // adopting it yields no reserved vector or private computation.
        assert!(
            f.ledger.borrow().nonce_windows().unwrap().windows[&binding.allocation].claimed_by(
                crate::store::nonce_windows::Claim {
                    mask: binding.mask,
                    owner: plan.manifest,
                    transcript: id
                }
            )
        );
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_reservation_completed_fact_rechecks_current_gates_without_rejecting_unrelated_sql() {
    for mode in 0..4 {
        let f = Fixture::new(Scheme::Musig2, 2, 2, 2);
        let (_writer, exchange) = recovered(&f);
        let view = chain_view(100, &[100]);
        let capture = private_entry_observer::Capture::start();
        let lane = journal_worker::Reservation::new().unwrap();
        let original = lane.worker_id();
        let mut flight = prepare(&f, &exchange, &view, lane);
        let fact = complete(&f, &exchange, &view, &mut flight);
        match mode {
            0 => {
                f.ledger.borrow().connection().execute_batch("CREATE TEMP TABLE unrelated_update(x); INSERT INTO unrelated_update VALUES(1)").unwrap();
            }
            1 => f
                .ledger
                .borrow_mut()
                .stop_payment_work(&f.checked.manifest.proposal.txid().unwrap())
                .unwrap(),
            2 => f.owner.close(),
            3 => std::thread::sleep(Duration::from_millis(3100)),
            _ => unreachable!(),
        }
        let result = fact.finish(&f.ledger.borrow(), &exchange, &chain_view(100, &[100]));
        if mode == 0 {
            assert_eq!(result.unwrap().1.worker_id(), original);
        } else {
            assert!(result.is_err());
        }
        assert!(capture.entries().is_empty());
    }
}
#[test]
fn tally_reservation_completed_fact_refuses_new_exchange_even_with_same_random_ids() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (writer, exchange) = recovered(&f);
    let attempt = exchange.attempt();
    let runtime = exchange.runtime();
    let view = chain_view(100, &[100]);
    let mut flight = prepare(
        &f,
        &exchange,
        &view,
        journal_worker::Reservation::new().unwrap(),
    );
    let fact = complete(&f, &exchange, &view, &mut flight);
    drop(exchange);
    drop(writer);
    let (_new_writer, replacement) = recovered(&f);
    assert_eq!(replacement.attempt(), attempt);
    assert_eq!(replacement.runtime(), runtime);
    assert!(matches!(
        fact.finish(&f.ledger.borrow(), &replacement, &view),
        Err(tally_signing::Error::Closed)
    ));
}
#[test]
fn tally_reservation_frost_close_between_windows_preserves_only_the_first_exact_claim() {
    let f = Fixture::new(Scheme::Frost, 5, 3, 32);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let plan = f.checked.plan(1, &own_groups(&f.checked, 1)).unwrap();
    let id = plan.id().unwrap();
    let capture = private_entry_observer::Capture::start();
    // Bound is now the first append on this same retained worker.
    let (lane, observed, release) = journal_worker::Reservation::gated_after(1);
    let mut flight = prepare(&f, &exchange, &view, lane);
    let state = f.ledger.borrow().fixed_act(id).unwrap().tally.unwrap();
    assert!(state.bindings.len() > 1);
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(flight
            .poll(
                &mut f.ledger.borrow_mut(),
                &f.marker,
                Some(&exchange),
                Some(&view)
            )
            .is_pending());
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    f.owner.close();
    release.send(()).unwrap();
    loop {
        match flight.poll(
            &mut f.ledger.borrow_mut(),
            &f.marker,
            Some(&exchange),
            Some(&view),
        ) {
            Poll::Ready(result) => {
                assert!(result.unwrap().is_none());
                break;
            }
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    let windows = f.ledger.borrow().nonce_windows().unwrap();
    let first = &state.bindings[0];
    assert!(
        windows.windows[&first.allocation].claimed_by(crate::store::nonce_windows::Claim {
            mask: first.mask,
            owner: plan.manifest,
            transcript: id
        })
    );
    for rest in &state.bindings[1..] {
        assert_eq!(windows.windows[&rest.allocation].used(), 0);
    }
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_reservation_verified_offer_never_caches_current_resource_availability() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for after_claims in [false, true] {
            let f = Fixture::new(scheme, 2, 2, 2);
            let (_writer, exchange) = recovered(&f);
            let view = chain_view(100, &[100]);
            let capture = private_entry_observer::Capture::start();
            let mut flight = prepare(
                &f,
                &exchange,
                &view,
                journal_worker::Reservation::new().unwrap(),
            );
            let claimed = after_claims.then(|| complete(&f, &exchange, &view, &mut flight));
            let plan = f.checked.plan(1, &own_groups(&f.checked, 1)).unwrap();
            let id = plan.id().unwrap();
            let act = f.ledger.borrow().fixed_act(id).unwrap();
            let binding = &act.tally.as_ref().unwrap().bindings[0];
            let before = f.ledger.borrow().nonce_windows().unwrap().windows[&binding.allocation]
                .claims
                .clone();
            f.owner
                .retire(&mut f.ledger.borrow_mut(), &f.marker, binding.header)
                .unwrap();
            assert!(f.owner.authority().is_current());
            assert!(f.ledger.borrow().tally_supply().unwrap().windows[&binding.header].retired);
            if let Some(claimed) = claimed {
                assert!(matches!(
                    claimed.finish(&f.ledger.borrow(), &exchange, &view),
                    Err(tally_signing::Error::Consumed)
                ));
            } else {
                let until = Instant::now() + Duration::from_secs(2);
                loop {
                    match flight.poll(
                        &mut f.ledger.borrow_mut(),
                        &f.marker,
                        Some(&exchange),
                        Some(&view),
                    ) {
                        Poll::Ready(result) => {
                            // Retirement precedes the first claim's original
                            // revision check, which refuses before admission.
                            assert!(
                                matches!(
                                    result,
                                    Err(tally_signing::Error::Window(
                                        crate::table::nonce_windows::Error::Store(
                                            crate::store::LedgerError::StaleProposal
                                        )
                                    ))
                                ),
                                "unexpected retirement result: {:?}",
                                result.as_ref().map(Option::is_some)
                            );
                            break;
                        }
                        Poll::Pending => {
                            assert!(Instant::now() < until);
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                }
            }
            if !after_claims {
                assert!(matches!(
                    f.ledger.borrow().nonce_windows(),
                    Err(crate::store::LedgerError::ReopenRequired)
                ));
            }
            assert!(capture.entries().is_empty());
            let layout = f.layout.clone();
            drop(flight);
            drop(exchange);
            drop(_writer);
            drop(f);
            let reopened = Ledger::open(&layout, &mut SequenceEntropy(55)).unwrap();
            assert_eq!(
                reopened.nonce_windows().unwrap().windows[&binding.allocation].claims,
                before,
                "retirement must not create or discard an exact claim"
            );
            assert!(reopened.tally_supply().unwrap().windows[&binding.header].retired);
            assert_eq!(reopened.fixed_act(id).unwrap(), act);
        }
    }
}
