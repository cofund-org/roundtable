use super::*;
use crate::motion::sign_protocol::ManifestOffer;
use crate::{store::orderings::journal_worker, table::nonce_marker::NonceMarker};
use roundtable_core::runtime::nonce_allocation::window_key;
use std::{
    task::Poll,
    time::{Duration, Instant},
};
#[path = "tally_binding_tests.rs"]
mod binding_tests;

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
fn prepare(
    f: &Fixture,
    exchange: &Exchange<Link>,
    view: &crate::table::tally_chain::View,
    lane: journal_worker::Reservation,
) -> tally_signing::PreparationFlight {
    f.ledger
        .borrow_mut()
        .prepare_test_tally_act(&f.checked, 1, &own_groups(&f.checked, 1))
        .unwrap();
    let domain = f.domain();
    tally_signing::prepare_vector(
        &mut f.ledger.borrow_mut(),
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
fn drain(
    f: &Fixture,
    exchange: &Exchange<Link>,
    flight: &mut tally_signing::PreparationFlight,
) -> Result<Option<tally_signing::ReconciledVector>, tally_signing::Error> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(&mut f.ledger.borrow_mut(), &f.marker, Some(exchange)) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn allocations(f: &Fixture) -> Vec<(crate::motion::nonce_window::WindowId, u32)> {
    let plan = f.checked.plan(1, &own_groups(&f.checked, 1)).unwrap();
    let supply = f.ledger.borrow().tally_supply().unwrap();
    plan.claims
        .iter()
        .map(|(offer_id, mask)| {
            let ManifestOffer::Tally(offer) = f
                .checked
                .manifest()
                .offers
                .iter()
                .find(|offer| offer.id().ok() == Some(*offer_id))
                .unwrap()
            else {
                panic!("Tally offer")
            };
            (
                supply.windows[&offer.header.id().unwrap()].allocation,
                *mask,
            )
        })
        .collect()
}
fn no_binding_or_claims(f: &Fixture) {
    let id = f
        .checked
        .plan(1, &own_groups(&f.checked, 1))
        .unwrap()
        .id()
        .unwrap();
    assert!(f
        .ledger
        .borrow()
        .fixed_act_lookup(id)
        .unwrap()
        .is_none_or(|a| a.tally.is_none()));
    for (id, _) in allocations(f) {
        assert!(f.ledger.borrow().nonce_windows().unwrap().windows[&id]
            .claims
            .is_empty());
    }
}
#[test]
fn tally_vector_ready_slice_reconciles_without_host_pacing_or_binding() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let f = Fixture::new(scheme, 2, 2, 1);
        let (_writer, exchange) = recovered(&f);
        let view = chain_view(100, &[100]);
        let capture = private_entry_observer::Capture::start();
        let mut flight = prepare(
            &f,
            &exchange,
            &view,
            journal_worker::Reservation::new().unwrap(),
        );
        // The healthy single window needs only ready reads. No journal worker
        // is outstanding, so controller pacing must not separate these reads.
        assert!(matches!(
            flight.poll(&mut f.ledger.borrow_mut(), &f.marker, Some(&exchange)),
            Poll::Ready(Ok(Some(_)))
        ));
        no_binding_or_claims(&f);
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_vector_preparation_last_window_unusable_blocks_every_claim_and_binding() {
    let f = Fixture::new(Scheme::Frost, 5, 3, 32);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let selected = allocations(&f);
    assert!(selected.len() > 1);
    let &(last, mask) = selected.last().unwrap();
    f.marker
        .advance(
            window_key(f.ledger.borrow().history_identity(), last),
            u64::from(mask),
        )
        .unwrap();
    let capture = private_entry_observer::Capture::start();
    let mut flight = prepare(
        &f,
        &exchange,
        &view,
        journal_worker::Reservation::new().unwrap(),
    );
    assert!(matches!(
        drain(&f, &exchange, &mut flight),
        Err(tally_signing::Error::Consumed)
    ));
    no_binding_or_claims(&f);
    let windows = f.ledger.borrow().nonce_windows().unwrap();
    assert_eq!(windows.windows[&last].skipped, mask);
    for (id, _) in &selected[..selected.len() - 1] {
        assert_eq!(windows.windows[id].used(), 0);
        assert_eq!(
            f.marker
                .read(window_key(f.ledger.borrow().history_identity(), *id))
                .unwrap(),
            Some(0)
        );
    }
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_vector_preparation_close_finishes_owed_negative_evidence_only() {
    let f = Fixture::new(Scheme::Frost, 5, 3, 32);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let selected = allocations(&f);
    assert!(selected.len() > 1);
    for (id, mask) in &selected {
        f.marker
            .advance(
                window_key(f.ledger.borrow().history_identity(), *id),
                u64::from(*mask),
            )
            .unwrap();
    }
    let capture = private_entry_observer::Capture::start();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut flight = prepare(&f, &exchange, &view, lane);
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(flight
            .poll(&mut f.ledger.borrow_mut(), &f.marker, Some(&exchange))
            .is_pending());
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    f.owner.close();
    release.send(()).unwrap();
    assert!(drain(&f, &exchange, &mut flight).unwrap().is_none());
    no_binding_or_claims(&f);
    let windows = f.ledger.borrow().nonce_windows().unwrap();
    assert_eq!(windows.windows[&selected[0].0].skipped, selected[0].1);
    for (id, _) in &selected[1..] {
        assert_eq!(windows.windows[id].used(), 0);
    }
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_vector_preparation_binding_rechecks_domain_plan_revision_and_chain() {
    for mode in 0..6 {
        let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
        let (_writer, exchange) = recovered(&f);
        let view = chain_view(100, &[100]);
        let mut flight = prepare(
            &f,
            &exchange,
            &view,
            journal_worker::Reservation::new().unwrap(),
        );
        let fact = drain(&f, &exchange, &mut flight).unwrap().unwrap();
        no_binding_or_claims(&f);
        let domain = if mode == 0 {
            nonce_domain::Secret::fresh(&mut SequenceEntropy(99)).unwrap()
        } else {
            f.domain()
        };
        let mut groups = own_groups(&f.checked, 1);
        match mode {
            1 => groups.clear(),
            2 => {
                f.ledger.borrow().connection().execute_batch("CREATE TEMP TABLE vector_mutation(x); INSERT INTO vector_mutation VALUES(1)").unwrap();
            }
            3 => f.owner.close(),
            4 => std::thread::sleep(Duration::from_millis(3100)),
            _ => {}
        }
        let current = chain_view(if mode == 5 { 10000 } else { 100 }, &[100]);
        assert!(fact
            .bind(
                &mut f.ledger.borrow_mut(),
                &exchange,
                &f.checked,
                &groups,
                &current,
                &domain
            )
            .is_err());
        no_binding_or_claims(&f);
    }
}
#[test]
fn tally_vector_preparation_replacement_exchange_cannot_adopt_completed_fact() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    let ids = (exchange.runtime(), exchange.attempt());
    let mut flight = prepare(
        &f,
        &exchange,
        &view,
        journal_worker::Reservation::new().unwrap(),
    );
    let fact = drain(&f, &exchange, &mut flight).unwrap().unwrap();
    drop(exchange);
    drop(writer);
    let (_writer, replacement) = recovered(&f);
    assert_eq!((replacement.runtime(), replacement.attempt()), ids);
    let domain = f.domain();
    assert!(matches!(
        fact.bind(
            &mut f.ledger.borrow_mut(),
            &replacement,
            &f.checked,
            &own_groups(&f.checked, 1),
            &view,
            &domain
        ),
        Err(tally_signing::Error::Closed)
    ));
    no_binding_or_claims(&f);
}
#[test]
fn tally_vector_preparation_healthy_frost_retains_original_worker_through_all_claims() {
    let f = Fixture::new(Scheme::Frost, 5, 3, 32);
    let (_writer, exchange) = recovered(&f);
    let view = chain_view(100, &[100]);
    assert!(allocations(&f).len() > 1);
    let lane = journal_worker::Reservation::new().unwrap();
    let worker = lane.worker_id();
    let mut flight = prepare(&f, &exchange, &view, lane);
    let fact = drain(&f, &exchange, &mut flight).unwrap().unwrap();
    no_binding_or_claims(&f);
    let domain = f.domain();
    let mut binding = fact
        .bind(
            &mut f.ledger.borrow_mut(),
            &exchange,
            &f.checked,
            &own_groups(&f.checked, 1),
            &view,
            &domain,
        )
        .unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    let mut claim = loop {
        match binding.poll(&mut f.ledger.borrow_mut(), Some(&exchange), Some(&view)) {
            Poll::Ready(result) => break result.unwrap().unwrap(),
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    };
    let claimed = loop {
        match claim.poll(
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
