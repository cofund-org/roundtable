//! Exercise app-facing formation health through the real participant couriers.
use super::test_support::{
    account, chain, key, layout, runtime, setup, socket_fixture_link, software_formation, Bus,
};
use super::*;
use crate::socket::seams::{Clock, Deadline, LinkError, LinkStep, RelayLink};
use crate::table::member::Member;
use crate::table::seams::{ResolvedInput, WalletView};
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};

#[derive(Clone, Copy)]
enum Route {
    Healthy,
    Down,
    Refused,
    LocalDeferred,
    OneLaneDown,
}
struct At(Arc<AtomicU64>);
impl Clock for At {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
struct NoWallet;
impl WalletView for NoWallet {
    fn resolve(&self, _: &bitcoin::OutPoint) -> Option<ResolvedInput> {
        None
    }
}
fn drive(member: &mut Member, now: &Arc<AtomicU64>) {
    let at = now.load(Ordering::Relaxed);
    let driven = member.drive_once(&NoWallet, &At(now.clone()), at).unwrap();
    let shown = member.snapshot_at(at);
    assert_eq!(
        (driven.relays_down, driven.relays_refused),
        (shown.relays_down, shown.relays_refused)
    );
    assert_eq!(
        shown.work.next_wakeup_unix,
        member.negotiation_review(at).unwrap().unwrap().next_wake,
        "the placeholder wallet courier must not override the real lane deadline"
    );
}
struct RefusingLink(VecDeque<Vec<u8>>);
impl RelayLink for RefusingLink {
    fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
        let message: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        if message[0] == "AUTH" {
            self.0.push_back(
                serde_json::to_vec(&serde_json::json!([
                    "OK",
                    message[1]["id"],
                    false,
                    "restricted: refused"
                ]))
                .unwrap(),
            );
        }
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        Ok(self
            .0
            .pop_front()
            .map_or(LinkStep::Quiet, LinkStep::Message))
    }
}

fn member(
    label: &str,
    routes: Vec<Route>,
    now: Arc<AtomicU64>,
    recovered: Arc<AtomicUsize>,
) -> Member {
    let start = now.load(Ordering::Relaxed);
    let mut configuration = setup();
    configuration.formation_routes = (0..routes.len())
        .map(|route| format!("wss://health-{route}.example/"))
        .collect();
    let mut participant = Participant::found(
        &layout(&format!("{label}-formation")),
        configuration,
        key(119),
        account(120),
        start,
    )
    .unwrap();
    let bus = Arc::new(Mutex::new(Bus::default()));
    let mut attempts = vec![0usize; routes.len()];
    participant.runtime = Runtime::new(At(now), OsEntropy, move |url, _| {
        let route = url
            .strip_prefix("wss://health-")
            .unwrap()
            .split('.')
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        attempts[route] += 1;
        match routes[route] {
            Route::Down if recovered.load(Ordering::Relaxed) == 0 => Err(LinkError::Broken),
            Route::LocalDeferred => Err(LinkError::Deferred),
            Route::OneLaneDown if attempts[route] == 1 => Err(LinkError::Broken),
            Route::Refused => Ok(RuntimeLink::new(RefusingLink(VecDeque::from([
                br#"["AUTH","health-test-challenge"]"#.to_vec(),
            ])))),
            _ => Ok(RuntimeLink::new(socket_fixture_link(bus.clone()))),
        }
    });
    Member::negotiate(
        &layout(&format!("{label}-wallet")),
        participant,
        layout(&format!("{label}-registry")),
        crate::Network::Regtest,
        start,
    )
    .unwrap()
}

#[test]
fn negotiated_formation_outage_is_reported_once_per_route_and_recovers_automatically() {
    let now = Arc::new(AtomicU64::new(1_800_410_000));
    let recovered = Arc::new(AtomicUsize::new(0));
    let mut member = member(
        "health-recovery",
        vec![Route::Down],
        now.clone(),
        recovered.clone(),
    );
    let before = member.snapshot_at(now.load(Ordering::Relaxed));
    assert_eq!(
        (before.relays, before.relays_down, before.relays_refused),
        (1, 0, 0),
        "cold metadata must not invent an observed outage"
    );
    drive(&mut member, &now);
    let failed = member.snapshot_at(now.load(Ordering::Relaxed));
    assert_eq!(
        (failed.relays, failed.relays_down, failed.relays_refused),
        (1, 1, 0),
        "both failed lanes describe one physical route"
    );
    for _ in 0..3 {
        now.fetch_add(31, Ordering::Relaxed);
        drive(&mut member, &now);
    }
    recovered.store(1, Ordering::Relaxed);
    now.fetch_add(600, Ordering::Relaxed);
    drive(&mut member, &now);
    let healthy = member.snapshot_at(now.load(Ordering::Relaxed));
    assert_eq!(
        (healthy.relays_down, healthy.relays_refused),
        (0, 0),
        "native backoff recovery needs no manual formation retry"
    );
}

#[test]
fn negotiated_formation_refusal_is_distinct_from_a_disconnected_route() {
    let now = Arc::new(AtomicU64::new(1_800_420_000));
    let mut member = member(
        "health-refusal",
        vec![Route::Refused, Route::Down],
        now.clone(),
        Arc::new(AtomicUsize::new(0)),
    );
    for _ in 0..3 {
        drive(&mut member, &now);
    }
    let state = member.snapshot_at(now.load(Ordering::Relaxed));
    assert_eq!(
        (state.relays, state.relays_down, state.relays_refused),
        (2, 1, 1)
    );
}

#[test]
fn negotiated_formation_keeps_partial_failures_and_local_admission_distinct_from_total_outage() {
    for (label, routes, expected_down) in [
        ("health-partial-route", vec![Route::Down, Route::Healthy], 1),
        ("health-partial-lane", vec![Route::OneLaneDown], 0),
        ("health-local-admission", vec![Route::LocalDeferred], 0),
    ] {
        let now = Arc::new(AtomicU64::new(1_800_430_000));
        let mut member = member(label, routes, now.clone(), Arc::new(AtomicUsize::new(0)));
        for _ in 0..2 {
            drive(&mut member, &now);
        }
        let state = member.snapshot_at(now.load(Ordering::Relaxed));
        assert_eq!(
            (state.relays_down, state.relays_refused),
            (expected_down, 0),
            "{label}"
        );
        assert!(
            state.relays_down + state.relays_refused < state.relays,
            "{label}"
        );
    }
}

#[test]
fn foreground_formation_after_expiry_discovers_members_without_renewing_service_or_approving() {
    #[allow(unused_mut)] // FROST adds a choice
    let mut choices = vec![Choice::P2wshHd, Choice::Musig2Tally];
    choices.push(Choice::FrostTally);
    for (index, choice) in choices.into_iter().enumerate() {
        let start = 1_800_450_000;
        let mut spec = setup();
        spec.choice = choice;
        let mut founder = Participant::found(
            &layout(&format!("visible-{index}-founder")),
            spec,
            key(123),
            account(124),
            start,
        )
        .unwrap();
        let mut joiner = Participant::join(
            &layout(&format!("visible-{index}-joiner")),
            founder.invitation(1).unwrap(),
            key(125),
            Some(account(126)),
            chain(),
            start,
        )
        .unwrap();
        if choice == Choice::FrostTally {
            founder.enable_frost(key(127), start).unwrap();
            joiner.enable_frost(key(128), start).unwrap();
        }
        let deadline = founder.review(start).unwrap().service_deadline;
        let now = Arc::new(AtomicU64::new(deadline + 1));
        let bus = Arc::new(Mutex::new(Bus::default()));
        founder.runtime = runtime(bus.clone(), now.clone());
        joiner.runtime = runtime(bus, now.clone());
        let mut participants = vec![founder, joiner];
        for participant in &mut participants {
            assert_eq!(participant.poll(deadline + 1).unwrap(), 0);
            assert!(
                participant.transport.is_none(),
                "expired background work has no transport"
            );
            participant
                .set_foreground_transport_authority(crate::socket::hub::Authority::adopted());
        }
        let mut at = deadline + 1;
        for _ in 0..200 {
            now.store(at, Ordering::Relaxed);
            for participant in &mut participants {
                participant.poll(at).unwrap();
            }
            if participants.iter().all(|p| p.review(at).unwrap().admitted) {
                break;
            }
            at += 1;
        }
        for participant in &participants {
            let state = participant.review(at).unwrap();
            assert!(state.admitted, "{choice:?}: {state:?}");
            assert!(
                !state.decided && !state.approved,
                "foreground work never creates consent"
            );
            assert!(!state.service_active);
            assert_eq!(state.service_deadline, deadline);
            assert!(
                state.next_wake.is_some(),
                "visible work retains a real scheduler deadline"
            );
        }
    }
}

#[test]
fn foreground_expiry_override_is_revocable_and_never_survives_reopen() {
    let start = 1_800_460_000;
    let store = layout("visible-revoke-founder");
    let mut participant =
        Participant::found(&store, setup(), key(129), account(130), start).unwrap();
    let deadline = participant.review(start).unwrap().service_deadline;
    let at = deadline + 1;
    let now = Arc::new(AtomicU64::new(at));
    participant.runtime = runtime(Arc::new(Mutex::new(Bus::default())), now);
    let visible = crate::socket::hub::Authority::adopted();
    participant.set_foreground_transport_authority(visible.clone());
    participant.poll(at).unwrap();
    let pending = participant
        .session
        .pending_carriers(&participant.ledger)
        .unwrap();
    assert!(!pending.is_empty());
    assert!(pending.iter().all(|carrier| carrier.expires == at + 30));
    let snapshot = |p: &Participant| -> serde_json::Value {
        serde_json::from_slice(&p.ledger.negotiation_snapshot().unwrap().unwrap().3).unwrap()
    };
    let charges = snapshot(&participant)["publications"].clone();
    visible.revoke();
    let carrier = &pending[0];
    assert!(
        !participant
            .session
            .arm_carrier(
                &mut participant.ledger,
                carrier.id,
                0,
                carrier.grants[0].id,
                at,
                Some(&visible)
            )
            .unwrap(),
        "a revoked visible grant cannot authorize a queued carrier"
    );
    assert_eq!(participant.poll(at).unwrap(), 0);
    assert!(participant.transport.is_none());
    assert_eq!(
        snapshot(&participant)["publications"],
        charges,
        "hiding does not refund quota"
    );
    assert_eq!(
        snapshot(&participant)["retry_deadline"],
        serde_json::Value::Null
    );
    assert_eq!(participant.review(at).unwrap().service_deadline, deadline);
    assert!(participant.review(at).unwrap().next_wake.is_none());
    drop(participant);
    let mut reopened =
        Participant::reopen(&store, key(129), Some(account(130)), chain(), at).unwrap();
    assert!(reopened.foreground_authority.is_none());
    assert_eq!(reopened.poll(at).unwrap(), 0);
    assert!(!reopened.review(at).unwrap().service_active);
    assert_eq!(reopened.review(at).unwrap().service_deadline, deadline);
}

#[test]
fn foreground_formation_does_not_revive_a_retired_owner() {
    let at = 1_800_470_000;
    let mut participant = Participant::found(
        &layout("visible-retired-source"),
        setup(),
        key(131),
        account(132),
        at,
    )
    .unwrap();
    participant.reject(at).unwrap();
    let _retained = participant
        .retire_refusal(&layout("visible-retired-target"), at)
        .unwrap();
    let visible = crate::socket::hub::Authority::adopted();
    participant.set_foreground_transport_authority(visible.clone());
    assert!(!participant.session.delivery_allowed(at, Some(&visible)));
    assert_eq!(participant.poll(at).unwrap(), 0);
    assert!(participant.transport.is_none());
    assert!(!participant.review(at).unwrap().service_active);
}

#[test]
fn foreground_formation_scope_changes_preserve_formed_wallet_authority() {
    let mut table = software_formation(2, 2);
    table.form();
    let before = table.founder.snapshot_at(table.at);
    let ordinary = crate::socket::hub::Authority::adopted();
    let leased = crate::socket::hub::Authority::adopted();
    table
        .founder
        .set_transport_authorities(ordinary.clone(), leased, false);
    let visible = crate::socket::hub::Authority::adopted();
    table
        .founder
        .set_transport_authorities(ordinary.clone(), visible.clone(), true);
    assert!(
        ordinary.is_current(),
        "showing formation must not retire the wallet's authority"
    );
    visible.revoke();
    assert!(
        ordinary.is_current(),
        "hiding formation must preserve ordinary wallet execution"
    );
    table.founder.set_transport_authorities(
        ordinary.clone(),
        crate::socket::hub::Authority::adopted(),
        false,
    );
    assert!(
        ordinary.is_current(),
        "background formation resumption preserves the wallet's scope"
    );
    let after = table.founder.snapshot_at(table.at);
    assert_eq!(after.address, before.address);
    assert_eq!(after.descriptor, before.descriptor);
}
