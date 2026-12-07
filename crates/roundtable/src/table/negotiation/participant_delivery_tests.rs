use super::test_support::*;
use super::*;
use std::sync::{atomic::AtomicU64, Arc, Mutex};

fn reserve(participant: &mut Participant, now: u64) -> bool {
    let channels = participant.session.channels().unwrap();
    let member = SealKey::from_secret(participant.coordination);
    participant
        .session
        .reserve_carrier(
            &mut participant.ledger,
            Some(&participant.coordination),
            now,
            None,
            |wire| channels.wrap(wire, &member, now, &mut OsEntropy),
        )
        .unwrap()
}
#[test]
fn bootstrap_keeps_exact_carrier_and_canonical_receipt_after_restart() {
    let at = 1_800_400_000;
    let layout = layout("delivery-bootstrap");
    let mut participant = Participant::found(&layout, setup(), key(71), account(72), at).unwrap();
    let now = Arc::new(AtomicU64::new(at));
    participant.runtime = runtime(Arc::new(Mutex::new(Bus::default())), now.clone());
    // First turn cannot arm a carrier before transport bootstrap has completed.
    participant.poll(at).unwrap();
    let pending = participant
        .session
        .pending_carriers(&participant.ledger)
        .unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending
        .iter()
        .flat_map(|p| &p.grants)
        .all(|g| g.state == GrantState::Reserved));
    let receipt = pending.iter().find(|p| p.lane == 1).unwrap();
    assert_eq!(Wire::decode(&receipt.wire).unwrap().kind(), 6);
    assert!(Wire::decode(&receipt.wire).unwrap().subject().is_none());
    drop(participant);
    let mut reopened =
        Participant::reopen(&layout, key(71), Some(account(72)), chain(), at).unwrap();
    assert_eq!(
        reopened.session.pending_carriers(&reopened.ledger).unwrap(),
        pending
    );
    assert!(!reserve(&mut reopened, at));
    reopened.runtime = runtime(Arc::new(Mutex::new(Bus::default())), now);
    reopened.poll(at).unwrap();
    assert_eq!(
        reopened.session.pending_carriers(&reopened.ledger).unwrap(),
        pending
    );
}
#[test]
fn armed_grant_is_spent_after_restart_and_cannot_update_a_replacement() {
    let at = 1_800_410_000;
    let layout = layout("delivery-armed");
    let mut p = Participant::found(&layout, setup(), key(73), account(74), at).unwrap();
    assert!(reserve(&mut p, at));
    let carrier = p.session.pending_carriers(&p.ledger).unwrap().remove(0);
    let grant = carrier.grants[0].id;
    assert!(p
        .session
        .arm_carrier(&mut p.ledger, carrier.id, 0, grant, at, None)
        .unwrap());
    assert!(!p
        .session
        .arm_carrier(&mut p.ledger, carrier.id, 0, grant, at, None)
        .unwrap());
    drop(p);
    let mut p = Participant::reopen(&layout, key(73), Some(account(74)), chain(), at).unwrap();
    assert_eq!(
        p.session.pending_carriers(&p.ledger).unwrap()[0].grants[0].state,
        GrantState::Armed
    );
    assert!(!p
        .session
        .arm_carrier(&mut p.ledger, carrier.id, 0, grant, at, None)
        .unwrap());
    p.session
        .observe_carrier(
            &mut p.ledger,
            carrier.id,
            0,
            grant,
            GrantObservation::Unknown,
        )
        .unwrap();
    p.session.retire_carriers(&mut p.ledger, at, None).unwrap();
    assert!(reserve(&mut p, at + 30));
    let replacement = p.session.pending_carriers(&p.ledger).unwrap();
    assert!(replacement.iter().all(|held| held.id != carrier.id));
    p.session
        .observe_carrier(
            &mut p.ledger,
            carrier.id,
            0,
            grant,
            GrantObservation::Accepted,
        )
        .unwrap();
    assert_eq!(p.session.pending_carriers(&p.ledger).unwrap(), replacement);
}
#[test]
fn unattempted_expiry_keeps_quota_charge_and_schedules_another_carrier() {
    let at = 1_800_420_000;
    let mut p = Participant::found(
        &layout("delivery-expiry"),
        setup(),
        key(75),
        account(76),
        at,
    )
    .unwrap();
    assert!(reserve(&mut p, at));
    let held = p.session.pending_carriers(&p.ledger).unwrap().remove(0);
    let snapshot = |p: &Participant| -> serde_json::Value {
        serde_json::from_slice(&p.ledger.negotiation_snapshot().unwrap().unwrap().3).unwrap()
    };
    let charges = snapshot(&p)["publications"].as_array().unwrap().len();
    p.session
        .retire_carriers(&mut p.ledger, at + 30, None)
        .unwrap();
    assert_eq!(
        snapshot(&p)["publications"].as_array().unwrap().len(),
        charges
    );
    assert!(reserve(&mut p, at + 30));
    let next = p.session.pending_carriers(&p.ledger).unwrap();
    assert!(next.iter().any(|p| p.lane == held.lane));
    assert!(next.iter().all(|p| p.id != held.id));
}

#[test]
fn formed_scopes_detach_only_after_exact_receipts_and_actual_local_delivery() {
    let at = 1_800_450_000;
    let now = Arc::new(AtomicU64::new(at));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let mut founder = Participant::found(
        &layout("delivery-quiet-founder"),
        setup(),
        key(81),
        account(82),
        at,
    )
    .unwrap();
    let mut joiner = Participant::join(
        &layout("delivery-quiet-joiner"),
        founder.invitation(1).unwrap(),
        key(83),
        Some(account(84)),
        chain(),
        at,
    )
    .unwrap();
    founder.runtime = runtime(bus.clone(), now.clone());
    joiner.runtime = runtime(bus, now.clone());
    let mut approved = false;
    let mut archived = false;
    let mut slept = None;
    for tick in at..at + 300 {
        now.store(tick, std::sync::atomic::Ordering::Relaxed);
        founder.poll(tick).unwrap();
        joiner.poll(tick).unwrap();
        let f = founder.review(tick).unwrap();
        let j = joiner.review(tick).unwrap();
        if !approved && f.admitted && j.admitted {
            let exact = f.candidate.unwrap().id();
            founder.approve(exact, tick).unwrap();
            joiner.approve(exact, tick).unwrap();
            approved = true;
        }
        if approved
            && !archived
            && matches!(f.outcome, Outcome::Formed(_))
            && matches!(j.outcome, Outcome::Formed(_))
        {
            founder.save_recovery(tick).unwrap();
            joiner.save_recovery(tick).unwrap();
            archived = true;
        }
        if let Some(until) = founder.quiet_until {
            assert!(founder.transport.is_none());
            // Setup ended at the certificate, and acknowledgements are still
            // recorded after it: they cannot change what the wallet is.
            assert!(founder.sealed());
            assert_eq!(founder.session.agreement_receipts().unwrap(), (2, true));
            let proof = founder
                .ledger
                .negotiation_receipt_delivery()
                .unwrap()
                .expect("intake alone cannot detach");
            assert!(matches!(
                proof.carrier.grants[proof.route as usize].observed,
                Some(GrantObservation::Flushed | GrantObservation::Accepted)
            ));
            assert_eq!(until, tick + 300);
            let wake = founder.transport_wake(tick).unwrap();
            assert!(wake > tick && wake <= until);
            if wake > tick + 1 {
                now.store(tick + 1, std::sync::atomic::Ordering::Relaxed);
                assert_eq!(founder.poll(tick + 1).unwrap(), 0);
                assert!(founder.transport.is_none());
            }
            slept = Some(wake);
            break;
        }
    }
    let until = slept.expect("completed durable formation must eventually detach");
    now.store(until, std::sync::atomic::Ordering::Relaxed);
    founder.poll(until).unwrap();
    assert!(
        founder.transport.is_some(),
        "quiescent catch-up owns a new bounded read turn"
    );
}

struct BoundedClock(u64);
impl crate::socket::seams::Clock for BoundedClock {
    fn now_unix(&self) -> u64 {
        self.0
    }
}
struct MovingClock(Arc<AtomicU64>);
impl crate::socket::seams::Clock for MovingClock {
    fn now_unix(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}
#[test]
fn expired_formation_turn_does_not_touch_history_or_connect() {
    let at = 1_800_460_000;
    let mut p = Participant::found(
        &layout("delivery-expired-turn"),
        setup(),
        key(85),
        account(86),
        at,
    )
    .unwrap();
    p.runtime = Runtime::new(BoundedClock(at), OsEntropy, |_, _| {
        panic!("expired connection")
    });
    let before = p.ledger.negotiation_snapshot().unwrap();
    assert_eq!(
        p.poll_until(at + 30, crate::elapsed::Deadline::expired())
            .unwrap(),
        0
    );
    assert_eq!(p.ledger.negotiation_snapshot().unwrap(), before);
    assert!(p.session.pending_carriers(&p.ledger).unwrap().is_empty());
    assert!(p.transport.is_none());
}
#[test]
fn formation_lanes_and_queued_carriers_keep_original_deadline() {
    let at = 1_800_470_000;
    let mut p = Participant::found(
        &layout("delivery-deadline-lanes"),
        setup(),
        key(87),
        account(88),
        at,
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let observed = seen.clone();
    let bus = Arc::new(Mutex::new(Bus::default()));
    let now = Arc::new(AtomicU64::new(at));
    p.runtime = Runtime::new(MovingClock(now.clone()), OsEntropy, move |_, deadline| {
        observed.lock().unwrap().push(deadline.bound());
        Ok(RuntimeLink::new(socket_fixture_link(bus.clone())))
    });
    let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    p.poll_until(at, end).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "both control and data lanes get a turn");
    assert!(seen
        .iter()
        .all(|seen| seen.expires_at() <= end.expires_at()));
    drop(seen);
    for tick in at..at + 20 {
        now.store(tick, std::sync::atomic::Ordering::SeqCst);
        p.transport
            .as_mut()
            .unwrap()
            .arm_ready(&mut p.session, &mut p.ledger, tick, None, Some(end))
            .unwrap();
        if !p.transport.as_ref().unwrap().permits.is_empty() {
            break;
        }
        p.poll_until(tick, end).unwrap();
    }
    let permits = &p.transport.as_ref().unwrap().permits;
    assert!(
        !permits.is_empty(),
        "the actual durable carrier grants were armed"
    );
    assert!(permits
        .values()
        .all(|permit| permit.expires.expires_at() <= end.expires_at()));
}
#[test]
fn stalled_first_formation_lane_cannot_start_the_second_after_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let at = 1_800_480_000;
    let mut p = Participant::found(
        &layout("delivery-deadline-stall"),
        setup(),
        key(89),
        account(90),
        at,
    )
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    // Let the durable setup reach the first connector even with slow storage.
    // The connector then consumes the entire original allowance.
    let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    p.runtime = Runtime::new(BoundedClock(at), OsEntropy, move |_, deadline| {
        observed.fetch_add(1, Ordering::SeqCst);
        assert!(deadline.bound().expires_at() <= end.expires_at());
        std::thread::sleep(end.remaining().expect("connector started before expiry") + Duration::from_millis(1));
        Err(crate::socket::seams::LinkError::Broken)
    });
    p.poll_until(at, end).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(p
        .session
        .pending_carriers(&p.ledger)
        .unwrap()
        .iter()
        .flat_map(|p| &p.grants)
        .all(|g| g.state == GrantState::Reserved));
}

struct LatePublish {
    inner: Box<dyn crate::socket::seams::RelayLink + Send>,
    end: crate::elapsed::Deadline,
    written: Arc<Mutex<Vec<WritePermit>>>,
}
impl crate::socket::seams::RelayLink for LatePublish {
    fn send(
        &mut self,
        bytes: &[u8],
        deadline: crate::socket::seams::Deadline,
    ) -> Result<(), crate::socket::seams::LinkError> {
        self.inner.send(bytes, deadline)
    }
    fn step(
        &mut self,
        deadline: crate::socket::seams::Deadline,
    ) -> Result<crate::socket::seams::LinkStep, crate::socket::seams::LinkError> {
        self.inner.step(deadline)
    }
    fn publish_authorized(
        &mut self,
        bytes: &[u8],
        permit: WritePermit,
        deadline: crate::socket::seams::Deadline,
    ) -> Result<(), crate::socket::seams::LinkError> {
        let result = self
            .inner
            .publish_authorized(bytes, permit.clone(), deadline);
        if result.is_ok() {
            self.written.lock().unwrap().push(permit);
            std::thread::sleep(self.end.remaining().unwrap_or_default() + Duration::from_millis(1));
        }
        result
    }
}
#[test]
fn formation_accounts_completed_publication_even_if_turn_expires_during_handoff() {
    let at = 1_800_490_000;
    let home = layout("delivery-late-accounting");
    let mut p = Participant::found(&home, setup(), key(91), account(92), at).unwrap();
    // Grant preparation uses the real store. Expiry is induced at the first
    // flushed publication, so no subsequent write may begin in this turn.
    let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    let written = Arc::new(Mutex::new(Vec::new()));
    let tracked = written.clone();
    let bus = Arc::new(Mutex::new(Bus::default()));
    let now = Arc::new(AtomicU64::new(at));
    p.runtime = Runtime::new(MovingClock(now.clone()), OsEntropy, move |_, _| {
        Ok(RuntimeLink::new(LatePublish {
            inner: Box::new(socket_fixture_link(bus.clone())),
            end,
            written: tracked.clone(),
        }))
    });
    for tick in at..at + 20 {
        now.store(tick, std::sync::atomic::Ordering::SeqCst);
        p.poll_until(tick, end).unwrap();
        if !written.lock().unwrap().is_empty() {
            break;
        }
    }
    let written = written.lock().unwrap();
    assert_eq!(
        written.len(),
        1,
        "the expired turn starts no second publication"
    );
    assert_eq!(written[0].state(), WriteState::Flushed);
    let pending = p.session.pending_carriers(&p.ledger).unwrap();
    assert!(
        pending.iter().all(|carrier| carrier
            .grants
            .iter()
            .all(|grant| grant.id != written[0].identity)),
        "the flushed grant is durably accounted and retired after the deadline"
    );
    drop(p);
    let reopened =
        Participant::reopen(&home, key(91), Some(account(92)), chain(), at + 20).unwrap();
    assert_eq!(
        reopened.session.pending_carriers(&reopened.ledger).unwrap(),
        pending,
        "completed accounting survives restart; the flushed grant cannot be replayed"
    );
}

/// Two seats of one two-seat table, formed, with their recovery archives
/// saved, and the clock they share at the tick they reached.
fn formed_pair(label: &str, at: u64) -> (Participant, Participant, Arc<AtomicU64>, u64) {
    let now = Arc::new(AtomicU64::new(at));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let mut founder = Participant::found(
        &layout(&format!("{label}-founder")),
        setup(),
        key(81),
        account(82),
        at,
    )
    .unwrap();
    let mut joiner = Participant::join(
        &layout(&format!("{label}-joiner")),
        founder.invitation(1).unwrap(),
        key(83),
        Some(account(84)),
        chain(),
        at,
    )
    .unwrap();
    founder.runtime = runtime(bus.clone(), now.clone());
    joiner.runtime = runtime(bus, now.clone());
    let mut approved = false;
    for tick in at..at + 300 {
        now.store(tick, std::sync::atomic::Ordering::Relaxed);
        founder.poll(tick).unwrap();
        joiner.poll(tick).unwrap();
        let f = founder.review(tick).unwrap();
        let j = joiner.review(tick).unwrap();
        if !approved && f.admitted && j.admitted {
            let exact = f.candidate.unwrap().id();
            founder.approve(exact, tick).unwrap();
            joiner.approve(exact, tick).unwrap();
            approved = true;
        }
        if approved
            && matches!(f.outcome, Outcome::Formed(_))
            && matches!(j.outcome, Outcome::Formed(_))
        {
            founder.save_recovery(tick).unwrap();
            joiner.save_recovery(tick).unwrap();
            return (founder, joiner, now, tick);
        }
    }
    panic!("the pair did not form");
}
/// How many times a seat's state has been written, and the time last written.
fn saved(participant: &Participant) -> (u64, u64) {
    let (_, _, revision, bytes) = participant.ledger.negotiation_snapshot().unwrap().unwrap();
    let state: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (revision, state["clock"].as_u64().unwrap())
}
/// Where a fixture seat's store is.
fn store_dir(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "negotiation-participant-{label}-{}",
        std::process::id()
    ))
}
/// The bytes a seat's store holds on disk, its write-ahead file among them.
fn store_bytes(label: &str) -> u64 {
    std::fs::read_dir(store_dir(label))
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}
#[test]
fn a_formed_seat_left_open_writes_nothing() {
    let (mut founder, mut joiner, now, formed) = formed_pair("idle", 1_800_460_000);
    // Let delivery finish: every message acknowledged, the next round hours away.
    let mut tick = formed;
    for _ in 0..180 {
        tick += 1;
        now.store(tick, std::sync::atomic::Ordering::Relaxed);
        founder.poll(tick).unwrap();
        joiner.poll(tick).unwrap();
    }
    let before = (saved(&founder).0, saved(&joiner).0);
    let bytes = (store_bytes("idle-founder"), store_bytes("idle-joiner"));
    // Ten minutes, four turns a second, as a host drives a formed table.
    let mut quiet_turns = 0;
    for _ in 0..600 {
        tick += 1;
        now.store(tick, std::sync::atomic::Ordering::Relaxed);
        for _ in 0..4 {
            for seat in [&mut founder, &mut joiner] {
                let was = saved(seat).0;
                let quiet = seat.quiet_until.is_some_and(|until| tick < until);
                seat.poll(tick).unwrap();
                if quiet {
                    // Nothing to read and nothing due: not one write, though
                    // the second has changed.
                    assert_eq!(saved(seat).0, was, "a quiet turn wrote the state");
                    quiet_turns += 1;
                }
            }
        }
    }
    // A quiet seat reads its relays again every five minutes, and keeps where
    // it read to. Those few writes are all there are: it was one for every
    // second and two for every turn.
    assert!(
        quiet_turns > 4_000,
        "the seats were quiet for {quiet_turns} turns"
    );
    assert!(saved(&founder).0 - before.0 <= 16 && saved(&joiner).0 - before.1 <= 16);
    assert!(store_bytes("idle-founder") - bytes.0 < 512 * 1024);
    assert!(store_bytes("idle-joiner") - bytes.1 < 512 * 1024);
}
#[test]
fn the_end_of_the_lease_is_written_when_it_is_seen() {
    let at = 1_800_470_000;
    let (mut founder, joiner, _, formed) = formed_pair("lease", at);
    drop(joiner);
    let lease = founder.session.service_deadline();
    let (revision, clock) = saved(&founder);
    assert!(clock <= formed && formed + 1_000 < lease);
    // Time passing is not written by itself.
    founder.refresh_time(formed + 1_000).unwrap();
    assert_eq!(saved(&founder), (revision, clock));
    assert!(founder.session.service_active(formed + 1_000));
    // The moment the lease is seen to have ended is.
    founder.refresh_time(lease).unwrap();
    assert_eq!(saved(&founder), (revision + 1, lease));
    assert!(!founder.session.service_active(lease));
    founder.refresh_time(lease + 1_000).unwrap();
    assert_eq!(saved(&founder), (revision + 1, lease));
    drop(founder);
    // A clock set back after a restart does not bring the lease back.
    let reopened = Participant::reopen(
        &StoreLayout::beside(&store_dir("lease-founder"), "table"),
        key(81),
        Some(account(82)),
        chain(),
        at,
    )
    .unwrap();
    assert!(!reopened.session.service_active(at));
}
#[test]
fn the_formation_store_folds_its_write_ahead_file_back() {
    let (mut founder, joiner, _, formed) = formed_pair("fold", 1_800_480_000);
    drop(joiner);
    let database = store_dir("fold-founder").join("table.db");
    // Real transitions, until the write-ahead file is past the size at which
    // the store folds it back.
    let mut tick = formed;
    while store_bytes("fold-founder") - std::fs::metadata(&database).unwrap().len()
        < 9 * 1024 * 1024
    {
        tick += 1;
        founder
            .session
            .retry_delivery(&mut founder.ledger, tick)
            .unwrap();
    }
    let before = std::fs::read(&database).unwrap();
    founder.poll(tick).unwrap();
    assert!(
        std::fs::read(&database).unwrap() != before,
        "a turn left a large write-ahead file as it was"
    );
}
