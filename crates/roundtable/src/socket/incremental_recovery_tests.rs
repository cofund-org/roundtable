use super::*;
use bitcoin::{
    hashes::{sha256, Hash},
    secp256k1::{Keypair, Secp256k1, SecretKey},
};
use std::collections::BTreeMap;
const NOW: u64 = 1_800_000_000;
fn authors() -> Vec<XOnlyPublicKey> {
    (1..=3)
        .map(|i| {
            Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[i; 32]).unwrap())
                .x_only_public_key()
                .0
        })
        .collect()
}
fn engine(url: &str) -> IncrementalRecovery {
    let mut r = IncrementalRecovery::new(&authors(), url, NOW - 100_000, 7200, 9389, NOW);
    r.bind(&[9; 32], &[], NOW);
    r
}
fn event(author: usize, at: u64, n: usize) -> Admitted {
    Admitted {
        author: authors()[author],
        created_at: at,
        id: sha256::Hash::hash(format!("{author}-{at}-{n}").as_bytes()).to_byte_array(),
        content: "test".into(),
    }
}
#[derive(Default)]
struct Harness {
    events: Vec<Admitted>,
    saved: Vec<RecoveryCheckpoint>,
    handled: BTreeSet<[u8; 32]>,
    withheld: BTreeSet<[u8; 32]>,
    reads: Vec<serde_json::Value>,
    bodies: usize,
    replies: Vec<(Vec<[u8; 32]>, bool, bool)>,
    cap: usize,
    hints: bool,
    defer_commit: bool,
    // Optional application model; existing reader-only tests handle whole pages.
    bounded_opens: bool,
}
impl Harness {
    fn ack(&mut self, r: &mut IncrementalRecovery, now: u64) {
        self.ack_with_retry(r, now, now + 5);
    }
    fn ack_with_retry(&mut self, r: &mut IncrementalRecovery, now: u64, retry_at: u64) {
        let mut resolved = Vec::new();
        for page in r.candidates(now) {
            let cp = page.resolve(&self.handled, retry_at);
            if page.changed(&cp) {
                self.saved
                    .retain(|old| old.publisher != cp.publisher || old.relay != cp.relay);
                // Only durable changes cross the real encoding boundary.
                self.saved
                    .push(serde_json::from_slice(&serde_json::to_vec(&cp).unwrap()).unwrap());
            }
            resolved.push(cp);
        }
        r.committed(&resolved, &self.handled);
    }
    fn query(&mut self, r: &mut IncrementalRecovery, head: bool, now: u64) -> bool {
        self.query_with_priority(r, head, now, None)
    }
    fn query_with_priority(
        &mut self,
        r: &mut IncrementalRecovery,
        head: bool,
        now: u64,
        episode: Option<u64>,
    ) -> bool {
        let sub = SubscriptionId::from_random([if head { 1 } else { 2 }; 16]);
        let Some(filters) = r.start_with_priority(head, sub, now, episode) else {
            return false;
        };
        r.request_written(sub, now);
        let filters: Vec<serde_json::Value> =
            serde_json::from_str(&format!("[{filters}]")).unwrap();
        let mut more = false;
        let mut returned = Vec::new();
        let mut opened = 0;
        let mut opened_by_publisher = BTreeMap::<XOnlyPublicKey, usize>::new();
        for f in filters {
            let author: XOnlyPublicKey = f["authors"][0].as_str().unwrap().parse().unwrap();
            let mut events: Vec<_> = self
                .events
                .iter()
                .filter(|e| {
                    e.author == author
                        && e.created_at >= f["since"].as_u64().unwrap()
                        && e.created_at <= f["until"].as_u64().unwrap()
                        && f["ids"].as_array().is_none_or(|ids| {
                            ids.iter().any(|id| id.as_str().unwrap() == hex(&e.id))
                        })
                })
                .cloned()
                .collect();
            events.sort_by_key(|e| (std::cmp::Reverse(e.created_at), e.id));
            let limit = (f["limit"].as_u64().unwrap() as usize).min(if self.cap == 0 {
                usize::MAX
            } else {
                self.cap
            });
            more |= events.len() > limit;
            events.truncate(limit);
            for e in &events {
                returned.push(e.id);
                assert!(r.received(sub, e));
                if !self.handled.contains(&e.id) {
                    let publisher_opens = opened_by_publisher.entry(e.author).or_default();
                    let can_open = !self.bounded_opens
                        || (opened < crate::table::pump::MAX_OPENS_PER_TURN
                            && *publisher_opens < crate::table::pump::MAX_OPENS_PER_PUBLISHER);
                    if can_open {
                        opened += 1;
                        *publisher_opens += 1;
                        if !self.withheld.contains(&e.id) {
                            self.handled.insert(e.id);
                        }
                    }
                }
                self.bodies += 1;
            }
            self.reads.push(f);
        }
        self.replies
            .push((returned, self.hints && more, self.hints && !more));
        r.finished(
            PageEnd {
                subscription: sub,
                auth: false,
                more: self.hints && more,
                finish: self.hints && !more,
            },
            now,
        );
        if !self.defer_commit {
            self.ack(r, now);
        }
        true
    }
    fn run(&mut self, r: &mut IncrementalRecovery, from: u64, seconds: u64) {
        for now in from..from + seconds {
            self.query(r, true, now);
            self.query(r, false, now);
        }
    }
}
fn hex(id: &[u8; 32]) -> String {
    crate::socket::event::lower_hex(id)
}

#[test]
fn auth_repair_finishes_under_continuous_service_without_periodic_audit() {
    let mut r = engine("wss://repair.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 10);
    assert!(r.complete());
    r.invalidate(NOW + 10);
    h.ack(&mut r, NOW + 10);
    r.reconnect(NOW + 11);
    r.live_written(SubscriptionId::from_random([119; 16]), NOW + 11);
    h.ack(&mut r, NOW + 11);
    h.run(&mut r, NOW + 11, 120);
    assert!(
        r.publishers.iter().all(|p| !p.checkpoint.state.barrier),
        "recovered scope still waits for the six-hour audit"
    );
    assert!(r.complete());
}

#[test]
fn accepted_relay_aliases_commit_distinct_logical_checkpoints_in_one_f3() {
    let urls = ["wss://relay.example", "wss://relay.example:443/"];
    crate::table::relays::RelaySets::new(
        urls.iter().map(|s| (*s).to_owned()).collect(),
        urls.iter().map(|s| (*s).to_owned()).collect(),
    )
    .unwrap();
    assert_eq!(
        crate::socket::hub::EndpointKey::parse(urls[0]).unwrap(),
        crate::socket::hub::EndpointKey::parse(urls[1]).unwrap()
    );
    let mut checkpoints = Vec::new();
    for (index, url) in urls.iter().enumerate() {
        let mut r = engine(url);
        let sub = SubscriptionId::from_random([index as u8 + 1; 16]);
        r.start(true, sub, NOW).unwrap();
        r.finished(
            PageEnd {
                subscription: sub,
                more: false,
                auth: false,
                finish: true,
            },
            NOW,
        );
        checkpoints.extend(
            r.candidates(NOW)
                .iter()
                .map(|c| c.resolve(&BTreeSet::new(), NOW + 1)),
        );
    }
    let mut connection = rusqlite::Connection::open_in_memory().unwrap();
    connection
        .execute_batch(crate::store::orderings::recovery::SCHEMA)
        .unwrap();
    let tx = connection.transaction().unwrap();
    // Use the exact recovery writer invoked by the application's atomic F3.
    crate::store::orderings::recovery::commit(&tx, &checkpoints).unwrap();
    tx.commit().unwrap();
    let count: usize = connection
        .query_row("SELECT count(*) FROM relay_recovery", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2 * authors().len());
}

#[test]
fn committing_one_alias_cannot_discard_another_routes_uncommitted_page() {
    let mut first = engine("wss://relay.example");
    let mut other = engine("wss://relay.example:443/");
    for (index, r) in [&mut first, &mut other].into_iter().enumerate() {
        let sub = SubscriptionId::from_random([index as u8 + 1; 16]);
        r.start(true, sub, NOW).unwrap();
        assert!(r.received(sub, &event(0, NOW - 1, index)));
        r.finished(
            PageEnd {
                subscription: sub,
                more: false,
                auth: false,
                finish: false,
            },
            NOW,
        );
    }
    let cp: Vec<_> = first
        .candidates(NOW)
        .iter()
        .map(|c| c.resolve(&BTreeSet::new(), NOW + 1))
        .collect();
    other.committed(&cp, &BTreeSet::new());
    assert!(
        other
            .candidates(NOW)
            .iter()
            .flat_map(|c| c.event_ids())
            .any(|id| id == event(0, NOW - 1, 1).id),
        "another logical route acknowledged this route's uncommitted event"
    );
}

#[test]
fn a_new_exact_route_starts_without_coverage_or_debt_from_another_key() {
    let route = "wss://relay.example:443/";
    let mut first = engine(route);
    first.bind(&[9; 32], &[], NOW);
    let mut foreign = first.publishers[0].checkpoint.clone();
    foreign.scope[0] ^= 1;
    foreign.revision = 8;
    foreign.state.initialized = true;
    foreign.state.deferred.push([42; 32]);
    let mut reopened = engine(route);
    reopened.bind(&[9; 32], &[foreign], NOW);
    let state = &reopened.publishers[0].checkpoint;
    assert_eq!(state.revision, 0);
    assert!(!state.state.initialized);
    assert!(state.state.deferred.is_empty());
    assert!(reopened.candidates(NOW).is_empty());
}

#[test]
fn live_bridge_finds_backdated_arrival_behind_unchanged_head_and_reopens_conservatively() {
    let mut h = Harness {
        events: vec![event(0, NOW - 10, 0)],
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 20);
    assert!(r.complete());
    let saved_before_install = h.saved.clone();
    let missed = event(0, NOW - 30, 1);
    h.events.push(missed.clone());
    r.live_queued();
    assert!(!r.complete());
    assert!(
        r.candidates(NOW + 30).is_empty(),
        "queue time invented bridge coverage"
    );
    r.live_written(SubscriptionId::from_random([80; 16]), NOW + 30);
    let candidates = r.candidates(NOW + 30);
    assert!(candidates
        .iter()
        .all(|c| c.bridge.as_ref().unwrap().since <= missed.created_at));
    h.ack(&mut r, NOW + 30);
    h.run(&mut r, NOW + 30, 20);
    assert!(
        h.handled.contains(&missed.id),
        "unchanged head hid a gap until the periodic overlap"
    );
    assert!(r.complete());
    // Crash before persisting the installation candidate. A reopened process
    // owes no blanket re-read: the persisted overlap audit owns a timestamp
    // below an unchanged head and recovers it within one interval.
    let mut reopened = engine("wss://relay.example/");
    reopened.bind(&[9; 32], &saved_before_install, NOW + 50);
    reopened.live_written(SubscriptionId::from_random([81; 16]), NOW + 50);
    assert!(reopened
        .candidates(NOW + 50)
        .iter()
        .all(|c| c.bridge.is_none()));
    let mut after = Harness {
        events: h.events.clone(),
        hints: true,
        ..Harness::default()
    };
    after.run(&mut reopened, NOW + 50, OVERLAP);
    assert!(
        after.handled.contains(&missed.id),
        "the overlap audit did not recover the gap lost with the crash"
    );
    assert!(reopened.complete());
}

#[test]
fn a_restarted_listener_cannot_reuse_old_completion_before_written_bridge() {
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 20);
    r.live_written(SubscriptionId::from_random([93; 16]), NOW + 20);
    h.ack(&mut r, NOW + 20);
    h.run(&mut r, NOW + 20, 20);
    assert!(r.complete());
    r.reconnect(NOW + 40);
    assert!(
        !r.complete(),
        "new request generation reused old completion before installing its listener"
    );
    assert!(r.can_open_live());
    r.live_queued();
    assert!(!r.complete());
    r.live_written(SubscriptionId::from_random([94; 16]), NOW + 41);
    assert!(!r.complete());
    h.ack(&mut r, NOW + 41);
    h.run(&mut r, NOW + 41, 20);
    assert!(r.complete());
}

#[test]
fn failed_live_handoff_commit_then_auth_reconnect_preserves_obligations() {
    let url = "wss://relay.example/";
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    let mut r = engine(url);
    h.run(&mut r, NOW, 20);
    assert!(r.complete());
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(crate::store::orderings::recovery::SCHEMA)
        .unwrap();
    {
        let tx = db.transaction().unwrap();
        crate::store::orderings::recovery::commit(&tx, &h.saved).unwrap();
        tx.commit().unwrap();
    }
    let live = SubscriptionId::from_random([91; 16]);
    let pending = event(0, NOW - 30, 91);
    r.live_written(live, NOW + 30);
    assert!(r.received(live, &pending));
    let resolve = |r: &IncrementalRecovery, now| {
        r.candidates(now)
            .iter()
            .map(|c| c.resolve(&BTreeSet::new(), now + 5))
            .collect::<Vec<_>>()
    };
    let attempted = resolve(&r, NOW + 30);
    db.execute_batch("CREATE TEMP TRIGGER fail_handoff BEFORE INSERT ON relay_recovery BEGIN SELECT RAISE(ABORT,'handoff cut'); END;").unwrap();
    {
        let tx = db.transaction().unwrap();
        assert!(crate::store::orderings::recovery::commit(&tx, &attempted).is_err());
    }
    // The caller does not acknowledge a failed F3. Then authorization is lost
    // before retrying the local commit, while both live body and bridge remain.
    r.invalidate(NOW + 31);
    r.reconnect(NOW + 32);
    assert!(
        r.can_open_live(),
        "new authority cannot reinstall its listener"
    );
    r.live_queued();
    assert!(
        r.can_open_live(),
        "unflushed queue admission consumed the replacement"
    );
    r.live_written(SubscriptionId::from_random([92; 16]), NOW + 32);
    assert!(
        !r.can_open_live(),
        "one new authority moved the frozen bridge twice"
    );
    assert!(!r.complete());
    let retry = resolve(&r, NOW + 32);
    let first = retry
        .iter()
        .find(|cp| cp.publisher == pending.author.serialize())
        .unwrap();
    assert!(first.state.deferred.contains(&pending.id));
    assert!(first.state.barrier);
    assert!(first
        .state
        .queued
        .iter()
        .any(|range| range.since <= pending.created_at && range.until >= NOW + 30));
    db.execute_batch("DROP TRIGGER fail_handoff;").unwrap();
    {
        let tx = db.transaction().unwrap();
        crate::store::orderings::recovery::commit(&tx, &retry).unwrap();
        tx.commit().unwrap();
    }
    r.committed(&retry, &BTreeSet::new());
    let saved: Vec<RecoveryCheckpoint> = db
        .prepare("SELECT checkpoint FROM relay_recovery")
        .unwrap()
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|raw| serde_json::from_slice(&raw.unwrap()).unwrap())
        .collect();
    let mut reopened = engine(url);
    reopened.bind(&[9; 32], &saved, NOW + 33);
    assert!(!reopened.complete());
    assert!(reopened.publishers[0]
        .checkpoint
        .state
        .deferred
        .contains(&pending.id));
    h.events.push(pending.clone());
    h.run(&mut reopened, NOW + 33, 30);
    assert!(h.handled.contains(&pending.id));
    // AUTH retains a full-audit barrier; the ordinary retry and deep-audit
    // clocks still apply after the commit succeeds. Advance virtual time.
    h.run(&mut reopened, NOW + DEEP + 100, 30);
    // If the audit preceded the old AUTH gap's retry, a subsequent full audit
    // is required. Completing the shorter gap alone must not clear the barrier.
    h.run(&mut reopened, NOW + 2 * DEEP + 200, 30);
    assert!(
        reopened.complete(),
        "durable rollback/re-authentication obligation never recovered"
    );
}

#[test]
fn live_bridge_coalesces_rotations_and_stale_candidate_cannot_erase_later_gap() {
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 10);
    r.live_written(SubscriptionId::from_random([82; 16]), NOW + 10);
    let old = r
        .candidates(NOW + 10)
        .iter()
        .map(|c| c.resolve(&BTreeSet::new(), NOW + 15))
        .collect::<Vec<_>>();
    for n in 83..=120 {
        r.live_written(SubscriptionId::from_random([n; 16]), NOW + u64::from(n));
    }
    r.committed(&old, &BTreeSet::new());
    assert!(!r.complete());
    assert!(r.publishers.iter().all(|p| p
        .bridge
        .as_ref()
        .is_some_and(|r| r.until == NOW + 120 && r.since <= NOW - 7200)));
    h.ack(&mut r, NOW + 120);
    assert!(r
        .publishers
        .iter()
        .all(|p| p.checkpoint.state.queued.len() <= MAX_RANGES));
    // Repeated rotation cannot reset an already issued finite page's upper
    // bound or make interrupted/uncommitted application results complete.
    let sub = SubscriptionId::from_random([121; 16]);
    r.start(false, sub, NOW + 120).unwrap();
    r.interrupted(Some(sub), NOW + 120, false);
    assert!(!r.complete());
    h.ack(&mut r, NOW + 120);
    h.run(&mut r, NOW + 1020, 30);
    assert!(r.complete());
    assert!(r.can_open_live());
    r.live_queued();
    assert!(!r.complete());
    r.live_written(SubscriptionId::from_random([122; 16]), NOW + 1050);
    assert!(r.candidates(NOW + 1050).iter().all(|c| c
        .bridge
        .as_ref()
        .is_some_and(|r| r.since <= NOW + 120 - 7200 && r.until == NOW + 1050)));
}
#[test]
fn quiet_reopen_head_work_is_independent_of_history_size_and_relay_order() {
    for count in [2, 16, 65, 300] {
        let mut h = Harness {
            events: (0..count)
                .map(|i| event(i % 3, NOW - 1000 + i as u64, i))
                .collect(),
            hints: true,
            ..Harness::default()
        };
        let mut r = engine("wss://Relay.Example:443");
        h.run(&mut r, NOW, 600);
        assert_eq!(h.handled.len(), count);
        // Checkpoint ordering is immaterial; the authenticated logical URL
        // stays exact. Transport aliases have separate records (tested above).
        h.saved.reverse();
        let mut reopened = engine("wss://Relay.Example:443");
        reopened.bind(&[9; 32], &h.saved, NOW + 600);
        let mut wrong_relay = engine("wss://another.example/");
        wrong_relay.bind(&[9; 32], &h.saved, NOW + 600);
        assert!(wrong_relay
            .publishers
            .iter()
            .all(|p| !p.checkpoint.state.initialized));
        h.reads.clear();
        h.bodies = 0;
        h.run(&mut reopened, NOW + 600, 80);
        assert_eq!(
            h.reads.len(),
            6,
            "{count} stored events triggered range replay"
        );
        assert!(h.reads.iter().all(|q| q["limit"] == 1));
        assert!(h.bodies <= 6);
    }
}
// R12 / HANDOFF-20261019-01: keep the actual finite reader honest about what
// legacy EOSE can establish. These are boundary regressions, not a liveness fix.
fn sparse_observation(hidden: bool, hints: bool) -> (IncrementalRecovery, Harness, [u8; 32]) {
    let mut events = vec![event(0, NOW - 1, 0), event(0, NOW - 1, 1)];
    events.sort_by_key(|e| e.id);
    let hidden_id = events[1].id;
    if !hidden {
        events.truncate(1);
    }
    let mut h = Harness {
        events,
        cap: if hidden { 1 } else { 0 },
        hints,
        ..Harness::default()
    };
    let mut r = engine("wss://sparse-observation.example/");
    r.begin_observation(70, NOW, NOW + 100);
    h.run(&mut r, NOW, 60);
    (r, h, hidden_id)
}

#[test]
fn sparse_legacy_history_and_silently_capped_history_are_indistinguishable() {
    let (honest, shown, _) = sparse_observation(false, false);
    let (capped, hidden, hidden_id) = sparse_observation(true, false);
    assert_eq!(shown.reads, hidden.reads, "requests must be identical");
    assert_eq!(
        shown.replies, hidden.replies,
        "wire replies must be identical"
    );
    assert_eq!(shown.handled, hidden.handled);
    assert_eq!(shown.handled.len(), shown.events.len());
    assert!(!hidden.handled.contains(&hidden_id));
    assert_eq!(hidden.events.len(), 2);
    for r in [&honest, &capped] {
        assert!(!r.observation_complete(70));
        assert_eq!(r.observation_explicit_finish(70), None);
        let g = r.publishers[0]
            .checkpoint
            .state
            .observation
            .as_ref()
            .unwrap();
        assert_eq!(g.epoch, 1);
        assert_eq!(g.request.requested_at, NOW);
        assert_eq!(g.request.until, NOW + 100);
        assert_eq!(g.work.cap, 1);
        assert!(g.work.initialized && g.work.walk.is_none());
        assert!(g.work.deferred.is_empty());
        assert_eq!(g.work.gaps.len(), 1);
        assert_eq!(g.work.gaps[0].since, NOW - 1);
        assert_eq!(g.work.gaps[0].until, NOW - 1);
        assert!(r.publishers[1..]
            .iter()
            .all(|p| { work_complete(&p.checkpoint.state.observation.as_ref().unwrap().work) }));
    }
    assert!(shown.reads.iter().any(|q| q["limit"] == MAX_PAGE));
    assert!(shown
        .reads
        .iter()
        .all(|q| q["limit"].as_u64().unwrap() <= u64::from(MAX_PAGE)));
}

#[test]
fn sparse_history_explicit_finish_completes_but_explicit_more_keeps_the_gap() {
    let (honest, shown, _) = sparse_observation(false, true);
    let (capped, hidden, hidden_id) = sparse_observation(true, true);
    assert!(honest.observation_complete(70));
    assert_eq!(honest.observation_explicit_finish(70), Some(true));
    assert_eq!(shown.handled.len(), shown.events.len());
    assert!(!capped.observation_complete(70));
    assert!(!hidden.handled.contains(&hidden_id));
    assert!(hidden.replies.iter().any(|(_, more, _)| *more));
    assert_ne!(shown.replies, hidden.replies);
}

#[test]
fn sparse_legacy_gap_survives_reopen_and_does_not_become_completion() {
    let (_, mut h, _) = sparse_observation(false, false);
    let mut reopened = engine("wss://sparse-observation.example/");
    reopened.bind(&[9; 32], &h.saved, NOW + 60);
    reopened.begin_observation(70, NOW, NOW + 100);
    h.run(&mut reopened, NOW + 60, 60);
    assert!(!reopened.observation_complete(70));
    let goal = reopened.publishers[0]
        .checkpoint
        .state
        .observation
        .as_ref()
        .unwrap();
    assert_eq!(goal.request.requested_at, NOW);
    assert_eq!(goal.request.until, NOW + 100);
    assert_eq!(goal.work.gaps.len(), 1);
    assert_eq!(goal.work.gaps[0].since, NOW - 1);
}

#[test]
fn capped_65_event_history_and_large_same_second_collisions_are_recovered() {
    for (cap, tied) in [(7, false), (256, true)] {
        let mut h = Harness {
            events: (0..65)
                .map(|i| event(0, NOW - 1000 + if tied { 0 } else { i as u64 }, i))
                .collect(),
            cap,
            hints: false,
            ..Harness::default()
        };
        let mut r = engine("wss://relay.example/");
        h.run(&mut r, NOW, 400);
        assert_eq!(h.handled.len(), 65, "operator cap {cap}, tied={tied}");
        assert!(h.reads.iter().all(|q| q["limit"].as_u64().unwrap() <= 256));
    }
}
#[test]
fn cap_seven_tied_messages_keep_a_bounded_gap_without_starving_other_publishers() {
    let mut h = Harness {
        events: (0..65).map(|i| event(0, NOW - 1000, i)).collect(),
        cap: 7,
        hints: true,
        ..Harness::default()
    };
    h.events.push(event(1, NOW - 20, 100));
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 300);
    assert!(h.handled.contains(&h.events.last().unwrap().id));
    assert!(r.unresolved() > 0);
    assert!(r
        .publishers
        .iter()
        .all(|p| p.checkpoint.state.gaps.len() <= 16));
}
#[test]
fn unchanged_head_preserves_missed_intermediate_pending_range() {
    let mut h = Harness {
        events: (0..65)
            .map(|i| event(0, NOW - 1000 + i, i as usize))
            .collect(),
        cap: 7,
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.query(&mut r, true, NOW);
    h.query(&mut r, false, NOW + 1);
    let saved = h.saved.clone();
    let mut reopened = engine("wss://relay.example/");
    reopened.bind(&[9; 32], &saved, NOW + 2);
    h.run(&mut reopened, NOW + 2, 200);
    assert_eq!(h.handled.len(), 65);
}
#[test]
fn changed_head_scans_only_the_changed_publisher_from_previous_anchor() {
    let mut h = Harness {
        events: (0..3).map(|i| event(i, NOW - 100, 0)).collect(),
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 80);
    h.events
        .extend((0..4).map(|i| event(1, NOW + 20 + i, i as usize)));
    h.reads.clear();
    h.run(&mut r, NOW + 80, 80);
    let ranges: Vec<_> = h.reads.iter().filter(|q| q["limit"] != 1).collect();
    assert!(!ranges.is_empty());
    assert!(ranges
        .iter()
        .all(|q| q["authors"][0] == authors()[1].to_string()
            && q["since"].as_u64().unwrap() >= NOW - 100));
    assert_eq!(h.handled.len(), 7);
}
#[test]
fn offline_overlap_uses_previous_observation_and_deep_audit_finds_very_old_insertions() {
    let mut h = Harness {
        events: vec![event(0, NOW - 100, 0)],
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 60);
    let late = event(0, NOW - 7000, 1);
    h.events.push(late.clone());
    let mut reopened = engine("wss://relay.example/");
    reopened.bind(&[9; 32], &h.saved, NOW + 10_000);
    h.run(&mut reopened, NOW + 10_000, 80);
    assert!(h.handled.contains(&late.id));
    let ancient = event(0, NOW - 90_000, 2);
    h.events.push(ancient.clone());
    h.run(&mut reopened, NOW + DEEP, 100);
    assert!(h.handled.contains(&ancient.id));
}
#[test]
fn future_head_does_not_hide_present_history_or_advance_normal_anchor() {
    let mut h = Harness {
        events: vec![
            event(0, NOW + 1700, 1),
            event(0, NOW - 100, 2),
            event(0, NOW - 101, 3),
        ],
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 100);
    assert_eq!(h.handled.len(), 3);
    assert_eq!(
        r.publishers[0].checkpoint.state.anchor.unwrap().at,
        NOW - 100
    );
    assert!(r.publishers[0].checkpoint.state.observed <= NOW + 100);
}
#[test]
fn page_before_f3_is_replayed_and_after_f3_resumes_saved_frontier() {
    let mut r = engine("wss://relay.example/");
    let mut h = Harness {
        events: vec![event(0, NOW - 100, 1)],
        hints: true,
        ..Harness::default()
    };
    let sub = SubscriptionId::from_random([1; 16]);
    r.start(true, sub, NOW).unwrap();
    r.received(sub, &h.events[0]);
    r.finished(PageEnd::from(sub), NOW);
    assert!(r.publishers.iter().all(|p| !p.checkpoint.state.initialized));
    assert!(h.saved.is_empty());
    let mut crashed = engine("wss://relay.example/");
    h.run(&mut crashed, NOW, 80);
    assert!(h.handled.contains(&h.events[0].id));
    let mut reopened = engine("wss://relay.example/");
    reopened.bind(&[9; 32], &h.saved, NOW + 80);
    h.reads.clear();
    h.run(&mut reopened, NOW + 80, 80);
    assert!(h.reads.iter().all(|q| q["limit"] == 1));
}
#[test]
fn deferred_ids_survive_reopen_and_retry_without_restarting_other_publishers() {
    let mut h = Harness {
        events: vec![event(0, NOW - 100, 1), event(1, NOW - 100, 2)],
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 60);
    let late = event(0, NOW - 200, 3);
    r.received(SubscriptionId::from_random([99; 16]), &late);
    h.ack(&mut r, NOW + 60);
    h.events.push(late.clone());
    let mut reopened = engine("wss://relay.example/");
    reopened.bind(&[9; 32], &h.saved, NOW + 65);
    h.reads.clear();
    h.run(&mut reopened, NOW + 65, 30);
    assert!(h.reads.iter().any(|q| q["ids"]
        .as_array()
        .is_some_and(|ids| ids.contains(&serde_json::json!(hex(&late.id))))));
    assert!(h.handled.contains(&late.id));
    assert!(reopened.publishers[0].checkpoint.state.deferred.is_empty());
}
#[test]
fn malformed_empty_overflow_and_auth_pages_never_claim_coverage() {
    for mode in 0..4 {
        let mut r = engine("wss://relay.example/");
        let sub = SubscriptionId::from_random([1; 16]);
        r.start(true, sub, NOW).unwrap();
        if mode == 0 {
            r.malformed(Some(sub));
        }
        if mode == 1 {
            r.received(sub, &event(0, NOW, 1));
            assert!(!r.received(sub, &event(0, NOW, 2)));
        }
        r.finished(
            PageEnd {
                subscription: sub,
                auth: mode == 2,
                more: mode == 3,
                finish: true,
            },
            NOW,
        );
        let mut h = Harness::default();
        h.ack(&mut r, NOW);
        assert!(!r.publishers[0].checkpoint.state.initialized);
        assert!(r.unresolved() > 0);
    }
}
#[test]
fn flood_keeps_state_bounded_and_stalled_range_does_not_block_head_checks() {
    let mut r = engine("wss://relay.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 30);
    for i in 0..2000 {
        r.received(
            SubscriptionId::from_random([99; 16]),
            &event(0, NOW - 99_000 + i, i as usize),
        );
    }
    h.ack(&mut r, NOW + 30);
    let cp = &r.publishers[0].checkpoint;
    assert!(cp.state.deferred.len() <= 64);
    assert!(cp.state.queued.len() <= 16);
    assert!(serde_json::to_vec(cp).unwrap().len() < MAX_RECORD_BYTES);
    r.start(false, SubscriptionId::from_random([2; 16]), NOW + 40)
        .unwrap();
    assert!(r
        .start(true, SubscriptionId::from_random([1; 16]), NOW + 60)
        .is_some());
}
#[test]
fn late_backdated_event_after_live_eose_is_not_filtered_by_now() {
    let mut r = engine("wss://relay.example/");
    let late = event(0, NOW - 5000, 1);
    assert!(r.received(SubscriptionId::from_random([99; 16]), &late));
    let candidate = r.candidates(NOW).remove(0);
    assert_eq!(candidate.event_ids().collect::<Vec<_>>(), vec![late.id]);
}

#[test]
fn an_individually_refused_head_backs_off_and_leaves_other_publishers_a_turn() {
    let mut r = engine("wss://relay.example/");
    r.single_heads = true;
    let sub = SubscriptionId::from_random([1; 16]);
    r.start(true, sub, NOW).unwrap();
    r.interrupted(Some(sub), NOW, true);
    Harness::default().ack(&mut r, NOW);
    assert_eq!(r.publishers[0].head_at, NOW + 60);
    r.start(true, SubscriptionId::from_random([2; 16]), NOW + 1)
        .unwrap();
    assert_eq!(r.head.as_ref().unwrap().pages[0].query.publisher, 1);
}

#[test]
fn serialized_heads_rotate_publishers_when_admission_outlasts_the_poll_interval() {
    let mut recovery = engine("wss://relay.example/");
    recovery.single_heads = true; // Learned after the relay refuses a batched filter.
    let mut now = NOW;
    let mut queried = Vec::new();
    for turn in 0..authors().len() {
        let sub = SubscriptionId::from_random([turn as u8 + 1; 16]);
        recovery.start(true, sub, now).unwrap();
        queried.push(recovery.head.as_ref().unwrap().pages[0].query.publisher);
        // Another owner's protected finite page can legitimately hold a
        // cap-one relay longer than the sixty-second head poll interval.
        now += 120;
        recovery.finished(
            PageEnd {
                subscription: sub,
                more: false,
                auth: false,
                finish: true,
            },
            now,
        );
        Harness::default().ack(&mut recovery, now);
    }
    assert_eq!(
        queried,
        vec![0, 1, 2],
        "the first publisher monopolized every head opportunity"
    );
}

#[test]
fn a_failed_head_does_not_reopen_reconciled_old_history() {
    let mut h = Harness {
        events: (0..300)
            .map(|i| event(0, NOW - 90_000 + i, i as usize))
            .chain([event(0, NOW - 1, 301)])
            .collect(),
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 200);
    let sub = SubscriptionId::from_random([99; 16]);
    r.start(true, sub, NOW + 240).unwrap();
    r.interrupted(Some(sub), NOW + 250, false);
    h.ack(&mut r, NOW + 250);
    assert_eq!(r.publishers[0].checkpoint.state.gaps[0].since, NOW - 1);
    h.reads.clear();
    h.run(&mut r, NOW + 250 + OVERLAP, 120);
    assert!(
        h.reads
            .iter()
            .filter(|q| q["limit"] != 1 && q["authors"][0] == authors()[0].to_string())
            .all(|q| { q["since"].as_u64().unwrap() >= NOW - 7200 }),
        "a failed head triggered a full retained-history scan"
    );
    assert!(r.publishers[0].checkpoint.state.gaps.is_empty());
}

#[test]
fn pending_application_capacity_does_not_block_older_completion_evidence() {
    let mut r = engine("wss://relay.example/");
    let sub = SubscriptionId::from_random([1; 16]);
    let newest = event(0, NOW - 10, 1);
    r.start(true, sub, NOW).unwrap();
    r.received(sub, &newest);
    r.finished(PageEnd::from(sub), NOW);
    let mut h = Harness::default();
    h.ack(&mut r, NOW);
    let filters = r
        .start(false, SubscriptionId::from_random([2; 16]), NOW + 1)
        .unwrap();
    assert!(
        filters.contains("\"limit\":32"),
        "deferred latest proposal blocked older signatures"
    );
}
#[test]
fn completed_page_uses_prior_f3_outcomes_after_seen_cache_eviction() {
    let mut r = engine("wss://relay.example/");
    let sub = SubscriptionId::from_random([1; 16]);
    let e = event(0, NOW - 1, 1);
    r.start(true, sub, NOW).unwrap();
    r.received(sub, &e);
    r.committed(&[], &BTreeSet::from([e.id])); // Earlier F3, before this page's EOSE.
    r.finished(PageEnd::from(sub), NOW + 1);
    let cp = r
        .candidates(NOW + 1)
        .into_iter()
        .find(|c| c.event_ids().any(|id| id == e.id))
        .unwrap()
        .resolve(&BTreeSet::new(), NOW + 2);
    assert!(cp.state.deferred.is_empty());
}
/// S4, checked 28 September 2026. A message this device cannot use yet (for
/// example one naming a coin it does not know) stays owed, but it does not
/// hold the reading position: newer messages from the same member and from
/// another member are still read. What it costs is S18: it is fetched again
/// by id, and recovery never counts as complete while it is owed.
#[test]
fn s4_an_unusable_message_does_not_stop_newer_ones_from_being_read() {
    let unusable = event(0, NOW - 300, 1);
    let mut h = Harness {
        events: vec![unusable.clone()],
        hints: true,
        ..Harness::default()
    };
    h.withheld.insert(unusable.id);
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 30);
    assert!(!h.handled.contains(&unusable.id));
    let same = event(0, NOW + 40, 2);
    let other = event(1, NOW + 41, 3);
    h.events.extend([same.clone(), other.clone()]);
    h.run(&mut r, NOW + 45, 60);
    assert!(
        h.handled.contains(&same.id),
        "S4: a newer message from the same member was not read"
    );
    assert!(
        h.handled.contains(&other.id),
        "S4: another member's newer message was not read"
    );
    assert!(
        h.reads.iter().any(|q| q["ids"]
            .as_array()
            .is_some_and(|ids| ids.contains(&serde_json::json!(hex(&unusable.id))))),
        "S18: the unusable message is fetched again by id"
    );
    assert!(
        !r.complete(),
        "S18: recovery stays incomplete while the message is owed"
    );
}
#[test]
fn missing_deferred_id_empty_eose_keeps_obligation_and_backs_off() {
    let mut r = engine("wss://relay.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 30);
    let missing = event(0, NOW - 100, 1);
    r.received(SubscriptionId::from_random([99; 16]), &missing);
    h.ack(&mut r, NOW + 30);
    h.query(&mut r, false, NOW + 35);
    assert_eq!(r.publishers[0].checkpoint.state.deferred, vec![missing.id]);
    assert!(r.publishers[0].checkpoint.state.retry_at >= NOW + 95);
}
#[test]
fn unavailable_retry_batch_does_not_starve_later_ids() {
    let mut r = engine("wss://relay.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 30);
    for i in 0..32 {
        let e = event(0, NOW - 100, i);
        r.received(SubscriptionId::from_random([99; 16]), &e);
        if i >= 16 {
            h.events.push(e);
        }
    }
    h.ack(&mut r, NOW + 30);
    h.query(&mut r, false, NOW + 35);
    h.query(&mut r, false, NOW + 95);
    assert!(h.events.iter().all(|e| h.handled.contains(&e.id)));
    assert_eq!(r.publishers[0].checkpoint.state.deferred.len(), 16);
}
#[test]
fn restored_coverage_outside_current_admission_window_is_not_trusted() {
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 30);
    h.saved[0].state.frontier = u64::MAX;
    h.saved[0].state.gaps.push(Range {
        since: NOW - 1,
        until: u64::MAX,
        retry_at: u64::MAX,
    });
    let mut reopened = engine("wss://relay.example/");
    reopened.bind(&[9; 32], &h.saved, NOW + 30);
    let s = &reopened.publishers[0].checkpoint.state;
    assert!(!s.initialized);
    assert_eq!(s.frontier, reopened.floor);
    assert_eq!(s.gaps.len(), 1);
    assert_eq!(s.gaps[0].since, reopened.floor);
    assert_eq!(s.gaps[0].until, NOW + 30 + FUTURE_BOUND_SECONDS);
}
#[test]
fn reconnect_resumes_a_deep_audit_and_clock_rollback_reinitializes_optional_coverage() {
    let mut h = Harness {
        events: (0..65)
            .map(|i| event(0, NOW - 90_000 + i, i as usize))
            .collect(),
        cap: 7,
        hints: true,
        ..Harness::default()
    };
    let mut r = engine("wss://relay.example/");
    h.run(&mut r, NOW, 200);
    for _ in 0..3 {
        h.query(&mut r, false, NOW + DEEP);
    }
    let saved = h.saved.clone();
    let mut reopened = engine("wss://relay.example/");
    reopened.bind(&[9; 32], &saved, NOW + DEEP + 1);
    assert!(reopened
        .publishers
        .iter()
        .any(|p| p.checkpoint.state.audit.is_some() || p.checkpoint.state.walk.is_some()));
    h.run(&mut reopened, NOW + DEEP + 1, 200);
    assert!(reopened
        .publishers
        .iter()
        .all(|p| p.checkpoint.state.deep_at >= NOW + DEEP));
    let mut backwards = engine("wss://relay.example/");
    backwards.bind(&[9; 32], &h.saved, NOW - 1000);
    assert!(backwards
        .publishers
        .iter()
        .all(|p| !p.checkpoint.state.initialized));
}

#[test]
fn repair_retains_full_walk_witness_until_exact_ids_resolve() {
    let mut r = engine("wss://repair-witness.example/");
    let owed = event(0, NOW - 30, 912);
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 10);
    h.events.push(owed.clone());
    h.withheld.insert(owed.id);
    r.invalidate(NOW + 10);
    h.ack(&mut r, NOW + 10);
    h.run(&mut r, NOW + 11, 100);
    let state = &r.publishers[0].checkpoint.state;
    let repair = state
        .repair
        .as_ref()
        .expect("unresolved ID still owns repair");
    assert!(repair.work.initialized, "full walk did not finish");
    assert!(
        repair.work.walk.is_none(),
        "missing ID restarted the full walk"
    );
    assert!(repair.work.deferred.contains(&owed.id));
    assert!(state.barrier);
    let full_reads = h
        .reads
        .iter()
        .filter(|filter| {
            filter["since"] == r.floor && filter["limit"] != 1 && filter["ids"].is_null()
        })
        .count();
    h.withheld.remove(&owed.id);
    h.run(&mut r, NOW + 111, 90);
    assert!(r
        .publishers
        .iter()
        .all(|p| p.checkpoint.state.repair.is_none()));
    assert!(!r.publishers[0].checkpoint.state.barrier);
    assert_eq!(
        full_reads,
        h.reads
            .iter()
            .filter(|filter| filter["since"] == r.floor
                && filter["limit"] != 1
                && filter["ids"].is_null())
            .count(),
        "resolving one exact ID forced another full scan"
    );
}

#[test]
fn late_pre_auth_f3_cannot_erase_new_auth_repair_or_goal_generation() {
    let mut r = engine("wss://auth-f3.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 10);
    r.begin_observation(19, NOW + 10, NOW + 100);
    let sub = SubscriptionId::from_random([201; 16]);
    assert!(r.start(false, sub, NOW + 10).is_some(), "goal not eligible");
    r.request_written(sub, NOW + 10);
    r.finished(
        PageEnd {
            subscription: sub,
            auth: false,
            more: false,
            finish: true,
        },
        NOW + 10,
    );
    let old: Vec<_> = r
        .candidates(NOW + 10)
        .iter()
        .map(|candidate| candidate.resolve(&h.handled, NOW + 11))
        .collect();
    r.invalidate(NOW + 11);
    r.committed(&old, &h.handled);
    assert!(!r.observation_complete(19));
    assert!(
        !r.candidates(NOW + 11).is_empty(),
        "old F3 discarded later AUTH input"
    );
    h.ack(&mut r, NOW + 11);
    assert!(r
        .publishers
        .iter()
        .all(|publisher| publisher.checkpoint.state.barrier));
    h.run(&mut r, NOW + 12, 100);
    assert!(r.observation_complete(19));
    assert!(r
        .publishers
        .iter()
        .all(|publisher| !publisher.checkpoint.state.barrier));
}

#[test]
fn finite_observation_requires_written_and_ignores_later_maintenance() {
    let mut r = engine("wss://finite-goal.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 10);
    r.begin_observation(21, NOW + 10, NOW + 100);
    for i in 0..6 {
        let sub = SubscriptionId::from_random([150 + i; 16]);
        if r.start(false, sub, NOW + 10).is_some() {
            // A completed relay page without the exact write handoff is not a receipt.
            r.finished(
                PageEnd {
                    subscription: sub,
                    auth: false,
                    more: false,
                    finish: true,
                },
                NOW + 10,
            );
            h.ack(&mut r, NOW + 10);
        }
    }
    assert!(!r.observation_complete(21));
    let pending_writes: Vec<_> = r
        .publishers
        .iter()
        .flat_map(|publisher| publisher.closed.iter().filter_map(|page| page.subscription))
        .collect();
    for sub in pending_writes {
        r.request_written(sub, NOW + 11);
    }
    h.ack(&mut r, NOW + 11);
    h.run(&mut r, NOW + 11, 30);
    assert!(r.observation_complete(21));
    assert_eq!(r.observation_explicit_finish(21), Some(true));
    let live = SubscriptionId::from_random([173; 16]);
    r.live_written(live, NOW + 50);
    let later = event(0, NOW + 49, 30);
    assert!(r.received(live, &later));
    h.ack(&mut r, NOW + 50); // Unknown live outcome stays owed globally.
    assert!(!r.complete());
    assert!(
        r.observation_complete(21),
        "later live work erased a historical goal receipt"
    );
    r.invalidate_observation(21); // Prefix owner reports loss before accepting receipt.
    assert!(!r.observation_complete(21));
    h.run(&mut r, NOW + 51, 40);
    assert!(r.observation_complete(21));
    assert!(
        h.reads
            .iter()
            .filter(|f| f["limit"] != 1 && f["since"] == r.floor && f["ids"].is_null())
            .any(|f| f["until"] == NOW + 100),
        "goal cut drifted"
    );
}

/// The five-author app trace needed a range page, its inclusive timestamp
/// boundary and an empty older page for each author. Model a three-second
/// host/F3 cadence, not slow network replies. Ordinary walks remain owed, but
/// must not consume half of the explicit check's unchanged sixty-second budget.
#[test]
fn five_author_finite_observation_gets_bounded_priority_over_ordinary_walks() {
    let keys: Vec<_> = (1..=5)
        .map(|i| {
            Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[i; 32]).unwrap())
                .x_only_public_key()
                .0
        })
        .collect();
    let mut r = IncrementalRecovery::new(
        &keys,
        "wss://five-author-check.example/",
        NOW - 7200,
        7200,
        9389,
        NOW,
    );
    r.bind(&[9; 32], &[], NOW);
    let mut h = Harness::default();
    for (author, count) in [20, 18, 6, 11, 9].into_iter().enumerate() {
        for n in 0..count {
            h.events.push(Admitted {
                author: keys[author],
                created_at: NOW - 200 + n as u64,
                id: sha256::Hash::hash(format!("five-{author}-{n}").as_bytes()).to_byte_array(),
                content: "test".into(),
            });
        }
    }
    // All ordinary walks are already eligible when the local check starts.
    assert!(h.query(&mut r, true, NOW));
    assert!(r
        .publishers
        .iter()
        .all(|p| p.checkpoint.state.walk.is_some()));
    let original_cut = NOW + 100;
    r.begin_observation(71, NOW, original_cut);
    let mut ranges = 0;
    for elapsed in (0..crate::store::signing_delivery::READ_TIME).step_by(3) {
        if r.observation_complete(71) {
            break;
        }
        ranges += usize::from(h.query(&mut r, false, NOW + elapsed));
        for p in &r.publishers {
            let goal = p.checkpoint.state.observation.as_ref().unwrap();
            assert_eq!(goal.request.episode, 71);
            assert_eq!(goal.request.requested_at, NOW);
            assert_eq!(goal.request.until, original_cut);
        }
    }
    eprintln!(
        "five-author finite check: ranges={ranges} completed={} ordinary_complete={}",
        r.observation_complete(71),
        r.publishers
            .iter()
            .filter(|p| p.checkpoint.state.initialized)
            .count()
    );
    assert!(
        r.observation_complete(71),
        "ordinary walks delayed the original finite check past its read budget"
    );
    assert!(r
        .publishers
        .iter()
        .all(|p| work_complete(&p.checkpoint.state.observation.as_ref().unwrap().work)));
    assert_eq!(h.handled.len(), h.events.len());
    // An ordinary walk cannot borrow the finite check's receipt. It still
    // finishes separately after the bounded observation work.
    assert!(r
        .publishers
        .iter()
        .all(|p| p.checkpoint.state.walk.is_some()));
    h.run(&mut r, NOW + 60, 30);
    assert!(r.publishers.iter().all(|p| p.checkpoint.state.initialized));
    assert!(r.observation_complete(71));
}

#[test]
fn ordinary_recovery_rotation_preserves_every_eligible_class() {
    for with_walk in [false, true] {
        let mut r = engine("wss://priority-fairness.example/");
        let floor = r.floor;
        let p = &mut r.publishers[0];
        let s = &mut p.checkpoint.state;
        s.deferred.push([9; 32]);
        s.audit = Some(new_walk(floor, NOW, NOW, true, false, None));
        begin_repair(s, floor, NOW);
        s.queued.push(Range {
            since: floor,
            until: NOW,
            retry_at: 0,
        });
        s.observation = Some(new_goal(
            ObservationRequest {
                episode: 84,
                requested_at: NOW,
                until: NOW + 100,
            },
            floor,
        ));
        if with_walk {
            s.walk = Some(new_walk(floor, NOW, NOW, false, false, None));
        }
        let always_owed = s.clone();
        let mut ordinary = Vec::new();
        // Keep every source perpetually eligible; a small finite goal ending
        // early must not conceal starvation of a slower repair or retry queue.
        for _ in 0..24 {
            p.checkpoint.state = always_owed.clone();
            let q = next_range(p, 0, floor, 7200, NOW).unwrap();
            assert_ne!(q.purpose, Purpose::Observation);
            ordinary.push(q.purpose);
        }
        for purpose in [
            Purpose::Retry,
            Purpose::Walk,
            Purpose::Audit,
            Purpose::Repair,
        ] {
            assert!(
                ordinary.iter().filter(|p| **p == purpose).count() >= 3,
                "eligible {purpose:?} class was starved"
            );
        }
    }
}

#[test]
fn finite_observation_route_priority_is_bounded_across_replaced_goals() {
    for replace in [false, true] {
        for with_walk in [false, true] {
            let mut r = engine("wss://route-priority-fairness.example/");
            let floor = r.floor;
            for p in &mut r.publishers {
                let s = &mut p.checkpoint.state;
                s.deferred.push([9; 32]);
                s.audit = Some(new_walk(floor, NOW, NOW, true, false, None));
                begin_repair(s, floor, NOW);
                s.queued.push(Range {
                    since: floor,
                    until: NOW,
                    retry_at: 0,
                });
                if with_walk {
                    s.walk = Some(new_walk(floor, NOW, NOW, false, false, None));
                }
            }
            assert!(r.replace_observation(1, NOW, NOW + 100));
            let owed: Vec<_> = r
                .publishers
                .iter()
                .map(|p| p.checkpoint.state.clone())
                .collect();
            let mut consecutive = 0;
            let mut served = vec![Vec::new(); r.publishers.len()];
            // Keep all classes eligible. Retiring the synthetic request below
            // advances only this scheduler test; it grants no page receipt.
            for turn in 0..(2 * 5 * r.publishers.len() * (OBSERVATION_BURST + 1)) {
                for (p, state) in r.publishers.iter_mut().zip(&owed) {
                    p.checkpoint.state = state.clone();
                }
                if replace {
                    assert!(r.replace_observation(turn as u64 + 2, NOW, NOW + 100));
                }
                assert!(r
                    .start_with_priority(
                        false,
                        SubscriptionId::from_random([17; 16]),
                        NOW,
                        Some(if replace { turn as u64 + 2 } else { 1 })
                    )
                    .is_some());
                let query = r.range.take().unwrap().pages.remove(0).query;
                if query.purpose == Purpose::Observation {
                    consecutive += 1;
                    assert!(
                        consecutive <= OBSERVATION_BURST,
                        "observation replacement reset the shared fairness allowance"
                    );
                } else {
                    consecutive = 0;
                    served[query.publisher].push(query.purpose);
                }
            }
            for ordinary in served {
                for purpose in [
                    Purpose::Retry,
                    Purpose::Walk,
                    Purpose::Audit,
                    Purpose::Repair,
                ] {
                    assert!(
                        ordinary.iter().filter(|p| **p == purpose).count() >= 2,
                        "eligible publisher/class {purpose:?} was starved"
                    );
                }
            }
        }
    }
}

#[test]
fn finite_observation_idle_ordinary_work_does_not_replenish_priority() {
    let mut r = engine("wss://route-priority-idle.example/");
    assert!(r.replace_observation(1, NOW, NOW + 100));
    for _ in 0..10 {
        assert!(r
            .start(false, SubscriptionId::from_random([18; 16]), NOW)
            .is_some());
        assert_eq!(
            r.range.take().unwrap().pages[0].query.purpose,
            Purpose::Observation
        );
    }
    assert_eq!(r.observation_turns, OBSERVATION_BURST);
    r.publishers[0].checkpoint.state.deferred.push([9; 32]);
    assert!(r.replace_observation(2, NOW, NOW + 100));
    assert!(r
        .start(false, SubscriptionId::from_random([19; 16]), NOW)
        .is_some());
    assert_eq!(
        r.range.take().unwrap().pages[0].query.purpose,
        Purpose::Retry
    );
    assert_eq!(r.observation_turns, 0);
}

/// A wallet shares one request credit per second across its three routes.
/// Each plain-EOSE author needs its range, inclusive boundary and older page.
/// Delay F3 by two seconds: consuming a reply is not a completion receipt.
#[test]
fn finite_observation_fits_shared_three_route_credits_with_delayed_commits() {
    shared_observation([19, 13, 5, 16, 15], None);
}

#[test]
fn finite_observation_larger_histories_fit_shared_credits_with_due_heads() {
    // The first workload has the failed app's multi-page shape; the second
    // checks a wider range instead of tuning only for that one trace.
    for counts in [[27, 53, 41, 27, 10], [110, 96, 65, 80, 60]] {
        shared_observation(counts, Some(20));
    }
}

#[test]
fn finite_observation_larger_pages_keep_commits_boundaries_and_retries_separate() {
    for withheld in [false, true] {
        let mut r = IncrementalRecovery::new(
            &authors()[..1],
            "wss://observation-page-policy.example/",
            0,
            7200,
            9389,
            NOW,
        );
        r.bind(&[9; 32], &[], NOW);
        let mut h = Harness {
            events: (0..160)
                .map(|i| event(0, NOW - 200 + i, i as usize))
                .collect(),
            ..Harness::default()
        };
        assert!(h.query(&mut r, true, NOW));
        let owed = h.events[158].id; // The head has already handled event 159.
        if withheld {
            h.withheld.insert(owed);
        }
        r.begin_observation(85, NOW, NOW + 100);
        h.defer_commit = true;
        assert!(h.query(&mut r, false, NOW));
        assert_eq!(h.reads.last().unwrap()["limit"], 128);
        assert_eq!(r.publishers[0].closed[0].events.len(), 128);
        assert!(!r.observation_complete(85));
        let original = r.publishers[0]
            .checkpoint
            .state
            .observation
            .clone()
            .unwrap();
        assert_eq!(original.work.cap, 0, "uncommitted page changed coverage");
        assert_eq!(original.work.walk.as_ref().unwrap().until, NOW + 100);
        h.ack(&mut r, NOW + 1);
        assert!(r.publishers[0].checkpoint.state.valid(0));
        // The unresolved outcome keeps its original five-second retry backoff.
        assert!(h.query(&mut r, false, NOW + 6));
        let next = h.reads.last().unwrap();
        if withheld {
            assert_eq!(next["limit"], 16);
            assert_eq!(next["ids"].as_array().unwrap().len(), 1);
            assert_eq!(next["ids"][0], hex(&owed));
            h.withheld.clear();
        } else {
            assert_eq!(next["limit"], 32);
            assert_eq!(next["since"], next["until"]);
        }
        h.defer_commit = false;
        h.ack(&mut r, NOW + 7);
        h.run(&mut r, NOW + 7, 150);
        assert_eq!(h.handled.len(), 160);
        assert!(r.observation_complete(85));
        assert!(
            r.publishers[0].checkpoint.state.initialized,
            "ordinary recovery still needs its own receipts"
        );
        // Larger finite ranges fit the existing reservation policy. No actor
        // pool, event bound, checkpoint bound or per-turn budget is increased.
        let page_bytes = crate::socket::hub::policy::page_bytes(128).unwrap();
        assert!(3 * page_bytes <= crate::socket::hub::policy::PAGE_POOL_BYTES);
    }
}

fn shared_observation(counts: [usize; 5], head_after: Option<u64>) {
    let (finished_at, _, _) = shared_observation_schedule(counts, head_after, 0);
    assert!(
        finished_at.is_some(),
        "original finite check exceeded its shared-credit read budget"
    );
}

/// An app begins a handoff after earlier finite and ordinary recovery turns.
/// Exercise every class cursor, rather than assuming a fresh observation burst.
/// The unchanged bounded read must complete this healthy, small-history shape.
#[test]
fn finite_observation_warm_schedulers_complete_within_original_budget() {
    let results: Vec<_> = (0..8)
        .map(|cursor| shared_observation_schedule([22, 21, 15, 8, 16], Some(35), cursor))
        .collect();
    assert!(
        results
            .iter()
            .all(|(finished, _, complete)| finished.is_some() && complete.iter().all(|done| *done)),
        "healthy finite history depends on the initial service cursor"
    );
}

fn shared_observation_schedule(
    counts: [usize; 5],
    head_after: Option<u64>,
    class_cursor: usize,
) -> (Option<u64>, u64, [bool; 3]) {
    shared_observation_position(counts, head_after, class_cursor, 0, false, 2)
}

#[test]
fn finite_observation_mixed_positions_and_delayed_commits_keep_the_original_budget() {
    for turns in 0..=OBSERVATION_BURST {
        for mixed in [false, true] {
            for delay in [2, 3] {
                let (done, _, routes) = shared_observation_position(
                    [22, 21, 15, 8, 16],
                    Some(35),
                    3,
                    turns,
                    mixed,
                    delay,
                );
                assert!(
                    done.is_some() && routes.iter().all(|done| *done),
                    "warm route turns={turns} mixed={mixed} commit delay={delay} did not finish"
                );
            }
        }
    }
}

#[test]
fn finite_observation_slow_commits_still_refuse_incomplete_history() {
    let (done, _, routes) =
        shared_observation_position([22, 21, 15, 8, 16], Some(35), 3, OBSERVATION_BURST, true, 4);
    assert!(done.is_none());
    assert!(
        routes.iter().filter(|done| **done).count() < 2,
        "slow pages unexpectedly satisfied the original read budget"
    );
}

fn shared_observation_position(
    counts: [usize; 5],
    head_after: Option<u64>,
    class_cursor: usize,
    observation_turns: usize,
    mixed: bool,
    commit_delay: u64,
) -> (Option<u64>, u64, [bool; 3]) {
    shared_observation_budget(
        counts,
        head_after,
        class_cursor,
        observation_turns,
        mixed,
        commit_delay,
        crate::store::signing_delivery::READ_TIME,
    )
}

// Different schedules receive their full budget before starting. No running
// read or committed receipt is renewed by this pure scheduler experiment.
fn shared_observation_budget<const N: usize>(
    counts: [usize; N],
    head_after: Option<u64>,
    class_cursor: usize,
    observation_turns: usize,
    mixed: bool,
    commit_delay: u64,
    budget: u64,
) -> (Option<u64>, u64, [bool; 3]) {
    assert!((1..=20).contains(&N));
    let keys: Vec<_> = (1..=N)
        .map(|i| {
            Keypair::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[u8::try_from(i).unwrap(); 32]).unwrap(),
            )
            .x_only_public_key()
            .0
        })
        .collect();
    let mut routes = Vec::new();
    for route in 0..3 {
        let mut r = IncrementalRecovery::new(
            &keys,
            &format!("wss://shared-credit-{route}.example/"),
            NOW - 7200,
            7200,
            9389,
            NOW,
        );
        r.bind(&[9; 32], &[], NOW);
        let mut h = Harness::default();
        for (author, count) in counts.into_iter().enumerate() {
            for n in 0..count {
                h.events.push(Admitted {
                    author: keys[author],
                    created_at: NOW - 200 + n as u64,
                    id: sha256::Hash::hash(format!("shared-{author}-{n}").as_bytes())
                        .to_byte_array(),
                    content: "test".into(),
                });
            }
        }
        assert!(h.query(&mut r, true, NOW));
        assert!(r
            .publishers
            .iter()
            .all(|p| p.checkpoint.state.walk.is_some()));
        r.next_publisher = 3; // The real observation can begin mid-rotation.
        r.next_observation_publisher = if mixed { route } else { 3 };
        r.observation_turns = if mixed {
            (observation_turns + route) % (OBSERVATION_BURST + 1)
        } else {
            observation_turns
        };
        for (author, p) in r.publishers.iter_mut().enumerate() {
            p.next_class = if mixed {
                class_cursor + author + route
            } else {
                class_cursor
            };
        }
        r.begin_observation(83, NOW, NOW + 100);
        if let Some(after) = head_after {
            for p in &mut r.publishers {
                p.head_at = NOW + after;
            }
        }
        h.defer_commit = true;
        routes.push((r, h, None::<u64>));
    }
    let mut allowance = crate::socket::recovery_schedule::RecoverySchedule::new(NOW);
    while allowance.available() {
        allowance.charge();
    } // Already-busy wallet.
    let mut next_route = 0;
    let mut queries = 0;
    let mut finished_at = None;
    for elapsed in 0..budget {
        let now = NOW + elapsed;
        allowance.observe(now);
        for (r, h, due) in &mut routes {
            if due.is_some_and(|at| now >= at) {
                h.ack(r, now);
                *due = None;
            }
            for p in &r.publishers {
                let goal = p.checkpoint.state.observation.as_ref().unwrap();
                assert_eq!(
                    goal.request,
                    ObservationRequest {
                        episode: 83,
                        requested_at: NOW,
                        until: NOW + 100
                    }
                );
            }
        }
        if routes.iter().all(|(r, _, _)| r.observation_complete(83)) {
            finished_at = Some(elapsed);
            break;
        }
        if allowance.available() {
            for offset in 0..routes.len() {
                let i = (next_route + offset) % routes.len();
                let (r, h, due) = &mut routes[i];
                if due.is_some() {
                    continue;
                }
                let was_complete = r.observation_complete(83);
                let head = r.ready(true, now);
                if h.query(r, head, now) {
                    allowance.charge();
                    queries += 1;
                    assert_eq!(
                        r.observation_complete(83),
                        was_complete,
                        "network page completed the observation before F3"
                    );
                    *due = Some(now + commit_delay);
                    next_route = (i + 1) % routes.len();
                    break;
                }
            }
        }
        assert!(
            queries <= elapsed,
            "query allowance was replenished by a wake"
        );
    }
    let complete: [bool; 3] = std::array::from_fn(|i| routes[i].0.observation_complete(83));
    eprintln!("shared-credit finite check: counts={counts:?} head_after={head_after:?} class_cursor={class_cursor} observation_turns={observation_turns} mixed={mixed} commit_delay={commit_delay} queries={queries} completed_at={finished_at:?} routes={complete:?}");
    for (mut r, mut h, _) in routes {
        // Preserve the original five-publisher intake assertion. A larger
        // counterexample may time out before even receiving every event.
        if N == 5 || r.observation_complete(83) {
            assert_eq!(h.handled.len(), h.events.len());
        }
        // Preference is bounded. An ordinary page cannot borrow the finite
        // receipt, and every ordinary walk must still be able to finish.
        // Continuing this reducer model below is not permission to mark an
        // expired application delivery episode Checked.
        if class_cursor == 0 {
            assert!(r.publishers.iter().all(|p| !p.checkpoint.state.initialized));
        }
        h.defer_commit = false;
        h.ack(&mut r, NOW + budget);
        h.run(&mut r, NOW + budget, (N * 16).try_into().unwrap());
        assert!(r.publishers.iter().all(|p| p.checkpoint.state.initialized));
        assert!(r.observation_complete(83));
    }
    (finished_at, queries, complete)
}

#[test]
fn new_observation_waits_for_paginated_predecessor_and_never_reuses_its_receipt() {
    let mut r = engine("wss://goal-successor.example/");
    let mut h = Harness {
        hints: true,
        events: (0..170)
            .map(|i| event(0, NOW - 100 + i, i as usize))
            .collect(),
        ..Harness::default()
    };
    h.run(&mut r, NOW, 30);
    r.begin_observation(31, NOW + 30, NOW + 100);
    assert!(h.query(&mut r, false, NOW + 31));
    assert_eq!(h.reads.last().unwrap()["limit"], OBSERVATION_PAGE);
    let first = r.publishers[0]
        .checkpoint
        .state
        .observation
        .as_ref()
        .unwrap()
        .work
        .walk
        .clone();
    assert!(
        first.is_some(),
        "predecessor must still need another real page"
    );
    r.begin_observation(32, NOW + 32, NOW + 120);
    assert_eq!(
        r.publishers[0]
            .checkpoint
            .state
            .observation
            .as_ref()
            .unwrap()
            .work
            .walk,
        first
    );
    assert!(!r.observation_complete(32));
    h.run(&mut r, NOW + 33, 100);
    assert!(r.observation_complete(32));
    assert_eq!(r.observation_explicit_finish(32), Some(true));
    assert!(!r.observation_complete(31));
    let saved = h.saved.clone();
    let mut reopened = engine("wss://goal-successor.example/");
    reopened.bind(&[9; 32], &saved, NOW + 140);
    assert!(
        !reopened.observation_complete(32),
        "process-local goal receipt survived reopen"
    );
}

#[test]
fn repair_cut_and_independent_history_survive_range_pressure_and_damaged_work() {
    let mut state = State::new(0);
    for i in 0..MAX_RANGES {
        state.gaps.push(Range {
            since: 10_000 + i as u64 * 10,
            until: 10_001 + i as u64 * 10,
            retry_at: NOW,
        });
    }
    state.deferred.push([91; 32]);
    begin_repair(&mut state, 0, 100);
    let upper = state.repair.as_ref().unwrap().until;
    assert_eq!(state.gaps.len(), MAX_RANGES);
    add_range(
        &mut state.gaps,
        Range {
            since: upper - 1,
            until: upper + 100,
            retry_at: NOW,
        },
    );
    assert!(state.valid(0));
    assert_eq!(state.repair.as_ref().unwrap().until, upper);
    for index in 0..MAX_RANGES {
        let since = 10_000 + index as u64 * 10;
        assert!(state
            .gaps
            .iter()
            .any(|r| r.since <= since && r.until >= since + 1));
    }
    assert!(state
        .gaps
        .iter()
        .any(|r| r.since <= upper - 1 && r.until >= upper + 100));
    let mut reader =
        IncrementalRecovery::new(&authors(), "wss://codec.example/", 0, 0, 9389, 20_000);
    reader.bind(&[9; 32], &[], 20_000);
    let mut cp = reader.publishers[0].checkpoint.clone();
    assert_eq!(cp.floor, 0);
    cp.revision = 1;
    cp.state = state;
    let mut json = serde_json::to_value(&cp).unwrap();
    json["state"]["repair"] = "invalid current repair".into();
    let decoded = RecoveryCheckpoint::decode(&serde_json::to_vec(&json).unwrap()).unwrap();
    assert_eq!(decoded.state.format, cp.state.format);
    assert!(decoded.state.barrier);
    assert!(!decoded.state.initialized);
    assert!(decoded.state.deferred.contains(&[91; 32]));
    assert!(decoded
        .state
        .gaps
        .iter()
        .any(|r| r.since <= upper - 1 && r.until >= upper + 100));
    reader.bind(&[9; 32], &[decoded], 20_000);
    let publisher = &reader.publishers[0];
    assert!(publisher.restore_pending);
    let restored = &publisher.checkpoint.state;
    let work = &restored.repair.as_ref().unwrap().work;
    let walk = work.walk.as_ref().unwrap();
    assert_eq!((walk.floor, walk.upper), (0, 20_000 + FUTURE_BOUND_SECONDS));
    assert!(work.deferred.contains(&[91; 32]));
    assert!(restored.valid(0));
}

#[test]
fn superseding_a_wider_repair_keeps_the_unread_dates_due() {
    let mut state = State::new(0);
    begin_repair(&mut state, 0, 1_000);
    let wide = state.repair.as_ref().unwrap().until;
    begin_repair(&mut state, 0, 100);
    let repair = state.repair.as_mut().unwrap();
    assert!(repair.until < wide);
    repair.work.initialized = true;
    repair.work.walk = None;
    settle_work(&mut state, 0);
    assert!(state.repair.is_none() && !state.barrier);
    assert!(state.gaps.iter().any(|r| r.since == 0 && r.until == wide));
    assert!(state.valid(0));
}

#[test]
fn saturated_outcomes_cannot_starve_older_goal_pages_or_hide_outstanding_debt() {
    let mut r = engine("wss://goal-pressure.example/");
    let events: Vec<_> = (0..130)
        .map(|i| event(0, NOW - 200 + i, i as usize))
        .collect();
    let mut h = Harness {
        hints: true,
        events: events.clone(),
        withheld: events.iter().map(|e| e.id).collect(),
        ..Harness::default()
    };
    r.begin_observation(51, NOW, NOW + 100);
    r.invalidate(NOW);
    h.ack(&mut r, NOW);
    h.run(&mut r, NOW + 1, 180);
    let state = &r.publishers[0].checkpoint.state;
    let goal = state.observation.as_ref().unwrap();
    assert!(
        goal.work.initialized,
        "continually retryable exact IDs starved the finite walk"
    );
    assert!(!r.observation_complete(51));
    assert!(state.barrier);
    for event in events {
        assert!(state.deferred.contains(&event.id)
            || state.queued.iter().chain(&state.gaps).any(|range| range.since <= event.created_at && range.until >= event.created_at),
            "new work metadata became the only owner of overflow debt");
    }
    for cp in &h.saved {
        assert!(serde_json::to_vec(cp).unwrap().len() < MAX_RECORD_BYTES);
    }
}

#[test]
fn finite_eose_before_written_survives_f3_without_reissuing_or_forgetting_outcomes() {
    let author = authors()[0];
    let mut r =
        IncrementalRecovery::new(&[author], "wss://write-order.example/", 0, 7200, 9389, NOW);
    r.bind(&[9; 32], &[], NOW);
    r.begin_observation(71, NOW, NOW + 100);
    let sub = SubscriptionId::from_random([229; 16]);
    r.start(false, sub, NOW).unwrap();
    let body = event(0, NOW - 1, 201);
    assert!(r.received(sub, &body));
    r.finished(
        PageEnd {
            subscription: sub,
            auth: false,
            more: false,
            finish: true,
        },
        NOW,
    );
    let handled = BTreeSet::from([body.id]);
    let first: Vec<_> = r
        .candidates(NOW)
        .iter()
        .map(|candidate| candidate.resolve(&handled, NOW + 1))
        .collect();
    r.committed(&first, &handled);
    assert!(!r.observation_complete(71));
    assert!(
        !r.ready(false, NOW + 1),
        "unwritten receipt was dropped and request reissued"
    );
    r.request_written(sub, NOW);
    // The next application turn need not consult an evictable seen-ID cache.
    let second: Vec<_> = r
        .candidates(NOW + 1)
        .iter()
        .map(|candidate| candidate.resolve(&BTreeSet::new(), NOW + 2))
        .collect();
    r.committed(&second, &BTreeSet::new());
    assert!(r.observation_complete(71));
    assert!(r.publishers[0].checkpoint.state.deferred.is_empty());
}

#[test]
fn auth_preserves_applied_goal_frontier_but_lost_final_prefix_requires_new_full_cut() {
    let mut r = IncrementalRecovery::new(
        &authors()[..1],
        "wss://partial-goal.example/",
        0,
        7200,
        9389,
        NOW,
    );
    r.bind(&[9; 32], &[], NOW);
    let mut h = Harness {
        hints: true,
        events: (0..170)
            .map(|i| event(0, NOW - 200 + i, i as usize))
            .collect(),
        ..Harness::default()
    };
    r.begin_observation(91, NOW, NOW + 100);
    assert!(h.query(&mut r, false, NOW));
    let applied = r.publishers[0]
        .checkpoint
        .state
        .observation
        .as_ref()
        .unwrap()
        .work
        .walk
        .clone()
        .unwrap();
    assert!(applied.until < applied.upper);
    r.invalidate(NOW + 1);
    h.ack(&mut r, NOW + 1);
    assert_eq!(
        r.publishers[0]
            .checkpoint
            .state
            .observation
            .as_ref()
            .unwrap()
            .work
            .walk
            .as_ref(),
        Some(&applied)
    );
    h.run(&mut r, NOW + 2, 100);
    assert!(r.observation_complete(91));
    let full_goal_reads = |h: &Harness| {
        h.reads
            .iter()
            .filter(|f| {
                f["since"] == 0 && f["until"] == NOW + 100 && f["limit"] != 1 && f["ids"].is_null()
            })
            .count()
    };
    assert_eq!(
        full_goal_reads(&h),
        1,
        "AUTH rewound an already applied page"
    );
    r.invalidate_observation(91);
    assert!(!r.observation_complete(91));
    h.run(&mut r, NOW + 102, 100);
    assert!(r.observation_complete(91));
    assert_eq!(
        full_goal_reads(&h),
        2,
        "lost final prefix reused the completed page set"
    );
}

#[test]
fn fresh_delivery_read_does_not_inherit_same_number_or_late_old_receipts() {
    let mut r = engine("wss://fresh-delivery.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 10);
    r.begin_observation(77, NOW + 10, NOW + 100);
    h.run(&mut r, NOW + 11, 30);
    assert!(r.observation_complete(77));
    let old = r
        .candidates(NOW + 40)
        .iter()
        .map(|c| c.resolve(&h.handled, NOW + 41))
        .collect::<Vec<_>>();
    let epochs = r
        .publishers
        .iter()
        .map(|p| p.checkpoint.state.observation.as_ref().unwrap().epoch)
        .collect::<Vec<_>>();
    assert!(r.replace_observation(77, NOW + 41, NOW + 200));
    assert!(!r.observation_complete(77));
    for (p, old) in r.publishers.iter().zip(epochs) {
        assert_eq!(
            p.checkpoint.state.observation.as_ref().unwrap().epoch,
            old + 1
        );
    }
    r.committed(&old, &h.handled);
    assert!(
        !r.observation_complete(77),
        "a late previous commit cannot certify the new cut"
    );
    h.run(&mut r, NOW + 42, 40);
    assert!(r.observation_complete(77));
    assert!(h
        .reads
        .iter()
        .any(|f| f["since"] == r.floor && f["until"] == NOW + 200 && f["limit"] != 1));
}

#[test]
fn fresh_observation_is_not_blocked_by_an_ordinary_pages_backoff() {
    let mut r = engine("wss://independent-goal.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    let sub = SubscriptionId::from_random([183; 16]);
    r.start(true, sub, NOW).unwrap();
    r.request_written(sub, NOW);
    r.malformed(Some(sub));
    r.finished(
        PageEnd {
            subscription: sub,
            more: false,
            auth: false,
            finish: false,
        },
        NOW,
    );
    h.ack(&mut r, NOW);
    assert!(r
        .publishers
        .iter()
        .all(|p| p.checkpoint.state.network_retry_at == NOW + 60));
    assert!(r.replace_observation(184, NOW + 1, NOW + 100));
    assert!(
        r.ready(false, NOW + 1),
        "ordinary page backoff consumed the new observation's entire lifetime"
    );
    let next = SubscriptionId::from_random([184; 16]);
    r.start(false, next, NOW + 1).unwrap();
    assert!(r
        .range
        .as_ref()
        .unwrap()
        .pages
        .iter()
        .all(|p| p.query.purpose == Purpose::Observation));
    r.request_written(next, NOW + 1);
    r.malformed(Some(next));
    r.finished(
        PageEnd {
            subscription: next,
            more: false,
            auth: false,
            finish: false,
        },
        NOW + 1,
    );
    h.ack(&mut r, NOW + 1);
    let failed = r
        .publishers
        .iter()
        .filter(|p| {
            p.checkpoint
                .state
                .observation
                .as_ref()
                .unwrap()
                .work
                .network_retry_at
                == NOW + 61
        })
        .count();
    assert_eq!(failed, 1, "the failed observation keeps its own backoff");
    assert!(!r.observation_complete(184));
    assert!(
        r.publishers
            .iter()
            .all(|p| p.checkpoint.state.network_retry_at == NOW + 60),
        "new goal must not reset ordinary recovery backoff"
    );
}

#[test]
fn interrupted_observation_stops_reads_but_preserves_history_and_replacement_epoch() {
    let mut r = engine("wss://bounded-check.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 10);
    assert!(r.complete());
    assert!(r.replace_observation(77, NOW + 10, NOW + 100));
    assert!(r.ready(false, NOW + 10));
    let epochs = r
        .publishers
        .iter()
        .map(|p| p.checkpoint.state.observation.as_ref().unwrap().epoch)
        .collect::<Vec<_>>();
    let stale = r
        .candidates(NOW + 10)
        .iter()
        .map(|c| c.resolve(&h.handled, NOW + 11))
        .collect::<Vec<_>>();
    r.interrupt_observation();
    assert!(
        !r.ready(false, NOW + 11),
        "canceled finite work keeps issuing reads"
    );
    assert!(!h.query(&mut r, false, NOW + 11));
    assert!(r.complete(), "ordinary coverage was erased");
    assert!(!r.observation_complete(77));
    r.committed(&stale, &h.handled);
    assert!(
        !r.ready(false, NOW + 12),
        "late commit restarted canceled work"
    );
    assert!(r.replace_observation(77, NOW + 12, NOW + 200));
    for (p, epoch) in r.publishers.iter().zip(epochs) {
        assert_eq!(
            p.checkpoint.state.observation.as_ref().unwrap().epoch,
            epoch + 1
        );
    }
    r.committed(&stale, &h.handled);
    assert!(!r.observation_complete(77));
    h.run(&mut r, NOW + 13, 30);
    assert!(r.observation_complete(77));
    r.interrupt_observation();
    assert!(
        !r.observation_complete(77),
        "canceled owner still exposes its receipt"
    );
    assert!(r.complete());
}

#[test]
fn foreground_classification_requires_the_exact_active_observation_query() {
    let mut r = engine("wss://example.invalid");
    r.begin_observation(64, NOW, NOW + 30);
    let head = SubscriptionId::from_random([231; 16]);
    let range = SubscriptionId::from_random([232; 16]);
    assert!(r.start(true, head, NOW).is_some());
    assert!(!r.observation_request(head, 64));
    assert!(r.start(false, range, NOW).is_some());
    assert!(r.observation_request(range, 64));
    assert!(!r.observation_request(range, 65));
    assert!(!r.observation_request(head, 64));
    r.replace_observation(65, NOW, NOW + 30);
    assert!(
        !r.observation_request(range, 65),
        "obsolete page gained successor priority"
    );
}

fn observation_after_fairness_receipt() -> (IncrementalRecovery, Harness) {
    let mut r = engine("wss://receipt-priority.example/");
    let mut h = Harness::default();
    for author in 0..3 {
        for n in 0..2 {
            h.events.push(event(author, NOW - 20 + n as u64, n));
        }
    }
    assert!(h.query(&mut r, true, NOW));
    r.begin_observation(64, NOW, NOW + 60);
    for tick in 0..OBSERVATION_BURST {
        assert!(h.query_with_priority(&mut r, false, NOW + tick as u64, Some(64)));
    }
    assert_eq!(r.observation_turns, OBSERVATION_BURST);
    assert!(r
        .publishers
        .iter()
        .take(2)
        .all(|p| work_complete(&p.checkpoint.state.observation.as_ref().unwrap().work)));
    assert!(!work_complete(
        &r.publishers[2]
            .checkpoint
            .state
            .observation
            .as_ref()
            .unwrap()
            .work
    ));
    // The ordinary cursor is independent of the observation cursor. This is
    // the warm position seen in the native failure, with the last publisher due.
    r.next_publisher = 2;
    h.defer_commit = true;
    assert!(h.query_with_priority(&mut r, false, NOW + 8, Some(64)));
    assert_eq!(
        r.observation_turns, 0,
        "mandatory ordinary turn was skipped"
    );
    assert_eq!(r.publishers[2].closed.len(), 1);
    assert_ne!(
        r.publishers[2].closed[0].query.purpose,
        Purpose::Observation
    );
    (r, h)
}

#[test]
fn foreground_waits_for_fairness_receipt_instead_of_filling_its_slot_again() {
    let (mut r, mut h) = observation_after_fairness_receipt();
    let sub = SubscriptionId::from_random([241; 16]);
    assert!(
        r.ready(false, NOW + 9),
        "ordinary ranges must be otherwise eligible"
    );
    assert!(
        !r.ready_with_priority(false, NOW + 9, Some(64)),
        "a receipt-waiting route held the courier's query rotation"
    );
    assert!(
        r.start_with_priority(false, sub, NOW + 9, Some(64))
            .is_none(),
        "a second ordinary range occupied the original observation's slot before F3"
    );
    assert!(
        !r.observation_complete(64),
        "uncommitted page granted completion"
    );
    h.ack(&mut r, NOW + 10);
    assert!(r.ready_with_priority(false, NOW + 10, Some(64)));
    assert!(r
        .start_with_priority(false, sub, NOW + 10, Some(64))
        .is_some());
    let query = &r.range.as_ref().unwrap().pages[0].query;
    assert_eq!(
        (query.publisher, query.purpose, query.goal_episode),
        (2, Purpose::Observation, 64)
    );
    let goal = r.publishers[2]
        .checkpoint
        .state
        .observation
        .as_ref()
        .unwrap();
    assert_eq!(
        (goal.request.requested_at, goal.request.until),
        (NOW, NOW + 60)
    );
    assert!(!r.observation_complete(64));
}

#[test]
fn absent_or_obsolete_foreground_priority_does_not_hold_ordinary_ranges() {
    for priority in [None, Some(0), Some(63)] {
        let (mut r, _) = observation_after_fairness_receipt();
        assert!(r
            .start_with_priority(
                false,
                SubscriptionId::from_random([242; 16]),
                NOW + 9,
                priority
            )
            .is_some());
        assert_ne!(
            r.range.as_ref().unwrap().pages[0].query.purpose,
            Purpose::Observation
        );
    }
}

#[test]
fn foreground_receipt_wait_never_blocks_ready_observations_or_waits_for_remote_retry() {
    let (mut r, _) = observation_after_fairness_receipt();
    r.publishers[2]
        .checkpoint
        .state
        .observation
        .as_mut()
        .unwrap()
        .work
        .network_retry_at = NOW + 20;
    assert!(
        r.ready_with_priority(false, NOW + 9, Some(64)),
        "remote backoff held ordinary work"
    );
    assert!(r
        .start_with_priority(
            false,
            SubscriptionId::from_random([243; 16]),
            NOW + 9,
            Some(64)
        )
        .is_some());
    assert_ne!(
        r.range.take().unwrap().pages[0].query.purpose,
        Purpose::Observation
    );

    let (mut r, _) = observation_after_fairness_receipt();
    // A different publisher has genuine unfinished work; its query is useful
    // while the last publisher's ordinary receipt is still owed.
    let goal = r.publishers[0]
        .checkpoint
        .state
        .observation
        .as_mut()
        .unwrap();
    goal.work = new_work(r.floor, goal.request.until, goal.request.requested_at);
    assert!(r.ready_with_priority(false, NOW + 9, Some(64)));
    assert!(r
        .start_with_priority(
            false,
            SubscriptionId::from_random([244; 16]),
            NOW + 9,
            Some(64)
        )
        .is_some());
    let q = &r.range.as_ref().unwrap().pages[0].query;
    assert_eq!((q.publisher, q.purpose), (0, Purpose::Observation));
}

/// Healthy legacy-EOSE pages alone need sixty observation queries per route
/// at twenty publishers. The route-shared one-per-second allowance and fair
/// ordinary service cannot fit three routes into the current sixty seconds.
#[test]
fn finite_observation_maximum_table_exceeds_the_sixty_second_request_budget() {
    for cursor in 0..=OBSERVATION_BURST {
        let (early, charged, routes) =
            shared_observation_budget([20; 20], Some(1000), 3, cursor, true, 2, 60);
        assert!(early.is_none());
        assert!(routes.into_iter().filter(|done| *done).count() < 2);
        assert!(charged < 60);
        // This separate pure-reader schedule measures work required; it does
        // not grant Checked to the expired production delivery episode above.
        let (complete, charged, routes) =
            shared_observation_budget([20; 20], Some(1000), 3, cursor, true, 2, 300);
        let elapsed =
            complete.expect("healthy complete history must finish with enough request credit");
        assert!(elapsed >= 180);
        assert!(charged >= 180 && charged <= elapsed);
        assert!(routes.into_iter().all(|done| done));
    }
}

/// Each schedule starts with its whole allowance. The immutable cut and F3
/// checks remain unchanged; a late or incomplete page still cannot finish it.
#[test]
fn finite_observation_sized_budget_covers_maximum_table_and_two_data_pages() {
    let budget =
        roundtable_core::runtime::delivery::handoff_read_seconds(20, 3).unwrap();
    assert_eq!(budget, 354);
    for count in [20, 160] {
        for cursor in [0, OBSERVATION_BURST] {
            let (done, charged, routes) =
                shared_observation_budget([count; 20], Some(1000), 3, cursor, true, 2, budget);
            let elapsed = done.expect("sized read did not process its target history");
            assert!(elapsed < budget && charged <= elapsed);
            assert!(routes.into_iter().all(|done| done));
        }
    }
}

// A capacity delay belongs to unresolved work in the attempted batch. Finishing
// that batch must not delay different IDs which have not had their retry turn.
fn retry_batch_fixture(empty: bool, resolve_batch: bool) -> (IncrementalRecovery, Harness) {
    let mut r = engine("wss://retry-batch.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 30);
    assert!(r.complete());
    let events: Vec<_> = (0..19).map(|i| event(0, NOW - 100, i)).collect();
    for e in &events {
        r.received(SubscriptionId::from_random([99; 16]), e);
    }
    h.ack(&mut r, NOW + 30);
    assert_eq!(r.publishers[0].checkpoint.state.deferred.len(), 19);
    let requested: BTreeSet<_> = r.publishers[0].checkpoint.state.deferred[..16]
        .iter()
        .copied()
        .collect();
    if !empty {
        h.events = events;
        if !resolve_batch {
            h.withheld.insert(*requested.first().unwrap());
        }
    }
    h.defer_commit = true;
    h.reads.clear();
    assert!(h.query(&mut r, false, NOW + 35));
    let ids = h.reads.last().unwrap()["ids"].as_array().unwrap();
    assert_eq!(ids.len(), 16);
    assert!(requested
        .iter()
        .all(|id| ids.contains(&serde_json::json!(hex(id)))));
    if empty && resolve_batch {
        // The application can resolve a requested event via a different live
        // subscription before this empty page's durable recovery commit.
        h.handled.extend(requested);
    }
    h.ack_with_retry(&mut r, NOW + 35, NOW + 65);
    (r, h)
}

#[test]
fn retry_batch_completed_advances_unattempted_ids_after_reopen() {
    let (r, mut h) = retry_batch_fixture(false, true);
    let pending = r.publishers[0].checkpoint.state.deferred.clone();
    assert_eq!(pending.len(), 3);
    assert_eq!(r.publishers[0].checkpoint.state.retry_at, NOW + 36);
    assert!(!r.complete());
    let mut reopened = engine("wss://retry-batch.example/");
    reopened.bind(&[9; 32], &h.saved, NOW + 36);
    h.reads.clear();
    h.defer_commit = false;
    // Other publishers may take their bounded fair turns first.
    for _ in 0..8 {
        h.query(&mut reopened, false, NOW + 36);
    }
    assert!(h
        .reads
        .iter()
        .any(|f| f["ids"].as_array().is_some_and(|ids| ids.len() == 3
            && pending
                .iter()
                .all(|id| ids.contains(&serde_json::json!(hex(id)))))));
    assert!(pending.iter().all(|id| h.handled.contains(id)));
    assert!(reopened.publishers[0].checkpoint.state.deferred.is_empty());
}

#[test]
fn retry_batch_completed_elsewhere_does_not_inherit_empty_reply_delay() {
    let (r, _) = retry_batch_fixture(true, true);
    assert_eq!(r.publishers[0].checkpoint.state.deferred.len(), 3);
    assert_eq!(r.publishers[0].checkpoint.state.retry_at, NOW + 36);
    assert!(!r.complete());
}

#[test]
fn retry_batch_unresolved_retains_capacity_backoff_and_rotation() {
    let (r, h) = retry_batch_fixture(false, false);
    let state = &r.publishers[0].checkpoint.state;
    assert_eq!(state.deferred.len(), 4);
    assert_eq!(state.retry_at, NOW + 65);
    assert_eq!(state.deferred.last(), h.withheld.first());
    assert!(!r.complete());
}

#[test]
fn retry_batch_unavailable_retains_empty_reply_backoff() {
    let (r, _) = retry_batch_fixture(true, false);
    assert_eq!(r.publishers[0].checkpoint.state.deferred.len(), 19);
    assert_eq!(r.publishers[0].checkpoint.state.retry_at, NOW + 95);
    assert!(!r.complete());
}

#[test]
fn retry_batch_observation_preserves_original_cut_and_requires_commit() {
    let mut r = engine("wss://retry-observation.example/");
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 30);
    h.events = (0..19).map(|i| event(0, NOW - 100, i)).collect();
    h.withheld.extend(h.events.iter().map(|e| e.id));
    r.begin_observation(77, NOW + 30, NOW + 130);
    assert!(h.query_with_priority(&mut r, false, NOW + 31, Some(77)));
    let goal = r.publishers[0]
        .checkpoint
        .state
        .observation
        .as_ref()
        .unwrap();
    assert_eq!(goal.work.deferred.len(), 19);
    let original = goal.request.clone();
    let epoch = goal.epoch;
    h.withheld.clear();
    h.defer_commit = true;
    let mut requested = false;
    for _ in 0..8 {
        h.reads.clear();
        assert!(h.query_with_priority(&mut r, false, NOW + 36, Some(77)));
        if h.reads
            .iter()
            .any(|q| q["ids"].as_array().is_some_and(|ids| ids.len() == 16))
        {
            requested = true;
            break;
        }
        h.ack_with_retry(&mut r, NOW + 36, NOW + 66);
    }
    assert!(requested);
    assert!(!r.observation_complete(77));
    assert_eq!(
        r.publishers[0]
            .checkpoint
            .state
            .observation
            .as_ref()
            .unwrap()
            .work
            .deferred
            .len(),
        19
    );
    h.ack_with_retry(&mut r, NOW + 36, NOW + 66);
    let goal = r.publishers[0]
        .checkpoint
        .state
        .observation
        .as_ref()
        .unwrap();
    let pending = goal.work.deferred.clone();
    assert_eq!(pending.len(), 3);
    assert_eq!(goal.work.retry_at, NOW + 37);
    assert!(!r.observation_complete(77));
    h.reads.clear();
    h.defer_commit = false;
    for _ in 0..8 {
        h.query_with_priority(&mut r, false, NOW + 37, Some(77));
    }
    assert!(h
        .reads
        .iter()
        .any(|q| q["ids"].as_array().is_some_and(|ids| ids.len() == 3
            && pending
                .iter()
                .all(|id| ids.contains(&serde_json::json!(hex(id)))))));
    let goal = r.publishers[0]
        .checkpoint
        .state
        .observation
        .as_ref()
        .unwrap();
    assert!(goal.work.deferred.is_empty());
    assert_eq!(goal.epoch, epoch);
    assert_eq!(goal.request.episode, original.episode);
    assert_eq!(goal.request.requested_at, original.requested_at);
    assert_eq!(goal.request.until, original.until);
}

// A newly admitted live body must not shorten an older, still unresolved
// capacity backoff. Discharging the old debt must release that bound.
fn live_retry_debt(discharge_old: bool) {
    let url = "wss://live-retry-debt.example/";
    let mut r = engine(url);
    let mut h = Harness {
        hints: true,
        ..Harness::default()
    };
    h.run(&mut r, NOW, 30);
    assert!(r.complete());
    let old = event(0, NOW - 100, 1);
    let new = event(0, NOW - 99, 2);
    r.received(SubscriptionId::from_random([99; 16]), &old);
    h.ack_with_retry(&mut r, NOW + 30, NOW + 60);
    assert_eq!(r.publishers[0].checkpoint.state.retry_at, NOW + 60);
    if discharge_old {
        h.handled.insert(old.id);
    }
    r.received(SubscriptionId::from_random([99; 16]), &new);
    h.ack_with_retry(&mut r, NOW + 31, NOW + 32);
    let due = if discharge_old { NOW + 32 } else { NOW + 60 };
    let state = &r.publishers[0].checkpoint.state;
    assert_eq!(state.deferred.len(), if discharge_old { 1 } else { 2 });
    assert_eq!(
        state.retry_at, due,
        "unresolved older debt must keep its backoff"
    );
    let mut reopened = engine(url);
    reopened.bind(&[9; 32], &h.saved, NOW + 31);
    h.events = vec![old, new];
    h.reads.clear();
    for _ in 0..8 {
        h.query(&mut reopened, false, due - 1);
    }
    assert!(h.reads.iter().all(|q| q["ids"].is_null()));
    h.reads.clear();
    for _ in 0..8 {
        h.query(&mut reopened, false, due);
    }
    assert!(h.reads.iter().any(|q| q["ids"]
        .as_array()
        .is_some_and(|ids| ids.contains(&serde_json::json!(hex(&h.events[1].id))))));
    assert!(reopened.publishers[0].checkpoint.state.deferred.is_empty());
}
#[test]
fn new_live_debt_preserves_unresolved_backoff_after_reopen() {
    live_retry_debt(false);
}
#[test]
fn new_live_debt_releases_discharged_backoff_after_reopen() {
    live_retry_debt(true);
}

#[path = "incremental_recovery_application_budget_tests.rs"]
mod application_budget;

#[test]
fn identical_relay_heads_refresh_the_open_transport_without_a_durable_revision() {
    let mut r = engine("wss://relay.example/");
    let mut h = Harness {
        hints: true,
        ..Default::default()
    };
    h.run(&mut r, NOW, 5);
    let saved = h.saved.clone();
    assert!(r.history_observed_since(NOW));
    // Reopen from actual serialized checkpoints and require this transport's
    // fresh observations before accepting it as current.
    r = engine("wss://relay.example/");
    r.bind(&[9; 32], &saved, NOW + 60);
    assert!(!r.history_observed_since(NOW + 60));
    h.defer_commit = true;
    assert!(h.query(&mut r, true, NOW + 60));
    let resolved: Vec<_> = r
        .candidates(NOW + 60)
        .iter()
        .map(|c| {
            let cp = c.resolve(&h.handled, NOW + 65);
            assert!(!c.changed(&cp));
            cp
        })
        .collect();
    assert_eq!(resolved.len(), authors().len());
    r.committed(&resolved, &h.handled);
    assert!(r.history_observed_since(NOW + 60));
    // The next head has a new event. Its recovery walk must reach disk.
    h.events.push(event(0, NOW + 100, 7));
    assert!(h.query(&mut r, true, NOW + 120));
    assert!(r
        .candidates(NOW + 120)
        .iter()
        .any(|c| c.changed(&c.resolve(&h.handled, NOW + 125))));
}

#[test]
fn quiet_head_needs_an_applied_page_and_a_live_listener_and_reconnect_is_immediate() {
    let mut r = engine("wss://relay.example/");
    let mut h = Harness {
        events: vec![event(0, NOW - 10, 1)],
        hints: true,
        ..Default::default()
    };
    h.run(&mut r, NOW, 8);
    r.live_written(SubscriptionId::from_random([97; 16]), NOW + 10);
    h.ack(&mut r, NOW + 10);
    h.run(&mut r, NOW + 10, 12);
    let saved = h.saved.clone();
    h.defer_commit = true;
    assert!(h.query(&mut r, true, NOW + 60));
    assert!(r.publishers.iter().all(|p| p.head_at <= NOW + 120));
    h.ack(&mut r, NOW + 60);
    assert_eq!(h.saved, saved);
    assert!(!h.query(&mut r, true, NOW + 120));
    assert!(h.query(&mut r, true, NOW + 60 + QUIET_HEAD_INTERVAL));
    h.ack(&mut r, NOW + 60 + QUIET_HEAD_INTERVAL);
    let late = event(0, NOW - 15, 2);
    h.events.push(late.clone());
    h.defer_commit = false;
    let reconnect = NOW + 61 + QUIET_HEAD_INTERVAL;
    r.reconnect(reconnect);
    assert!(h.query(&mut r, true, reconnect));
    r.live_written(SubscriptionId::from_random([98; 16]), reconnect);
    h.ack(&mut r, reconnect);
    h.run(&mut r, reconnect, 18);
    assert!(h.handled.contains(&late.id));
}
