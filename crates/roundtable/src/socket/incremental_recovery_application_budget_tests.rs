//! Pure reader/application workload model. No deadline or signing permission is
//! renewed: each independent schedule starts with its entire fixed allowance.
use super::*;

#[derive(Debug)]
struct Outcome {
    finished: Option<u64>,
    queries: usize,
    exact_queries: usize,
    complete_routes: usize,
    committed_events: usize,
    deferred_ids: usize,
}

// One shared credit per second, original route/publisher fairness, legacy EOSE,
// and one-second local commit service. All routes share the committed seen set.
// Model only healthy new-message processing: no omission, capacity rejection,
// crypto/storage latency, live arrivals or unresolved dependency is injected.
fn schedule(
    routes: usize,
    events_per_publisher: usize,
    known_per_publisher: usize,
    bounded: bool,
    budget: u64,
) -> Outcome {
    const PUBLISHERS: usize = 20;
    assert!((1..=3).contains(&routes));
    assert!(known_per_publisher <= events_per_publisher);
    let keys: Vec<_> = (1..=PUBLISHERS)
        .map(|i| {
            Keypair::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[i as u8; 32]).unwrap(),
            )
            .x_only_public_key()
            .0
        })
        .collect();
    let events: Vec<_> = keys
        .iter()
        .enumerate()
        .flat_map(|(author, key)| {
            (0..events_per_publisher).map(move |n| Admitted {
                author: *key,
                created_at: NOW - events_per_publisher as u64 - 40 + n as u64,
                id: sha256::Hash::hash(format!("application-{author}-{n}").as_bytes())
                    .to_byte_array(),
                content: "test".into(),
            })
        })
        .collect();
    let mut committed: BTreeSet<_> = events
        .chunks_exact(events_per_publisher)
        .flat_map(|rows| rows[..known_per_publisher].iter().map(|e| e.id))
        .collect();
    let mut lanes = Vec::new();
    for route in 0..routes {
        let mut r = IncrementalRecovery::new(
            &keys,
            &format!("wss://application-budget-{route}.example/"),
            NOW - 7200,
            7200,
            9389,
            NOW,
        );
        r.bind(&[9; 32], &[], NOW);
        let mut h = Harness {
            events: events.clone(),
            handled: committed.clone(),
            bounded_opens: bounded,
            ..Harness::default()
        };
        assert!(h.query(&mut r, true, NOW));
        committed.extend(h.handled.iter().copied());
        assert!(r
            .publishers
            .iter()
            .all(|p| p.checkpoint.state.walk.is_some()));
        r.next_publisher = 3;
        r.next_observation_publisher = route;
        r.observation_turns = (OBSERVATION_BURST + route) % (OBSERVATION_BURST + 1);
        for (author, p) in r.publishers.iter_mut().enumerate() {
            p.next_class = 3 + author + route;
        }
        r.begin_observation(183, NOW, NOW + 100);
        for p in &mut r.publishers {
            p.head_at = NOW + 1000;
        }
        h.defer_commit = true;
        h.reads.clear();
        lanes.push((r, h, None::<u64>));
    }
    let mut allowance = crate::socket::recovery_schedule::RecoverySchedule::new(NOW);
    while allowance.available() {
        allowance.charge();
    }
    let mut outcome = Outcome {
        finished: None,
        queries: 0,
        exact_queries: 0,
        complete_routes: 0,
        committed_events: 0,
        deferred_ids: 0,
    };
    let mut next = 0;
    for elapsed in 0..budget {
        let now = NOW + elapsed;
        allowance.observe(now);
        for (r, h, due) in &mut lanes {
            if due.is_some_and(|at| now >= at) {
                h.handled.extend(committed.iter().copied());
                // Healthy unopened IDs are due next second, not capacity debt.
                h.ack_with_retry(r, now, due.expect("original observation plus one second"));
                committed.extend(h.handled.iter().copied());
                *due = None;
            }
            for p in &r.publishers {
                let goal = p.checkpoint.state.observation.as_ref().unwrap();
                assert_eq!(
                    goal.request,
                    ObservationRequest {
                        episode: 183,
                        requested_at: NOW,
                        until: NOW + 100,
                    }
                );
                assert!(p.checkpoint.state.valid(NOW - 7200));
            }
        }
        if lanes.iter().all(|(r, _, _)| r.observation_complete(183)) {
            outcome.finished = Some(elapsed);
            break;
        }
        if allowance.available() {
            for offset in 0..routes {
                let i = (next + offset) % routes;
                let (r, h, due) = &mut lanes[i];
                if due.is_some() {
                    continue;
                }
                h.handled = committed.clone();
                let was_complete = r.observation_complete(183);
                let first = h.reads.len();
                let head = r.ready(true, now);
                if h.query(r, head, now) {
                    allowance.charge();
                    outcome.queries += 1;
                    let filters = &h.reads[first..];
                    if filters.iter().any(|f| f["ids"].is_array()) {
                        assert_eq!(filters.len(), 1);
                        assert!(filters[0]["ids"].as_array().unwrap().len() <= 16);
                        outcome.exact_queries += 1;
                    }
                    // Receipt completion must wait for the original F3 commit.
                    assert_eq!(r.observation_complete(183), was_complete);
                    *due = Some(now + 1);
                    next = (i + 1) % routes;
                    break;
                }
            }
        }
        assert!(outcome.queries as u64 <= elapsed);
    }
    outcome.complete_routes = lanes
        .iter()
        .filter(|(r, _, _)| r.observation_complete(183))
        .count();
    outcome.committed_events = committed.len();
    outcome.deferred_ids = lanes
        .iter()
        .flat_map(|(r, _, _)| &r.publishers)
        .map(|p| {
            p.checkpoint
                .state
                .observation
                .as_ref()
                .unwrap()
                .work
                .deferred
                .len()
        })
        .sum();
    if outcome.finished.is_some() {
        assert_eq!(outcome.complete_routes, routes);
        assert_eq!(outcome.committed_events, events.len());
        assert_eq!(outcome.deferred_ids, 0);
    }
    // Expired schedules are not continued or reclassified as complete.
    eprintln!(
        "Application budget: {}",
        serde_json::json!({
            "events_per_publisher": events_per_publisher, "routes": routes, "known_per_publisher": known_per_publisher,
            "bounded": bounded, "budget": budget, "finished": outcome.finished,
            "queries": outcome.queries, "exact_queries": outcome.exact_queries,
            "complete_routes": outcome.complete_routes, "committed_events": outcome.committed_events,
            "deferred_ids": outcome.deferred_ids,
        })
    );
    outcome
}

#[test]
fn bounded_application_deferrals_are_absent_from_the_page_only_allowance() {
    for routes in [1, 3] {
        let budget =
            roundtable_core::runtime::delivery::handoff_read_seconds(20, routes as u8)
                .unwrap();
        // Same events, receipts, query service, cursor positions and deadline.
        let unlimited = schedule(routes, 160, 120, false, budget);
        assert!(
            unlimited.finished.is_some(),
            "page-only positive control failed: {unlimited:?}"
        );
        assert_eq!(unlimited.exact_queries, 0);
        let bounded = schedule(routes, 160, 120, true, budget);
        assert!(
            bounded.finished.is_none(),
            "bounded schedule unexpectedly fit: {bounded:?}"
        );
        assert!(bounded.complete_routes < routes);
        assert!(bounded.exact_queries > 0);
        // Already-seen pages do not spend the application's opening allowance.
        let seen = schedule(routes, 160, 160, true, budget);
        assert!(seen.finished.is_some());
        assert_eq!(seen.exact_queries, 0);
    }
}

#[test]
fn independent_bounded_application_schedule_measures_additional_work() {
    for routes in [1, 3] {
        for known in [0, 120] {
            let complete = schedule(routes, 160, known, true, 900);
            assert!(
                complete.finished.is_some(),
                "healthy model did not finish: {complete:?}"
            );
            assert!(complete.exact_queries > 0);
            let current = roundtable_core::runtime::delivery::handoff_read_seconds(
                20,
                routes as u8,
            )
            .unwrap();
            assert!(complete.finished.unwrap() > current);
        }
    }
}

#[test]
fn full_two_page_application_workload_is_measured_independently() {
    for routes in [1, 3] {
        // Measurement only: this is not an allowed application read lifetime.
        let complete = schedule(routes, 256, 0, true, 2000);
        assert!(
            complete.finished.is_some(),
            "healthy model did not finish: {complete:?}"
        );
        assert!(complete.exact_queries > 0);
        assert_eq!(complete.committed_events, 20 * 256);
    }
}

#[test]
fn page_model_charges_only_new_events_and_keeps_deferred_ids_owed() {
    let mut r = IncrementalRecovery::new(
        &authors()[..1],
        "wss://bounded-page.example/",
        0,
        7200,
        9389,
        NOW,
    );
    r.bind(&[9; 32], &[], NOW);
    let events: Vec<_> = (0..160)
        .map(|i| event(0, NOW - 200 + i, i as usize))
        .collect();
    let mut h = Harness {
        handled: events[..120].iter().map(|e| e.id).collect(),
        events,
        bounded_opens: true,
        ..Harness::default()
    };
    assert!(h.query(&mut r, true, NOW));
    assert_eq!(h.handled.len(), 121);
    r.begin_observation(184, NOW, NOW + 100);
    h.defer_commit = true;
    assert!(h.query(&mut r, false, NOW));
    assert_eq!(h.reads.last().unwrap()["limit"], 128);
    assert_eq!(
        h.handled.len(),
        121 + crate::table::pump::MAX_OPENS_PER_PUBLISHER
    );
    assert!(!r.observation_complete(184));
    h.ack_with_retry(&mut r, NOW + 1, NOW + 1);
    let owed = &r.publishers[0]
        .checkpoint
        .state
        .observation
        .as_ref()
        .unwrap()
        .work;
    assert_eq!(owed.deferred.len(), 23);
    assert_eq!(owed.retry_at, NOW + 1);
    assert!(!r.observation_complete(184));
    assert!(h.query(&mut r, false, NOW + 1));
    assert_eq!(h.reads.last().unwrap()["ids"].as_array().unwrap().len(), 16);
    assert_eq!(h.handled.len(), 153);
    h.ack_with_retry(&mut r, NOW + 2, NOW + 2);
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
        7
    );
    assert!(!r.observation_complete(184));
}
