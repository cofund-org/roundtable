//! Optional inbox Full must not delay ciphertext left only by the open budget.
//! Authenticated optional inbox saturation must not delay unopened history.
use super::*;
use crate::motion::sign_protocol::{Approval, Contribution};

fn optional_capacity_history(musig: bool, member_timer: bool, bounded_transport: bool) {
    let (mut members, layouts, wallet, _) = setup_profile(2, 2, musig);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    if !bounded_transport {
        // Keep the direct intake fallback's mixed Full/open-budget regression.
        // Production table delivery now stays below the application open limit.
        members[0].courier.test_set_intake_limit(64);
    }
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let mut ids = BTreeSet::new();
    // Authenticated but unsolicited partials for unknown manifests consume the
    // optional inbox quota. They cannot authorize or complete any payment.
    for n in 0..32u8 {
        let body = Approval {
            manifest: [n + 1; 32],
            author: 1,
            contributions: vec![Contribution {
                group: 3,
                partials: vec![[n + 1; 32]],
            }],
        }
        .encode()
        .unwrap();
        let sender = &members[1];
        let wrap = crate::envelope::build::build_wrap(
            &sender.stream,
            &sender.publisher,
            &sender.seal,
            &Payload::FixedSigning {
                wallet_id: sender.identity.wallet_id,
                unsigned_txid: Txid::from_byte_array([99; 32]),
                body,
            },
            &sender.identity.wallet_id,
            NOW,
            &mut OsEntropy,
        )
        .unwrap();
        let outer: Value = serde_json::from_slice(&wrap.event).unwrap();
        let opened = crate::envelope::open::open_wrap(
            &members[0].stream,
            &members[0].identity.wallet_id,
            outer["content"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(opened.author, sender.seal.public());
        ids.insert(wrap.id);
        history
            .lock()
            .unwrap()
            .events
            .insert(crate::socket::event::lower_hex(&wrap.id), outer);
    }
    assert_eq!(ids.len(), 32);
    let publisher = members[1].publisher.public().serialize();
    let mut observed = false;
    let mut prior_handled = 0;
    let mut capacity_seen = 0;
    for step in 1..=100 {
        let now = NOW + step;
        let outcome = tick_observed(
            &mut members[0],
            &wallet,
            &history,
            None,
            now,
            &mut |_, _| {},
        );
        if bounded_transport {
            let handled = ids
                .iter()
                .filter(|id| members[0].ledger.seen(id).unwrap())
                .count();
            assert!(
                handled - prior_handled <= roundtable_core::runtime::turn::MAX_MESSAGES,
                "one Member turn exceeded the shared ingestion count"
            );
            prior_handled = handled;
            capacity_seen += outcome.pending_capacity;
            for cp in members[0].ledger.recovery_checkpoints().unwrap() {
                assert!(
                    cp.state.deferred.iter().all(|id| !ids.contains(id)),
                    "healthy original bytes were discarded into exact-ID repair"
                );
            }
            assert!(capture.entries().is_empty());
            if handled == ids.len() {
                assert!(capacity_seen > 0, "optional Full control was not exercised");
                eprintln!("bounded original intake: musig={musig} events={handled} turns={step} capacity={capacity_seen} private_entries=0");
                observed = true;
                break;
            }
            continue;
        }
        if outcome.pending_capacity == 0 {
            continue;
        }
        let checkpoints = members[0].ledger.recovery_checkpoints().unwrap();
        let Some(cp) = checkpoints
            .iter()
            .find(|cp| cp.publisher == publisher && !cp.state.deferred.is_empty())
        else {
            continue;
        };
        assert!(cp.state.deferred.iter().all(|id| ids.contains(id)));
        let handled = ids
            .iter()
            .filter(|id| members[0].ledger.seen(id).unwrap())
            .count();
        assert!(handled >= 16, "must exhaust the per-publisher open budget");
        assert!(cp
            .state
            .deferred
            .iter()
            .all(|id| !members[0].ledger.seen(id).unwrap()));
        assert!(capture.entries().is_empty());
        eprintln!("mixed optional Full/budget: capacity={} handled={handled} deferred={} now={now} retry_at={}", outcome.pending_capacity, cp.state.deferred.len(), cp.state.retry_at);
        if member_timer {
            assert!(
                members[0].receive_retry_at.is_none_or(|at| at <= now + 1),
                "handled optional Full must not impose capacity backoff on the member timer: {:?}",
                members[0].receive_retry_at,
            );
        } else {
            assert_eq!(
                cp.state.retry_at,
                now + 1,
                "handled optional Full must not impose capacity backoff on unopened events"
            );
        }
        // The deferred bodies must actually be applied, not just assigned an
        // earlier date. Allow bounded fair turns, well before the old 30s wait.
        for later in now + 1..=now + 8 {
            tick_observed(
                &mut members[0],
                &wallet,
                &history,
                None,
                later,
                &mut |_, _| {},
            );
            if ids.iter().all(|id| members[0].ledger.seen(id).unwrap()) {
                break;
            }
        }
        assert!(ids.iter().all(|id| members[0].ledger.seen(id).unwrap()));
        assert!(capture.entries().is_empty());
        observed = true;
        break;
    }
    assert!(
        observed,
        "fixture did not produce the intended mixed-outcome checkpoint"
    );
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn musig_optional_capacity_preserves_history_retry() {
    optional_capacity_history(true, false, false);
}
#[test]
fn frost_optional_capacity_preserves_history_retry() {
    optional_capacity_history(false, false, false);
}
#[test]
fn musig_optional_capacity_preserves_member_retry() {
    optional_capacity_history(true, true, false);
}
#[test]
fn frost_optional_capacity_preserves_member_retry() {
    optional_capacity_history(false, true, false);
}

#[test]
fn mixed_publishers_keep_retry_dates_at_the_original_observation() {
    use crate::socket::{
        courier::Progress,
        event::{admit, Window},
    };
    let (mut members, layouts, wallet, _) = setup_profile(3, 3, true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let mut admitted = Vec::new();
    let mut ids = BTreeSet::new();
    for (seat, sender) in members.iter().enumerate().skip(1) {
        for n in 0..32u8 {
            let body = Approval {
                manifest: [n + 1; 32],
                author: seat as u8,
                contributions: vec![Contribution {
                    group: 7,
                    partials: vec![[n + 1; 32]],
                }],
            }
            .encode()
            .unwrap();
            let wrap = crate::envelope::build::build_wrap(
                &sender.stream,
                &sender.publisher,
                &sender.seal,
                &Payload::FixedSigning {
                    wallet_id: sender.identity.wallet_id,
                    unsigned_txid: Txid::from_byte_array([99; 32]),
                    body,
                },
                &sender.identity.wallet_id,
                NOW,
                &mut OsEntropy,
            )
            .unwrap();
            ids.insert(wrap.id);
            admitted.push(
                admit(
                    &wrap.event,
                    &crate::addressing::TableStream::participants(
                        sender.publisher.public(),
                        vec![sender.publisher.public()],
                    )
                    .unwrap(),
                    Window {
                        table_created: sender.identity.table_created,
                        backdate_margin: 7200,
                        now: NOW,
                    },
                )
                .unwrap(),
            );
        }
    }
    assert_eq!(ids.len(), 64);
    // A delayed application consumes the original receive observation, not
    // a fresh NOW+100 deadline. Both publishers must receive a fair share.
    let now = NOW + 100;
    let drive = members[0]
        .receive_turn(
            &wallet,
            crate::table::member::receive::ReceiveTurn {
                progress: Progress {
                    admitted: admitted.clone(),
                    observed_at: NOW,
                    proposed_cursor: Some(NOW),
                    ..Progress::default()
                },
                now,
                deadline: None,
                turn_started: crate::elapsed::Instant::now().unwrap(),
                mode: crate::table::member::receive::ReceiveMode::DeliveryRead { observation: 0 },
            },
            None,
        )
        .unwrap();
    assert!(drive.pending_capacity > 0);
    assert_eq!(members[0].receive_retry_at, Some(NOW + 1));
    let handled = ids
        .iter()
        .filter(|id| members[0].ledger.seen(id).unwrap() || members[0].ledger.rejected(id))
        .count();
    assert_eq!(handled, 32);
    assert!(capture.entries().is_empty());
    // Replaying the bounded remainder handles optional refusals permanently.
    // It must not install another timer just because its advisory count is >0.
    // Model the normal Member expiry of the now-past, process-local timer.
    // No transport receipt or durable seen row is manufactured.
    members[0].receive_retry_at = None;
    let drive = members[0]
        .receive_turn(
            &wallet,
            crate::table::member::receive::ReceiveTurn {
                progress: Progress {
                    admitted,
                    observed_at: NOW + 1,
                    proposed_cursor: Some(NOW + 1),
                    ..Progress::default()
                },
                now,
                deadline: None,
                turn_started: crate::elapsed::Instant::now().unwrap(),
                mode: crate::table::member::receive::ReceiveMode::DeliveryRead { observation: 0 },
            },
            None,
        )
        .unwrap();
    assert!(drive.pending_capacity > 0);
    assert!(members[0].receive_retry_at.is_none());
    assert_eq!(
        members[0].ledger.cursor(Plane::Table).unwrap(),
        Some(NOW + 1)
    );
    assert!(ids
        .iter()
        .all(|id| members[0].ledger.seen(id).unwrap() || members[0].ledger.rejected(id)));
    assert!(capture.entries().is_empty());
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn musig_bounded_original_intake_avoids_application_repair() {
    optional_capacity_history(true, false, true);
}
#[test]
fn frost_bounded_original_intake_avoids_application_repair() {
    optional_capacity_history(false, false, true);
}
