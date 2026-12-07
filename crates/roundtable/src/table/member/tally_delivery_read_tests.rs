//! Existing post-publication cuts can progress without entering signing.
use super::*;
use crate::socket::event::{admit, Window};
use crate::store::signing_delivery::{Episode, Phase};
use std::cell::Cell;

fn at_read(musig: bool) -> (ApprovalFixture, Episode, u64) {
    let setup = if musig {
        setup_mode(true)
    } else {
        setup_quorum(2, 2)
    };
    let mut f = approval_fixture_from_setup(setup, None);
    for _ in 0..40 {
        // The production path, using genuine approval, retained originals and
        // majority acknowledgements, is the only creator of this read.
        f.members[0].progress_signing_delivery(f.now).unwrap();
        let episode = f.members[0]
            .ledger
            .signing_delivery_episode(&f.txid)
            .unwrap()
            .unwrap();
        if let Phase::Reading { observation, .. } = episode.phase {
            if episode.reading(f.now) && f.members[0].courier.observation_pollable(observation) {
                f.history
                    .lock()
                    .unwrap()
                    .time
                    .store(f.now, Ordering::Relaxed);
                return (f, episode, observation);
            }
        }
        f.now += 1;
        tick(
            &mut f.members[0],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
    }
    panic!("actual contribution did not reach a live finite read");
}
fn clean(f: ApprovalFixture) {
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_delivery_read_retains_native_expiry_when_wall_time_stays_live() {
    for musig in [false, true] {
        let (mut f, original, observation) = at_read(musig);
        let m = &mut f.members[0];
        assert!(m.tally_delivery_read_pending(f.now).unwrap());
        // Shorten only the original elapsed bound. The durable episode and
        // supplied Unix clock stay live, as when elapsed time advances alone.
        m.courier
            .prioritize_observation(observation, crate::elapsed::Deadline::expired());
        let steps = f.history.lock().unwrap().ordinary_steps;
        let progress = m.courier.observation_progress(observation);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(original.reading(f.now));
        assert!(!m.tally_delivery_read_pending(f.now).unwrap());
        assert!(!m.poll_tally_delivery_read(f.now).unwrap());
        assert_eq!(f.history.lock().unwrap().ordinary_steps, steps);
        assert!(!m.storage_pending());
        assert_eq!(m.courier.observation_progress(observation), progress);
        assert_eq!(
            m.ledger.signing_delivery_episode(&f.txid).unwrap(),
            Some(original)
        );
        assert!(capture.entries().is_empty());
        clean(f);
    }
}

/// S21: a hand-off read's history walk ends with the read. It is kept while
/// the read is inside its own deadline, also when the clock reads earlier than
/// the read's last record, and ended once that deadline has passed; the same
/// outgoing set then starts no new walk.
#[test]
fn tally_delivery_read_walk_ends_with_its_read() {
    for musig in [false, true] {
        let (mut f, original, observation) = at_read(musig);
        let Phase::Reading { until, .. } = original.phase else {
            unreachable!()
        };
        let m = &mut f.members[0];
        assert_eq!(m.courier.observation_episode(), observation);
        m.progress_signing_delivery(until - 1).unwrap();
        assert_eq!(m.courier.observation_episode(), observation);
        m.progress_signing_delivery(original.last_at - 1).unwrap();
        assert_eq!(
            m.courier.observation_episode(),
            observation,
            "a clock behind the last record keeps the walk"
        );
        m.progress_signing_delivery(until).unwrap();
        assert_eq!(m.courier.observation_episode(), 0, "the read's time is up");
        assert!(!m.courier.observation_pollable(observation));
        m.progress_signing_delivery(until + 1).unwrap();
        assert_eq!(m.courier.observation_episode(), 0);
        clean(f);
    }
}

#[test]
fn tally_delivery_poll_caps_queued_storage_and_refuses_clock_recovery() {
    use crate::elapsed::{Deadline as Bound, Error, Instant as NativeInstant};
    for musig in [false, true] {
        for failure in [Some(Error::Unavailable), Some(Error::Backwards), None] {
            let (mut f, original, observation) = at_read(musig);
            let m = &mut f.members[0];
            let start = NativeInstant::now().unwrap();
            let original_bound = Bound::from_start(start, Duration::from_secs(2)).unwrap();
            m.courier
                .prioritize_observation(observation, original_bound);
            let steps = f.history.lock().unwrap().ordinary_steps;
            if let Some(error) = failure {
                let checked = Cell::new(false);
                assert!(!m
                    .poll_tally_delivery_read_with(f.now, Ok(start), |until| {
                        checked.set(true);
                        assert_eq!(until.expires_at(), original_bound.expires_at());
                        Err(error)
                    })
                    .unwrap());
                assert!(
                    checked.get(),
                    "the original cut was live at final admission"
                );
                assert!(
                    !m.poll_tally_delivery_read(f.now).unwrap(),
                    "a valid later sample revived the same cut"
                );
                assert!(!m.tally_delivery_read_pending(f.now).unwrap());
                assert_eq!(f.history.lock().unwrap().ordinary_steps, steps);
                assert!(!m.storage_pending());
            } else {
                // A delayed lookup spends the original five-second turn. It
                // does not consume the still-live read's later polling right.
                let queued = start.checked_sub(Duration::from_secs(6)).unwrap();
                assert!(!m
                    .poll_tally_delivery_read_with(f.now, Ok(queued), Bound::remaining)
                    .unwrap());
                assert_eq!(f.history.lock().unwrap().ordinary_steps, steps);
                assert!(m.tally_delivery_read_pending(f.now).unwrap());
                assert!(m.poll_tally_delivery_read(f.now).unwrap());
                assert_eq!(
                    m.tally_receive_deadline().unwrap().expires_at(),
                    original_bound.expires_at(),
                    "queued storage renewed the original read"
                );
                run_receive(m, &f.wallet).unwrap().unwrap();
            }
            assert_eq!(
                m.ledger.signing_delivery_episode(&f.txid).unwrap(),
                Some(original)
            );
            clean(f);
        }
    }
}

#[test]
fn tally_receive_clock_refusal_is_shared_with_repair_and_still_commits_cursor() {
    use crate::socket::courier::Progress;
    use crate::table::member::receive::{Budget, ReceiveMode, ReceiveTurn};
    for musig in [false, true] {
        // Fail either the first optional stage or the check inside repair.
        for fail_at in [1, 3] {
            let (mut f, original, _) = at_read(musig);
            // A real authenticated received original must still cross F3.
            // This unsolicited partial has no manifest and grants no authority.
            let sender = &f.members[1];
            let body = crate::motion::sign_protocol::Approval {
                manifest: [29; 32],
                author: 1,
                contributions: vec![crate::motion::sign_protocol::Contribution {
                    group: 7,
                    partials: vec![[3; 32]],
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
                f.now,
                &mut OsEntropy,
            )
            .unwrap();
            let admitted = admit(
                &wrap.event,
                &crate::addressing::TableStream::participants(
                    sender.publisher.public(),
                    vec![sender.publisher.public()],
                )
                .unwrap(),
                Window {
                    table_created: sender.identity.table_created,
                    backdate_margin: 7200,
                    now: f.now,
                },
            )
            .unwrap();
            let m = &mut f.members[0];
            let now = f.now;
            let started = crate::elapsed::Instant::now().unwrap();
            let deadline =
                crate::elapsed::Deadline::from_start(started, Duration::from_secs(5))
                    .unwrap();
            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let observed = reads.clone();
            let mut budget = Budget::with_check(deadline, move |_| {
                // Subsequent valid samples would expose a missing sticky refusal.
                observed.fetch_add(1, Ordering::Relaxed) + 1 != fail_at
            });
            let supply = m.ledger.tally_supply().unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let drive = m
                .receive_turn_with_budget(
                    &f.wallet,
                    ReceiveTurn {
                        progress: Progress {
                            admitted: vec![admitted],
                            proposed_cursor: Some(now),
                            observed_at: now,
                            ..Progress::default()
                        },
                        now,
                        deadline: Some(deadline),
                        turn_started: started,
                        mode: ReceiveMode::Full,
                    },
                    &mut budget,
                    None,
                )
                .unwrap();
            assert_eq!(
                reads.load(Ordering::Relaxed),
                fail_at,
                "later stages resampled a refused original turn"
            );
            assert!(drive.cooperative_yield);
            assert!(
                m.ledger.seen(&wrap.id).unwrap(),
                "received authenticated original lost after optional-work refusal"
            );
            assert_eq!(
                m.ledger.cursor(Plane::Table).unwrap(),
                Some(now),
                "owed F3 cursor accounting was discarded"
            );
            assert_eq!(m.ledger.tally_supply().unwrap(), supply);
            assert_eq!(
                m.ledger.signing_delivery_episode(&f.txid).unwrap(),
                Some(original)
            );
            assert!(!m.storage_pending());
            assert!(capture.entries().is_empty());
            clean(f);
        }
    }
}

#[test]
fn tally_delivery_read_progresses_original_cut_without_chain_or_private_tail() {
    for musig in [false, true] {
        let (mut f, original, observation) = at_read(musig);
        let m = &mut f.members[0];
        let supply = m.ledger.tally_supply().unwrap();
        let proposer = m.ledger.fixed_proposer_for_payment(&f.txid, 0).unwrap();
        let before = m.courier.observation_progress(observation).unwrap();
        assert_eq!(before.processed_routes, 0);
        m.clear_tally_chain();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(
            m.progress_signing_delivery(f.now).unwrap(),
            "servicing the original live read retains foreground priority"
        );
        assert_eq!(
            m.ledger.signing_delivery_episode(&f.txid).unwrap(),
            Some(original.clone())
        );
        let mut completed = false;
        for _ in 0..150 {
            assert!(m.tally_delivery_read_pending(f.now).unwrap());
            assert!(m.poll_tally_delivery_read(f.now).unwrap());
            assert!(m.storage_pending());
            assert!(
                !m.poll_tally_delivery_read(f.now).unwrap(),
                "the queued original batch owns intake"
            );
            run_receive(m, &f.wallet)
                .unwrap()
                .expect("original receive result");
            assert!(!m.storage_pending());
            assert_eq!(
                m.ledger.signing_delivery_episode(&f.txid).unwrap(),
                Some(original.clone())
            );
            let progress = m.courier.observation_progress(observation).unwrap();
            if progress.processed_routes == progress.requested_routes {
                completed = true;
                break;
            }
        }
        assert!(
            completed,
            "all actual history and fixed receive prefixes must complete"
        );
        assert!(!m.poll_tally_delivery_read(f.now).unwrap());
        assert!(
            !m.tally_delivery_read_pending(f.now).unwrap(),
            "processed public prefixes must release advisory work before Checked"
        );
        assert_eq!(m.ledger.tally_supply().unwrap(), supply);
        assert_eq!(
            m.ledger.fixed_proposer_for_payment(&f.txid, 0).unwrap(),
            proposer
        );
        assert!(m.tally.as_ref().unwrap().view.is_none());
        assert!(capture.entries().is_empty());
        // Public receipt completion alone must not manufacture Checked. Only
        // the ordinary validator checks exact originals and pending reductions.
        assert!(matches!(
            m.ledger
                .signing_delivery_episode(&f.txid)
                .unwrap()
                .unwrap()
                .phase,
            Phase::Reading { .. }
        ));
        assert!(
            m.progress_signing_delivery(f.now).unwrap(),
            "the completion turn still yields before background refill"
        );
        assert!(
            matches!(m.ledger.signing_delivery_episode(&f.txid).unwrap().unwrap().phase, Phase::Checked { observation: current, .. } if current == observation)
        );
        let checked = m.ledger.signing_delivery_episode(&f.txid).unwrap();
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        assert!(
            !m.progress_signing_delivery(f.now).unwrap(),
            "a completed read must release foreground priority on later turns"
        );
        assert_eq!(m.ledger.signing_delivery_episode(&f.txid).unwrap(), checked);
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert!(capture.entries().is_empty());
        clean(f);
    }
}

#[test]
fn tally_delivery_read_yields_one_payment_turn_after_a_saved_proposer_receipt() {
    for musig in [false, true] {
        let (mut f, original, _) = at_read(musig);
        let member = &mut f.members[0];
        assert!(member.tally_delivery_read_pending(f.now).unwrap());
        // The reader belongs to the previous payment. Its position at the
        // fair cursor must not consume the other payment's receipt.
        let saved = Txid::from_byte_array([0x42; 32]);
        assert_ne!(saved, f.txid);
        assert_eq!(
            member.ledger.fixed_pending_payment(None).unwrap(),
            Some(f.txid)
        );
        member.tally.as_mut().unwrap().proposer_to_publish = Some(saved);
        assert!(!member.tally_delivery_read_pending(f.now).unwrap());

        // Even a turn that finds stale evidence must give the original read
        // its priority back. A receipt alone cannot authorize publication.
        member.ledger.musig2_chain_checked(saved, false);
        member.fixed_work_after = None;
        member.fixed_progress_pending(&f.wallet, f.now).unwrap();
        assert_eq!(member.fixed_work_after, Some(saved));
        assert!(!member.storage_pending());
        assert!(member.tally_delivery_read_pending(f.now).unwrap());
        member.fixed_work_after = None;
        member.fixed_progress_pending(&f.wallet, f.now).unwrap();
        assert_eq!(member.fixed_work_after, None);
        assert_eq!(
            member.ledger.signing_delivery_episode(&f.txid).unwrap(),
            Some(original)
        );
        clean(f);
    }
}

#[test]
fn tally_delivery_read_defers_background_payment_rechecks_until_release() {
    for musig in [false, true] {
        for expired in [false, true] {
            let (mut f, original, observation) = at_read(musig);
            let m = &mut f.members[0];
            assert!(!m.tally_payment_continuation_pending());
            assert!(m.tally_delivery_read_pending(f.now).unwrap());
            let supply = m.ledger.tally_supply().unwrap();
            let proposer = m.ledger.fixed_proposer_for_payment(&f.txid, 0).unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            // Reset only the fair work cursor, not a payment or authority. Its
            // next dispatch is observable even if the payment merely rechecks
            // the contribution it already saved. This is the chain-refresh API.
            m.fixed_work_after = None;
            for _ in 0..3 {
                m.progress_signing_pending(&f.wallet, f.now).unwrap();
                assert_eq!(
                    m.fixed_work_after, None,
                    "background payment reconstruction overtook the original public read"
                );
                assert!(!m.storage_pending());
                assert_eq!(
                    m.ledger.signing_delivery_episode(&f.txid).unwrap(),
                    Some(original.clone())
                );
            }
            if expired {
                let Phase::Reading { until, .. } = original.phase else {
                    unreachable!()
                };
                f.now = until;
                f.history
                    .lock()
                    .unwrap()
                    .time
                    .store(until, Ordering::Relaxed);
            } else {
                for _ in 0..150 {
                    if !m.poll_tally_delivery_read(f.now).unwrap() {
                        break;
                    }
                    run_receive(m, &f.wallet)
                        .unwrap()
                        .expect("original receive result");
                }
                let progress = m.courier.observation_progress(observation).unwrap();
                assert_eq!(progress.processed_routes, progress.requested_routes);
            }
            assert!(!m.tally_delivery_read_pending(f.now).unwrap());
            if expired {
                assert!(
                    !m.progress_signing_delivery(f.now).unwrap(),
                    "expiry releases full-turn priority without replacing the read"
                );
                assert_eq!(
                    m.ledger.signing_delivery_episode(&f.txid).unwrap(),
                    Some(original.clone())
                );
            }
            m.progress_signing_pending(&f.wallet, f.now).unwrap();
            assert_eq!(
                m.fixed_work_after,
                Some(f.txid),
                "released read stranded payment work"
            );
            assert_eq!(m.ledger.tally_supply().unwrap(), supply);
            assert_eq!(
                m.ledger.fixed_proposer_for_payment(&f.txid, 0).unwrap(),
                proposer
            );
            assert_eq!(
                m.ledger.signing_delivery_episode(&f.txid).unwrap(),
                Some(original)
            );
            assert!(capture.entries().is_empty());
            clean(f);
        }
    }
}

#[test]
fn tally_delivery_read_refuses_expired_replaced_sync_or_revoked_read() {
    for musig in [false, true] {
        for refusal in [
            "expired",
            "clock-expired",
            "clock-backwards",
            "replaced",
            "disconnected",
            "new-owner",
            "sync",
            "revoked",
        ] {
            let (mut f, original, observation) = at_read(musig);
            let m = &mut f.members[0];
            m.clear_tally_chain();
            let Phase::Reading { until, .. } = original.phase else {
                unreachable!()
            };
            match refusal {
                "expired" => f.now = until,
                "clock-expired" => f
                    .history
                    .lock()
                    .unwrap()
                    .time
                    .store(until, Ordering::Relaxed),
                "clock-backwards" => f
                    .history
                    .lock()
                    .unwrap()
                    .time
                    .store(original.last_at - 1, Ordering::Relaxed),
                "replaced" => m.courier.interrupt_observation(),
                "disconnected" => m.courier.detach_transport(f.now),
                "new-owner" => m.set_transport_authority(Authority::adopted()),
                "sync" => f.history.lock().unwrap().synchronous = true,
                "revoked" => m.runtime.tally_authority().unwrap().revoke(),
                _ => unreachable!(),
            }
            let steps = f.history.lock().unwrap().ordinary_steps;
            let before = m.courier.observation_progress(observation);
            let journal = m.ledger.fixed_test_journal().journal_bytes();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            assert!(
                !m.tally_delivery_read_pending(f.now).unwrap(),
                "lost/expired read must not indefinitely defer display: {refusal}"
            );
            assert!(!m.poll_tally_delivery_read(f.now).unwrap(), "{refusal}");
            assert_eq!(f.history.lock().unwrap().ordinary_steps, steps);
            assert_eq!(m.courier.observation_progress(observation), before);
            assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
            assert!(!m.storage_pending());
            assert!(capture.entries().is_empty());
            clean(f);
        }
    }
}

#[test]
fn tally_delivery_read_disconnect_never_reconnects_or_starts_a_new_cut() {
    for musig in [false, true] {
        let (mut f, original, observation) = at_read(musig);
        let m = &mut f.members[0];
        m.clear_tally_chain();
        let connections = f.history.lock().unwrap().connections;
        f.history.lock().unwrap().disconnect_on_step = true;
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(m.poll_tally_delivery_read(f.now).unwrap());
        let drive = run_receive(m, &f.wallet).unwrap().unwrap();
        assert!(drive.relays_down > 0);
        assert!(!m.poll_tally_delivery_read(f.now).unwrap());
        assert_eq!(f.history.lock().unwrap().connections, connections);
        assert_eq!(
            m.ledger.signing_delivery_episode(&f.txid).unwrap(),
            Some(original)
        );
        assert!(m.courier.observation_progress(observation).is_some());
        assert!(capture.entries().is_empty());
        clean(f);
    }
}

#[test]
fn tally_delivery_read_refused_worker_cannot_account_the_original_batch() {
    struct Refused;
    impl crate::store::TallyStorageAdmission for Refused {
        fn invoke(&self, _: &mut dyn FnMut()) -> Result<(), LedgerError> {
            Err(LedgerError::StaleProposal)
        }
    }
    for musig in [false, true] {
        let (mut f, original, observation) = at_read(musig);
        let m = &mut f.members[0];
        m.clear_tally_chain();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(m.poll_tally_delivery_read(f.now).unwrap());
        let before = m.courier.observation_progress(observation);
        let barriers = m.ledger.barriers().count();
        let execution = crate::store::TallyIntakeExecution::test_new(
            m.runtime_scope().unwrap(),
            m.tally_receive_deadline().unwrap(),
            crate::store::TallyIntakeExecution::MAX_RECEIVE_STAGES,
        );
        let receipts = execution.receipts();
        m.retain_tally_receive_execution(&execution).unwrap();
        m.run_tally_receive(&f.wallet, execution, &Refused);
        assert!(
            !m.poll_tally_delivery_read(f.now).unwrap(),
            "unadopted result still owns the batch"
        );
        assert!(matches!(
            m.take_tally_receive_result(),
            Some(Err(DriveError::Ledger(LedgerError::StaleProposal)))
        ));
        assert!(
            matches!(receipts.poll(), std::task::Poll::Ready(ref outcomes) if outcomes.is_empty())
        );
        assert!(m.take_tally_receive_result().is_none());
        assert_eq!(m.courier.observation_progress(observation), before);
        assert_eq!(m.ledger.barriers().count(), barriers);
        assert_eq!(
            m.ledger.signing_delivery_episode(&f.txid).unwrap(),
            Some(original)
        );
        assert!(capture.entries().is_empty());
        clean(f);
    }
}
