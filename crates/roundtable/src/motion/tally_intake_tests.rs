//! Ordered real-store intake through the same route classifier as live callers.
use super::outcomes::duty;
use super::*;
use crate::store::{
    TallyIntake, TallyIntakeAdvance, TallyIntakeOutcome, TallyIntakePrepared, TallyIntakeStep,
};
use roundtable_core::runtime::{
    identity::{OperationId, OperationKey, Phase},
    projections::State,
    time::{Deadline, Moment},
};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    task::Poll,
    time::Duration,
};

fn peer(f: &InventoryFixture) -> TallyIntake {
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    f.ledger
        .prepare_tally_peer_checkpoint(&f.policy, &f.stream, 0, 1, original.seal())
        .unwrap()
}
fn stage(intake: TallyIntake, ledger: &Ledger) -> TallyIntakePrepared {
    match intake.prepare(ledger).unwrap() {
        TallyIntakeStep::Prepared(stage) => stage,
        TallyIntakeStep::Complete(_) => panic!("expected a remaining stage"),
    }
}
fn continued(result: TallyIntakeAdvance) -> TallyIntake {
    match result {
        TallyIntakeAdvance::Continue(next) => next,
        TallyIntakeAdvance::Stopped(_) => panic!("original continuation is live"),
    }
}
fn first(f: &mut InventoryFixture) -> (TallyIntake, OperationKey, Moment, Deadline) {
    let prepared = stage(peer(f), &f.ledger);
    let (key, _, now) = duty(f, prepared.plan());
    let deadline = Deadline::after(now, Duration::from_secs(5)).unwrap();
    let (task, flight, continuation) = prepared
        .bind(&f.ledger, key.operation(), key.phase(), deadline)
        .unwrap();
    task.run(&mut f.ledger, key.operation().owner(), now);
    let next = continuation
        .resume(&flight, key.operation().owner(), now)
        .unwrap_or_else(|(e, _)| panic!("{e:?}"));
    (continued(next), key.operation(), now, deadline)
}
fn run(f: &mut InventoryFixture, mut intake: TallyIntake) -> TallyIntakeOutcome {
    let mut binding = None;
    let mut phase = Phase::FIRST;
    loop {
        let prepared = match intake.prepare(&f.ledger).unwrap() {
            TallyIntakeStep::Complete(outcome) => return outcome,
            TallyIntakeStep::Prepared(prepared) => prepared,
        };
        let (operation, now, deadline) = *binding.get_or_insert_with(|| {
            let (key, _, now) = duty(f, prepared.plan());
            (
                key.operation(),
                now,
                Deadline::after(now, Duration::from_secs(5)).unwrap(),
            )
        });
        let (task, flight, continuation) = prepared
            .bind(&f.ledger, operation, phase, deadline)
            .unwrap();
        task.run(&mut f.ledger, operation.owner(), now);
        intake = continued(
            continuation
                .resume(&flight, operation.owner(), now)
                .unwrap_or_else(|(e, _)| panic!("{e:?}")),
        );
        phase = phase.next().unwrap();
    }
}
fn count(f: &InventoryFixture, table: &str) -> usize {
    // Callers use fixed fixture table names only.
    f.ledger
        .connection()
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn tally_intake_orders_native_stages_and_preserves_duplicate_receipts() {
    let mut f = InventoryFixture::session_evidence();
    let barriers = f.ledger.barriers().count();
    let prepared = stage(peer(&f), &f.ledger);
    assert_eq!(f.ledger.barriers().count(), barriers);
    assert_eq!(count(&f, "tally_session_evidence_heads"), 0);
    assert_eq!(count(&f, "tally_peer_inventory"), 0);
    let (key, _, now) = duty(&f, prepared.plan());
    let deadline = Deadline::after(now, Duration::from_secs(5)).unwrap();
    let (task, flight, continuation) = prepared
        .bind(&f.ledger, key.operation(), key.phase(), deadline)
        .unwrap();
    let (error, continuation) = continuation
        .resume(&flight, key.operation().owner(), now)
        .err()
        .unwrap();
    assert_eq!(error, LedgerError::Pending);
    assert!(continuation.prior_receipts().is_empty());
    task.run(&mut f.ledger, key.operation().owner(), now);
    assert_eq!(count(&f, "tally_session_evidence_heads"), 1);
    assert_eq!(count(&f, "tally_peer_inventory"), 0);
    let next = continued(
        continuation
            .resume(&flight, key.operation().owner(), now)
            .unwrap_or_else(|(e, _)| panic!("{e:?}")),
    );
    let prepared = stage(next, &f.ledger);
    let (task, second, continuation) = prepared
        .bind(
            &f.ledger,
            key.operation(),
            key.phase().next().unwrap(),
            deadline,
        )
        .unwrap();
    assert_eq!(continuation.prior_receipts().len(), 1);
    task.run(&mut f.ledger, key.operation().owner(), now);
    let next = continued(
        continuation
            .resume(&second, key.operation().owner(), now)
            .unwrap_or_else(|(e, _)| panic!("{e:?}")),
    );
    let TallyIntakeStep::Complete(outcome) = next.prepare(&f.ledger).unwrap() else {
        panic!("extra stage")
    };
    assert_eq!(outcome.result(), Intake::Added);
    assert_eq!(outcome.receipts().len(), 2);
    assert!(outcome
        .receipts()
        .iter()
        .all(|f| matches!(f, Fact::Committed(_))));
    let before = f.ledger.barriers().count();
    let intake = peer(&f);
    let duplicate = run(&mut f, intake);
    assert_eq!(duplicate.result(), Intake::Duplicate);
    assert!(duplicate
        .receipts()
        .iter()
        .all(|f| matches!(f, Fact::Unchanged(_))));
    assert_eq!(duplicate.receipts().len(), 2);
    assert_eq!(f.ledger.barriers().count(), before);
}

#[test]
fn tally_intake_stop_preserves_completed_stage_without_starting_inventory() {
    for before in [false, true] {
        let mut f = InventoryFixture::session_evidence();
        let prepared = stage(peer(&f), &f.ledger);
        let (key, _, now) = duty(&f, prepared.plan());
        let (task, flight, continuation) = prepared
            .bind(
                &f.ledger,
                key.operation(),
                key.phase(),
                Deadline::after(now, Duration::from_secs(5)).unwrap(),
            )
            .unwrap();
        if before {
            flight.stop();
        }
        task.run(&mut f.ledger, key.operation().owner(), now);
        flight.stop();
        let TallyIntakeAdvance::Stopped(outcome) = continuation
            .resume(&flight, key.operation().owner(), now)
            .unwrap_or_else(|(e, _)| panic!("{e:?}"))
        else {
            panic!("stopped work continued")
        };
        assert_eq!(outcome.receipts().len(), usize::from(!before));
        assert_eq!(
            count(&f, "tally_session_evidence_heads"),
            usize::from(!before)
        );
        assert_eq!(count(&f, "tally_peer_inventory"), 0);
    }
}

#[test]
fn tally_intake_cannot_rebind_later_stage_or_cross_reopen() {
    for changed in 0..4 {
        let mut f = InventoryFixture::session_evidence();
        let (next, operation, now, deadline) = first(&mut f);
        if changed == 3 {
            drop(f.ledger);
            f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
            let failure = next.prepare(&f.ledger).err().unwrap();
            assert_eq!(failure.error(), LedgerError::StaleProposal);
            assert_eq!(failure.outcome().receipts().len(), 1);
        } else {
            let prepared = stage(next, &f.ledger);
            let operation = if changed == 0 {
                OperationKey::new(
                    operation.scope(),
                    operation.owner(),
                    OperationId::from_id([98; 32]).unwrap(),
                )
            } else {
                operation
            };
            let phase = if changed == 1 {
                Phase::FIRST
            } else {
                Phase::FIRST.next().unwrap()
            };
            let deadline = if changed == 2 {
                Deadline::after(now, Duration::from_secs(10)).unwrap()
            } else {
                deadline
            };
            let failure = prepared
                .bind(&f.ledger, operation, phase, deadline)
                .err()
                .unwrap();
            assert_eq!(failure.error(), LedgerError::ContextMismatch);
            assert_eq!(failure.outcome().receipts().len(), 1);
        }
        assert_eq!(count(&f, "tally_session_evidence_heads"), 1);
        assert_eq!(count(&f, "tally_peer_inventory"), 0);
    }
}

#[test]
fn tally_intake_refuses_foreign_completion_but_keeps_original_continuation() {
    let mut f = InventoryFixture::session_evidence();
    let prepared = stage(peer(&f), &f.ledger);
    let (key, _, now) = duty(&f, prepared.plan());
    let deadline = Deadline::after(now, Duration::from_secs(5)).unwrap();
    let (task, flight, continuation) = prepared
        .bind(&f.ledger, key.operation(), key.phase(), deadline)
        .unwrap();
    task.run(&mut f.ledger, key.operation().owner(), now);
    let other = stage(peer(&f), &f.ledger);
    let (task, foreign, _) = other
        .bind(
            &f.ledger,
            key.operation(),
            key.phase().next().unwrap(),
            deadline,
        )
        .unwrap();
    task.run(&mut f.ledger, key.operation().owner(), now);
    let (error, continuation) = continuation
        .resume(&foreign, key.operation().owner(), now)
        .err()
        .unwrap();
    assert_eq!(error, LedgerError::ContextMismatch);
    assert!(continuation.prior_receipts().is_empty());
    assert!(matches!(
        continuation.resume(&flight, key.operation().owner(), now),
        Ok(TallyIntakeAdvance::Continue(_))
    ));
    assert_eq!(count(&f, "tally_peer_inventory"), 0);
}

#[test]
fn tally_intake_preparation_and_binding_failures_retain_first_receipt() {
    for prepare in [true, false] {
        let mut f = InventoryFixture::session_evidence();
        let (next, operation, _, deadline) = first(&mut f);
        let failure = if prepare {
            f.ledger.require_reopen();
            next.prepare(&f.ledger).err().unwrap()
        } else {
            let prepared = stage(next, &f.ledger);
            f.ledger
                .connection()
                .execute(
                    "UPDATE tally_session_evidence_scopes SET incomplete=incomplete",
                    [],
                )
                .unwrap();
            prepared
                .bind(&f.ledger, operation, Phase::FIRST.next().unwrap(), deadline)
                .err()
                .unwrap()
        };
        assert_eq!(
            failure.error(),
            if prepare {
                LedgerError::ReopenRequired
            } else {
                LedgerError::StaleProposal
            }
        );
        assert_eq!(failure.outcome().result(), Intake::Added);
        assert_eq!(failure.outcome().receipts().len(), 1);
        assert_eq!(count(&f, "tally_session_evidence_heads"), 1);
        assert_eq!(count(&f, "tally_peer_inventory"), 0);
    }
}

#[test]
fn tally_intake_inventory_rollback_keeps_first_fact_and_failed_flight() {
    let mut f = InventoryFixture::session_evidence();
    f.ledger.connection().execute_batch("CREATE TRIGGER fail_inventory BEFORE INSERT ON tally_peer_inventory BEGIN SELECT RAISE(ABORT, 'forced'); END;").unwrap();
    let (next, operation, now, deadline) = first(&mut f);
    let prepared = stage(next, &f.ledger);
    let (task, flight, continuation) = prepared
        .bind(&f.ledger, operation, Phase::FIRST.next().unwrap(), deadline)
        .unwrap();
    task.run(&mut f.ledger, operation.owner(), now);
    let (error, continuation) = continuation
        .resume(&flight, operation.owner(), now)
        .err()
        .unwrap();
    assert_eq!(error, LedgerError::Io);
    assert_eq!(continuation.prior_receipts().len(), 1);
    assert!(matches!(flight.poll(), Poll::Ready(c) if c.state == State::Aborted));
    assert_eq!(count(&f, "tally_session_evidence_heads"), 1);
    assert_eq!(count(&f, "tally_peer_inventory"), 0);
}

#[test]
fn tally_intake_reconciled_inventory_never_resumes_the_old_operation() {
    let mut f = InventoryFixture::session_evidence();
    let (next, operation, now, deadline) = first(&mut f);
    let prepared = stage(next, &f.ledger);
    let (mut task, flight, continuation) = prepared
        .bind(&f.ledger, operation, Phase::FIRST.next().unwrap(), deadline)
        .unwrap();
    task.test_hook(|after| {
        if after {
            panic!("lost inventory reply after commit")
        }
    });
    assert!(catch_unwind(AssertUnwindSafe(|| task.run(
        &mut f.ledger,
        operation.owner(),
        now
    )))
    .is_err());
    let (error, continuation) = continuation
        .resume(&flight, operation.owner(), now)
        .err()
        .unwrap();
    assert_eq!(error, LedgerError::ReopenRequired);
    assert_eq!(continuation.prior_receipts().len(), 1);
    assert!(continuation.completion_observation(&flight).is_none());
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    flight
        .reconcile(&flight.readback().observe(&f.ledger).unwrap())
        .unwrap();
    assert!(matches!(flight.poll(), Poll::Ready(c) if c.state == State::Reconciled));
    assert!(continuation.completion_observation(&flight).is_none());
    let (error, continuation) = continuation
        .resume(&flight, operation.owner(), now)
        .err()
        .unwrap();
    assert_eq!(error, LedgerError::ReopenRequired);
    assert_eq!(continuation.prior_receipts().len(), 1);
    assert_eq!(count(&f, "tally_peer_inventory"), 1);
}


#[test]
fn tally_intake_table_routes_require_the_pinned_checkpoint_policy() {
    for route in 0..3 {
        let mut f = InventoryFixture::session_evidence();
        if route == 2 {
            f.policy.relays = vec!["wss://other-policy.example/".into()];
        }
        let owner = if route == 0 { 0 } else { 1 };
        let cp = f.checkpoint(owner, &[], None, vec![]);
        let original = f.original(owner, &cp);
        let opened =
            crate::envelope::open::open_seal(&f.stream, &f.policy.wallet, original.seal()).unwrap();
        if route == 2 {
            assert!(matches!(f.ledger.prepare_tally_table_intake(&f.stream, &opened, 0), Err(LedgerError::ContextMismatch)));
            assert_eq!(count(&f, "tally_session_evidence_heads"), 0);
            continue;
        }
        let private_before = f
            .ledger
            .fixed_test_journal()
            .tally_checkpoints
            .slots
            .clone();
        let intake = f
            .ledger
            .prepare_tally_table_intake(&f.stream, &opened, 0)
            .unwrap()
            .unwrap();
        let outcome = run(&mut f, intake);
        assert_eq!(outcome.result(), Intake::Added);
        assert_eq!(outcome.receipts().len(), if route == 1 { 2 } else { 1 });
        assert!(
            crate::table::pump::tally_received_offer(&opened, 0, &outcome).is_none(),
            "a checkpoint receipt is not receipt of a nonce offer"
        );
        assert_eq!(count(&f, "tally_session_evidence_heads"), 1);
        assert_eq!(count(&f, "tally_peer_inventory"), usize::from(route == 1));
        assert_eq!(
            f.ledger.fixed_test_journal().tally_checkpoints.slots,
            private_before
        );
    }
}

fn opened_offer(f: &InventoryFixture, owner: u8, body: Vec<u8>) -> crate::envelope::open::Opened {
    use bitcoin::{hashes::Hash, Txid};
    let payload = crate::envelope::payload::Payload::FixedSigning {
        wallet_id: f.policy.wallet,
        unsigned_txid: Txid::all_zeros(),
        body,
    };
    let seal = crate::envelope::build::build_seal(
        &f.stream,
        &MessageSigner(f.rig.owners[owner as usize]),
        &payload,
        &f.policy.wallet,
        1_700_000_001,
        &mut SequenceEntropy(210),
    )
    .unwrap();
    crate::envelope::open::open_seal(&f.stream, &f.policy.wallet, &seal).unwrap()
}
#[test]
fn tally_intake_table_offers_require_the_pinned_policy_and_authenticated_target() {
    for route in 0..5 {
        let mut f = InventoryFixture::session_evidence();
        if route == 3 {
            f.policy.relays = vec!["wss://other-policy.example/".into()];
        }
        let owner = 1;
        let offer = f.offer(owner, 1, 4);
        let opened = opened_offer(
            &f,
            if route == 4 { 2 } else { owner },
            offer.encode().unwrap(),
        );
        let result = f.ledger.prepare_tally_table_intake(
            &f.stream,
            &opened,
            match route {
                1 => 1,
                2 => 2,
                _ => 0,
            },
        );
        if route == 3 || route == 4 {
            assert!(matches!(result, Err(LedgerError::ContextMismatch)));
            continue;
        }
        let outcome = run(&mut f, result.unwrap().unwrap());
        assert_eq!(
            outcome.result(),
            if route == 0 {
                Intake::Added
            } else {
                Intake::Duplicate
            }
        );
        assert_eq!(outcome.receipts().len(), usize::from(route == 0));
        assert_eq!(count(&f, "tally_session_evidence_heads"), 0);
        assert_eq!(count(&f, "tally_peer_inventory"), usize::from(route == 0));
        let observed = crate::table::pump::tally_received_offer(&opened, 0, &outcome);
        assert_eq!(
            observed.is_some(),
            route == 0,
            "wrong-seat no-ops must not report receipt of supply"
        );
        if route == 0 {
            use bitcoin::hashes::{sha256, Hash};
            let expected = format!(
                "Tally received owner=1 proposer=0 generation=1 count=4 header={} offer_sha256={}",
                crate::socket::event::lower_hex(&offer.header.id().unwrap()),
                sha256::Hash::hash(&offer.encode().unwrap())
            );
            assert_eq!(observed.as_deref(), Some(expected.as_str()));
            let again = f
                .ledger
                .prepare_tally_table_intake(&f.stream, &opened, 0)
                .unwrap()
                .unwrap();
            let duplicate = run(&mut f, again);
            assert_eq!(duplicate.result(), Intake::Duplicate);
            assert!(crate::table::pump::tally_received_offer(&opened, 0, &duplicate).is_none());
        }
    }
}

#[test]
fn tally_intake_receipt_trace_excludes_unretained_old_offer() {
    use roundtable_core::motion::tally_inventory::MAX_OFFERS;
    let mut f = InventoryFixture::session_evidence();
    for generation in 2..MAX_OFFERS as u64 + 2 {
        let offer = f.offer(1, generation, 4);
        assert_eq!(f.save_offer(&offer), Intake::Added);
    }
    let old = f.offer(1, 1, 4);
    let opened = opened_offer(&f, 1, old.encode().unwrap());
    let intake = f
        .ledger
        .prepare_tally_table_intake(&f.stream, &opened, 0)
        .unwrap()
        .unwrap();
    let outcome = run(&mut f, intake);
    assert_eq!(outcome.result(), Intake::Duplicate);
    assert_eq!(outcome.receipts().len(), 1);
    assert!(!f
        .ledger
        .tally_inventory_headers(&f.policy, &f.stream, 1)
        .unwrap()
        .contains(&old.header.id().unwrap()));
    assert!(
        crate::table::pump::tally_received_offer(&opened, 0, &outcome).is_none(),
        "a completed no-change receipt may mean the offer was not retained"
    );
}

#[test]
fn tally_intake_unselected_ledger_preserves_inventory_only_and_ordinary_passthrough() {
    let mut f = InventoryFixture::new();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let opened =
        crate::envelope::open::open_seal(&f.stream, &f.policy.wallet, original.seal()).unwrap();
    assert!(f
        .ledger
        .prepare_tally_table_intake(&f.stream, &opened, 0)
        .unwrap()
        .is_none());
    let intake = peer(&f);
    let outcome = run(&mut f, intake);
    assert_eq!(outcome.result(), Intake::Added);
    assert_eq!(outcome.receipts().len(), 1);
    assert_eq!(count(&f, "tally_session_evidence_heads"), 0);
    assert_eq!(count(&f, "tally_peer_inventory"), 1);
}

fn executor(f: &InventoryFixture, limit: usize) -> crate::store::TallyIntakeExecution {
    use crate::runtime::identity::Scope;
    crate::store::TallyIntakeExecution::test_new(
        Scope::new(
            crate::Network::Regtest,
            f.policy.wallet,
            f.policy.roster[0].0,
            f.ledger.history_identity(),
        )
        .unwrap(),
        crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        limit,
    )
}
fn receipts(
    retained: &crate::store::TallyIntakeReceipts,
) -> Vec<crate::store::ProjectionCompletion> {
    match retained.poll() {
        Poll::Ready(outcomes) => outcomes,
        Poll::Pending => panic!("worker has ended"),
    }
}
struct AdmissionHook<F>(F);
impl<F: Fn(&mut dyn FnMut()) -> Result<(), LedgerError>> crate::store::TallyStorageAdmission
    for AdmissionHook<F>
{
    fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError> {
        (self.0)(work)
    }
}

#[test]
fn tally_worker_offer_receipt_survives_post_commit_stop() {
    let mut f = InventoryFixture::session_evidence();
    let offer = f.offer(1, 1, 4);
    let opened = opened_offer(&f, 1, offer.encode().unwrap());
    let intake = f
        .ledger
        .prepare_tally_table_intake(&f.stream, &opened, 0)
        .unwrap()
        .unwrap();
    let mut execution = executor(&f, 2);
    let retained = execution.receipts();
    let calls = std::cell::Cell::new(0);
    let admission = AdmissionHook(|work: &mut dyn FnMut()| {
        calls.set(calls.get() + 1);
        work();
        if calls.get() == 2 {
            retained.stop();
        }
        Ok(())
    });
    let mut observed = Vec::new();
    let result =
        execution.run_observed(intake, &mut f.ledger, &admission, |continuation, flight| {
            if let Some(outcome) = continuation.completion_observation(flight) {
                if let Some(line) = crate::table::pump::tally_received_offer(&opened, 0, &outcome) {
                    observed.push(line);
                }
            }
        });
    assert_eq!(result.as_ref().err(), Some(&LedgerError::StaleProposal));
    assert_eq!(calls.get(), 2, "a stopped operation must not continue");
    let facts = receipts(&retained);
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].state, State::Committed);
    assert_eq!(count(&f, "tally_peer_inventory"), 1);
    use bitcoin::hashes::{sha256, Hash};
    assert_eq!(
        observed,
        vec![format!(
            "Tally received owner=1 proposer=0 generation=1 count=4 header={} offer_sha256={}",
            crate::socket::event::lower_hex(&offer.header.id().unwrap()),
            sha256::Hash::hash(&offer.encode().unwrap()),
        )],
        "the exact positive receipt must remain observable after stop"
    );
}

#[test]
fn tally_worker_offer_observation_requires_exact_positive_native_completion() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        // Success, pre-stop, stop after prepare, SQL abort, refusal after commit,
        // refusal before final return, duplicate, stop in commit, expiry in commit.
        for case in 0..9 {
            let mut f = InventoryFixture::session_evidence_profile(scheme);
            let offer = f.offer(1, 1, 4);
            if case == 6 {
                assert_eq!(f.save_offer(&offer), Intake::Added);
            }
            if case == 3 {
                f.ledger.connection().execute_batch("CREATE TRIGGER fail_inventory BEFORE INSERT ON tally_peer_inventory BEGIN SELECT RAISE(ABORT, 'forced'); END;").unwrap();
            }
            let private_before = f
                .ledger
                .fixed_test_journal()
                .tally_checkpoints
                .slots
                .clone();
            let opened = opened_offer(&f, 1, offer.encode().unwrap());
            let intake = f
                .ledger
                .prepare_tally_table_intake(&f.stream, &opened, 0)
                .unwrap()
                .unwrap();
            let mut execution = executor(&f, 2);
            let expires = crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap();
            if case == 8 {
                execution = crate::store::TallyIntakeExecution::test_new(
                    execution.operation().scope(),
                    expires,
                    2,
                );
                execution.test_hook(move |after| {
                    if after {
                        std::thread::sleep(
                            expires.remaining().unwrap_or_default() + Duration::from_millis(5),
                        );
                    }
                });
            }
            let retained = execution.receipts();
            if case == 1 {
                retained.stop();
            }
            if case == 7 {
                let retained = retained.clone();
                execution.test_hook(move |after| {
                    if after {
                        retained.stop();
                    }
                });
            }
            let calls = std::cell::Cell::new(0);
            let admission = AdmissionHook(|work: &mut dyn FnMut()| {
                calls.set(calls.get() + 1);
                if case == 5 && calls.get() == 3 {
                    return Err(LedgerError::StaleProposal);
                }
                work();
                if case == 2 && calls.get() == 1 {
                    retained.stop();
                }
                if case == 4 && calls.get() == 2 {
                    return Err(LedgerError::StaleProposal);
                }
                Ok(())
            });
            let mut observed = Vec::new();
            let result = execution.run_observed(
                intake,
                &mut f.ledger,
                &admission,
                |continuation, flight| {
                    if let Some(outcome) = continuation.completion_observation(flight) {
                        if let Some(line) =
                            crate::table::pump::tally_received_offer(&opened, 0, &outcome)
                        {
                            observed.push(line);
                        }
                    }
                },
            );
            assert_eq!(
                result.is_ok(),
                matches!(case, 0 | 6),
                "case {case}, scheme {scheme:?}"
            );
            let committed = matches!(case, 0 | 4 | 5 | 7 | 8);
            assert_eq!(
                observed.len(),
                usize::from(committed),
                "case {case}, scheme {scheme:?}"
            );
            assert_eq!(
                receipts(&retained)
                    .iter()
                    .filter(|r| r.state == State::Committed)
                    .count(),
                usize::from(committed)
            );
            assert_eq!(
                count(&f, "tally_peer_inventory"),
                usize::from(committed || case == 6)
            );
            assert_eq!(
                f.ledger.fixed_test_journal().tally_checkpoints.slots,
                private_before
            );
            if !matches!(case, 0 | 5 | 6) {
                assert!(calls.get() <= 2);
            }
        }
    }
}

#[test]
fn tally_intake_completion_observation_rejects_pending_and_other_phase() {
    let mut f = InventoryFixture::session_evidence();
    let offer = f.offer(1, 1, 4);
    let opened = opened_offer(&f, 1, offer.encode().unwrap());
    let intake = f
        .ledger
        .prepare_tally_table_intake(&f.stream, &opened, 0)
        .unwrap()
        .unwrap();
    let prepared = stage(intake, &f.ledger);
    let (key, _, now) = duty(&f, prepared.plan());
    let deadline = Deadline::after(now, Duration::from_secs(5)).unwrap();
    let (_task, flight, continuation) = prepared
        .bind(&f.ledger, key.operation(), key.phase(), deadline)
        .unwrap();
    assert!(continuation.completion_observation(&flight).is_none());
    let intake = f
        .ledger
        .prepare_tally_table_intake(&f.stream, &opened, 0)
        .unwrap()
        .unwrap();
    let prepared = stage(intake, &f.ledger);
    let (other_task, other_flight, other_continuation) = prepared
        .bind(
            &f.ledger,
            key.operation(),
            key.phase().next().unwrap(),
            deadline,
        )
        .unwrap();
    other_task.run(&mut f.ledger, key.operation().owner(), now);
    assert!(continuation.completion_observation(&other_flight).is_none());
    let outcome = other_continuation
        .completion_observation(&other_flight)
        .unwrap();
    assert!(crate::table::pump::tally_received_offer(&opened, 0, &outcome).is_some());
    // Observation cannot consume or extend the original continuation.
    other_flight.stop();
    assert!(matches!(
        other_continuation.resume(&other_flight, key.operation().owner(), now),
        Ok(TallyIntakeAdvance::Stopped(_))
    ));
}

#[test]
fn tally_worker_stages_recheck_admission_and_retain_the_prior_commit() {
    for denied in 1..=5 {
        let mut f = InventoryFixture::session_evidence();
        let intake = peer(&f);
        let mut execution = executor(&f, 2);
        let retained = execution.receipts();
        let calls = std::cell::Cell::new(0);
        let admission = AdmissionHook(|work: &mut dyn FnMut()| {
            calls.set(calls.get() + 1);
            if calls.get() == denied {
                return Err(LedgerError::StaleProposal);
            }
            work();
            Ok(())
        });
        assert_eq!(
            execution.run(intake, &mut f.ledger, &admission).err(),
            Some(LedgerError::StaleProposal)
        );
        drop(execution);
        let outcomes = receipts(&retained);
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| o.state == State::Committed)
                .count(),
            usize::from(denied > 2) + usize::from(denied > 4)
        );
        assert_eq!(
            count(&f, "tally_session_evidence_heads"),
            usize::from(denied > 2)
        );
        assert_eq!(count(&f, "tally_peer_inventory"), usize::from(denied > 4));
        if denied == 2 || denied == 4 {
            assert_eq!(outcomes.last().unwrap().state, State::NotStarted);
        }
    }
}

#[test]
fn tally_worker_stop_is_sticky_even_before_any_flight_exists() {
    for stop_at in 0..=2 {
        let mut f = InventoryFixture::session_evidence();
        let intake = peer(&f);
        let mut execution = executor(&f, 2);
        let retained = execution.receipts();
        if stop_at == 0 {
            retained.stop();
        }
        let calls = std::cell::Cell::new(0);
        let admission = AdmissionHook(|work: &mut dyn FnMut()| {
            calls.set(calls.get() + 1);
            work();
            if calls.get() == stop_at {
                retained.stop();
            }
            Ok(())
        });
        assert_eq!(
            execution.run(intake, &mut f.ledger, &admission).err(),
            Some(LedgerError::StaleProposal)
        );
        assert_eq!(
            count(&f, "tally_session_evidence_heads"),
            usize::from(stop_at == 2)
        );
        assert_eq!(count(&f, "tally_peer_inventory"), 0);
        assert!(receipts(&retained)
            .iter()
            .all(|o| matches!(o.state, State::NotStarted | State::Committed)));
    }
}

#[test]
fn tally_worker_capacity_and_preparation_unwind_preserve_earlier_facts() {
    for unwind in [false, true] {
        let mut f = InventoryFixture::session_evidence();
        let intake = peer(&f);
        let mut execution = executor(&f, if unwind { 2 } else { 1 });
        let retained = execution.receipts();
        let calls = std::cell::Cell::new(0);
        let admission = AdmissionHook(|work: &mut dyn FnMut()| {
            calls.set(calls.get() + 1);
            if unwind && calls.get() == 3 {
                panic!("later preparation lost its worker");
            }
            work();
            Ok(())
        });
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            execution.run(intake, &mut f.ledger, &admission)
        }));
        if unwind {
            assert!(outcome.is_err());
        } else {
            assert_eq!(outcome.unwrap().err(), Some(LedgerError::Capacity));
        }
        drop(execution);
        let outcomes = receipts(&retained);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].state, State::Committed);
        assert_eq!(count(&f, "tally_session_evidence_heads"), 1);
        assert_eq!(count(&f, "tally_peer_inventory"), 0);
    }
}

#[test]
fn tally_worker_result_survives_return_loss_and_native_abort_keeps_both_flights() {
    for abort in [false, true] {
        let mut f = InventoryFixture::session_evidence();
        if abort {
            f.ledger.connection().execute_batch("CREATE TRIGGER fail_inventory BEFORE INSERT ON tally_peer_inventory BEGIN SELECT RAISE(ABORT, 'forced'); END;").unwrap();
        }
        let intake = peer(&f);
        let mut execution = executor(&f, 2);
        let retained = execution.receipts();
        let scope = execution.operation().scope();
        let worker = std::thread::spawn(move || {
            let outcome = execution.run(
                intake,
                &mut f.ledger,
                &crate::store::TallyIntakeExecution::test_admission(),
            );
            assert_eq!(outcome.is_err(), abort);
            // Deliberately lose the normal return. The original owner's record
            // still carries each native outcome and the exact original binding.
        });
        worker.join().unwrap();
        let outcomes = receipts(&retained);
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].state, State::Committed);
        assert_eq!(
            outcomes[1].state,
            if abort {
                State::Aborted
            } else {
                State::Committed
            }
        );
        assert!(outcomes.iter().all(|o| o.key.operation().scope() == scope));
        assert_eq!(
            outcomes[1].key.phase(),
            outcomes[0].key.phase().next().unwrap()
        );
    }
}
