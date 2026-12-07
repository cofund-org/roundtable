//! Real SQLite work with a completion record independent of the worker return.
use super::outcomes::duty;
use super::*;
use crate::store::{ProjectionCompletion, ProjectionFlight, ProjectionOutcome};
use roundtable_core::runtime::{
    effects::Error as EffectError,
    identity::{OperationKey, OwnerGeneration, ProjectionKey, Scope},
    projections::State,
    time::{Deadline, TimeError},
};
use std::{
    sync::{mpsc, Arc, Mutex},
    task::Poll,
    time::{Duration, Instant},
};

fn done(flight: &ProjectionFlight) -> ProjectionCompletion {
    match flight.poll() {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("expected accounted native completion"),
    }
}

#[test]
fn tally_projection_task_retains_preinvoke_readback_and_result_without_join() {
    let f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, _, now) = duty(&f, write.plan(&f.ledger).unwrap());
    let (mut task, flight) = write
        .bind(
            &f.ledger,
            key,
            Deadline::after(now, Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
    assert_eq!(flight.readback().key(), key);
    assert!(matches!(
        flight.readback().observe(&f.ledger),
        Err(LedgerError::StaleProposal)
    ));
    let (entered, waiting) = mpsc::sync_channel(1);
    let (release, blocked) = mpsc::sync_channel(1);
    task.test_hook(move |after| {
        if !after {
            entered.send(()).unwrap();
            blocked.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    });
    let ledger = Arc::new(Mutex::new(f.ledger));
    let worker_ledger = ledger.clone();
    let (finished, received) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        task.run(
            &mut worker_ledger.lock().unwrap(),
            key.operation().owner(),
            now,
        );
        finished.send(()).unwrap();
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    let started = Instant::now();
    for _ in 0..200 {
        assert!(flight.poll().is_pending());
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    flight.stop();
    drop(worker); // The join handle and its return value cannot carry the result.
    release.send(()).unwrap();
    received.recv_timeout(Duration::from_secs(5)).unwrap();
    let completed = done(&flight);
    assert_eq!(completed.key, key);
    assert_eq!(completed.state, State::Committed);
    assert_eq!(
        completed.outcome,
        Some(ProjectionOutcome::Fact(Fact::Committed(key.plan())))
    );
    assert!(!flight.can_continue(key.operation().owner(), now));
    assert!(flight.readback().observe(&ledger.lock().unwrap()).is_ok());
    assert_eq!(done(&flight), completed); // Repeated polls cannot replay a write.
}

#[test]
fn tally_projection_task_unwind_retains_unknown_before_or_after_real_commit() {
    for after_commit in [false, true] {
        let f = InventoryFixture::session_evidence();
        let cp = f.checkpoint(1, &[], None, vec![]);
        let original = f.original(1, &cp);
        let write = f
            .ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
            .unwrap();
        let (key, _, now) = duty(&f, write.plan(&f.ledger).unwrap());
        let (mut task, flight) = write
            .bind(
                &f.ledger,
                key,
                Deadline::after(now, Duration::from_secs(5)).unwrap(),
            )
            .unwrap();
        task.test_hook(move |after| {
            if after == after_commit {
                panic!("forced projection worker unwind");
            }
        });
        let ledger = Arc::new(Mutex::new(f.ledger));
        let worker_ledger = ledger.clone();
        assert!(std::thread::spawn(move || {
            task.run(
                &mut worker_ledger.lock().unwrap(),
                key.operation().owner(),
                now,
            );
        })
        .join()
        .is_err());
        assert!(
            ledger.is_poisoned(),
            "the actual owner mutex saw the same unwind"
        );
        {
            let owner = ledger.lock().unwrap_or_else(|p| p.into_inner());
            assert!(matches!(
                owner.ensure_usable(),
                Err(LedgerError::ReopenRequired)
            ));
            assert!(matches!(
                flight.readback().observe(&owner),
                Err(LedgerError::ReopenRequired)
            ));
        }
        assert_eq!(done(&flight).state, State::Indeterminate);
        assert_eq!(done(&flight).outcome, None);
        assert!(!flight.can_continue(key.operation().owner(), now));
        drop(ledger); // Release the original lease before an explicit reopen.
        let reopened = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
        let before = reopened.barriers().count();
        if after_commit {
            let observation = flight.readback().observe(&reopened).unwrap();
            flight.reconcile(&observation).unwrap();
            assert_eq!(done(&flight).state, State::Reconciled);
            assert_eq!(done(&flight).outcome, None);
            assert!(!flight.can_continue(key.operation().owner(), now));
        } else {
            assert!(matches!(
                flight.readback().observe(&reopened),
                Err(LedgerError::StaleProposal)
            ));
            assert_eq!(done(&flight).state, State::Indeterminate);
        }
        assert_eq!(reopened.barriers().count(), before);
    }
}

#[test]
fn tally_projection_task_drop_stop_expiry_and_wrong_owner_never_write() {
    for case in 0..5 {
        let mut f = InventoryFixture::session_evidence();
        let cp = f.checkpoint(1, &[], None, vec![]);
        let original = f.original(1, &cp);
        let write = f
            .ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
            .unwrap();
        let (key, _, now) = duty(&f, write.plan(&f.ledger).unwrap());
        let lifetime = if case == 2 {
            Duration::ZERO
        } else {
            Duration::from_secs(5)
        };
        let (task, flight) = write
            .bind(&f.ledger, key, Deadline::after(now, lifetime).unwrap())
            .unwrap();
        let before = f.ledger.barriers().count();
        if case == 4 {
            drop(flight);
            task.run(&mut f.ledger, key.operation().owner(), now);
        } else {
            if case == 0 {
                drop(task);
            } else {
                if case == 1 {
                    flight.stop();
                }
                let owner = if case == 3 {
                    OwnerGeneration::from_fresh_id([99; 32]).unwrap()
                } else {
                    key.operation().owner()
                };
                task.run(&mut f.ledger, owner, now);
            }
            assert_eq!(done(&flight).state, State::NotStarted);
            assert_eq!(done(&flight).outcome, None);
            if case == 2 {
                assert_eq!(
                    done(&flight).refusal,
                    Some(EffectError::Time(TimeError::Expired))
                );
            }
            if case == 3 {
                assert_eq!(done(&flight).refusal, Some(EffectError::Revoked));
            }
            assert!(!flight.can_continue(key.operation().owner(), now));
        }
        assert_eq!(f.ledger.barriers().count(), before);
        assert!(f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .1
            .is_empty());
    }
}

#[test]
fn tally_projection_task_revalidates_original_read_after_handoff() {
    for reopen in [false, true] {
        let mut f = InventoryFixture::session_evidence();
        let cp = f.checkpoint(1, &[], None, vec![]);
        let original = f.original(1, &cp);
        let write = f
            .ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
            .unwrap();
        let (key, _, now) = duty(&f, write.plan(&f.ledger).unwrap());
        let (task, flight) = write
            .bind(
                &f.ledger,
                key,
                Deadline::after(now, Duration::from_secs(5)).unwrap(),
            )
            .unwrap();
        if reopen {
            drop(f.ledger);
            f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
        } else {
            f.ledger
                .connection()
                .execute(
                    "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,1)",
                    [[97_u8; 32].as_slice()],
                )
                .unwrap();
        }
        let before = f.ledger.barriers().count();
        task.run(&mut f.ledger, key.operation().owner(), now);
        assert_eq!(done(&flight).state, State::NotStarted);
        assert_eq!(
            done(&flight).outcome,
            Some(ProjectionOutcome::NotInvoked(LedgerError::StaleProposal))
        );
        assert_eq!(f.ledger.barriers().count(), before);
        assert!(f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .1
            .is_empty());
    }
}

#[test]
fn tally_projection_task_binding_rejects_wrong_plan_history_and_revision() {
    for case in 0..3 {
        let f = InventoryFixture::session_evidence();
        let cp = f.checkpoint(1, &[], None, vec![]);
        let original = f.original(1, &cp);
        let write = f
            .ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
            .unwrap();
        let (mut key, _, now) = duty(&f, write.plan(&f.ledger).unwrap());
        if case == 0 {
            let next = f.checkpoint(1, &[], Some(&cp), vec![]);
            let next_original = f.original(1, &next);
            let different = f
                .ledger
                .prepare_session_checkpoint(&f.policy, &f.stream, 1, next_original.seal())
                .unwrap();
            key = ProjectionKey::new(
                key.operation(),
                key.phase(),
                different.plan(&f.ledger).unwrap(),
            );
        } else if case == 1 {
            let scope = key.operation().scope();
            let operation = OperationKey::new(
                Scope::new(scope.network(), scope.wallet(), scope.member(), [91; 32]).unwrap(),
                key.operation().owner(),
                roundtable_core::runtime::identity::OperationId::from_id([92; 32])
                    .unwrap(),
            );
            key = ProjectionKey::new(operation, key.phase(), key.plan());
        } else {
            f.ledger
                .connection()
                .execute(
                    "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,1)",
                    [[97_u8; 32].as_slice()],
                )
                .unwrap();
        }
        let before = f.ledger.barriers().count();
        assert_eq!(
            write
                .bind(
                    &f.ledger,
                    key,
                    Deadline::after(now, Duration::from_secs(5)).unwrap()
                )
                .err(),
            Some(if case == 2 {
                LedgerError::StaleProposal
            } else {
                LedgerError::ContextMismatch
            })
        );
        assert_eq!(f.ledger.barriers().count(), before);
    }
}

#[test]
fn tally_projection_task_inventory_failure_retains_the_first_stage_record() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, _, now) = duty(&f, write.plan(&f.ledger).unwrap());
    let deadline = Deadline::after(now, Duration::from_secs(5)).unwrap();
    let (task, first) = write.bind(&f.ledger, key, deadline).unwrap();
    task.run(&mut f.ledger, key.operation().owner(), now);
    assert_eq!(done(&first).state, State::Committed);
    assert!(first.can_continue(key.operation().owner(), now));
    f.ledger.connection().execute_batch("CREATE TRIGGER fail_inventory BEFORE INSERT ON tally_peer_inventory BEGIN SELECT RAISE(ABORT, 'forced'); END;").unwrap();
    let write = f
        .ledger
        .prepare_inventory_head(
            &f.policy,
            &f.stream,
            0,
            1,
            Head::open(original.seal(), &f.stream, &f.policy, 1).unwrap(),
        )
        .unwrap();
    let second_key = ProjectionKey::new(
        key.operation(),
        key.phase().next().unwrap(),
        write.plan(&f.ledger).unwrap(),
    );
    let (task, second) = write.bind(&f.ledger, second_key, deadline).unwrap();
    task.run(&mut f.ledger, key.operation().owner(), now);
    assert_eq!(done(&second).state, State::Aborted);
    assert_eq!(
        done(&second).outcome,
        Some(ProjectionOutcome::Aborted(LedgerError::Io))
    );
    assert_eq!(done(&first).state, State::Committed);
    assert!(first.readback().observe(&f.ledger).is_ok());
    assert!(second.readback().observe(&f.ledger).is_err());
}

#[test]
fn tally_projection_task_receipt_does_not_release_worker_lease_or_retain_an_owner_cycle() {
    let f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, _, now) = duty(&f, write.plan(&f.ledger).unwrap());
    let (task, flight) = write
        .bind(
            &f.ledger,
            key,
            Deadline::after(now, Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
    let ledger = Arc::new(Mutex::new(f.ledger));
    let worker_ledger = ledger.clone();
    let (published, ready) = mpsc::sync_channel(1);
    let (release, wait) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        task.run(
            &mut worker_ledger.lock().unwrap(),
            key.operation().owner(),
            now,
        );
        published.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(worker_ledger);
    });
    drop(ledger); // Last UI-style owner is gone; the worker is the sole owner.
    ready.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(done(&flight).state, State::Committed);
    assert!(!worker.is_finished());
    assert!(matches!(
        Ledger::open(&f.layout, &mut OsEntropy),
        Err(crate::store::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    worker.join().unwrap();
    // Keeping the record does not keep a session/connection alive after exit.
    let reopened = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert!(flight.readback().observe(&reopened).is_ok());
    assert_eq!(done(&flight).state, State::Committed);
}

#[test]
fn tally_projection_task_existing_rows_do_not_complete_an_uninvoked_job() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    f.ledger
        .tally_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, _, now) = duty(&f, write.plan(&f.ledger).unwrap());
    let (task, flight) = write
        .bind(
            &f.ledger,
            key,
            Deadline::after(now, Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
    let before = f.ledger.barriers().count();
    let observation = flight.readback().observe(&f.ledger).unwrap();
    assert_eq!(flight.reconcile(&observation), Err(EffectError::WrongState));
    assert!(flight.poll().is_pending());
    assert!(!flight.can_continue(key.operation().owner(), now));
    task.run(&mut f.ledger, key.operation().owner(), now);
    assert_eq!(done(&flight).state, State::Unchanged);
    assert_eq!(
        done(&flight).outcome,
        Some(ProjectionOutcome::Fact(Fact::Unchanged(key.plan())))
    );
    assert_eq!(f.ledger.barriers().count(), before);
}
