//! Real protected proposer allocation and exact linked SQLite transaction.
use super::*;
use crate::store::orderings::proposer_queue::{Input, Write};
use crate::store::{LedgerError, ProjectionOutcome, TallyIntakeExecution, TallyStorageAdmission};
use roundtable_core::{
    runtime::{
        identity::{OperationId, OperationKey, OwnerGeneration, Phase, ProjectionKey, Scope},
        projections::State,
        time::{ClockSource, Deadline, Moment, UnixTime},
    },
    store::tally_projection::{Fact, Mutation},
};
use std::{cell::Cell, task::Poll, time::Duration};
fn released(scheme: Scheme) -> (StoreLayout, Ledger, Input, [u8; 32]) {
    crate::table::nonce_marker::install_for_this_thread(std::sync::Arc::new(
        crate::table::nonce_marker::MemoryMarker::default(),
    ));
    let (rig, plan, layout, mut ledger) = prepared(scheme, "queue-projection");
    ledger.musig2_chain_checked(plan.txid().unwrap(), true);
    let checked = fixed_proposing::produce(
        &mut ledger,
        &rig.context,
        &plan,
        rig.keys.secret(0),
        &mut FixedEntropy(181),
    )
    .unwrap();
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &rig.context.profile.wallet,
    )
    .unwrap();
    fixed_proposing::prepare_publication(
        &mut ledger,
        &checked,
        plan.id().unwrap(),
        &stream,
        &SealKey(rig.owners[0]),
        1000,
        &mut FixedEntropy(182),
    )
    .unwrap();
    let generation = ledger
        .proposal_lifecycle(&plan.txid().unwrap())
        .unwrap()
        .unwrap()
        .generation;
    ledger
        .fixed_release_proposer(plan.id().unwrap(), generation)
        .unwrap();
    let input = fixed_proposing::next_queue_input(
        &ledger,
        &checked,
        plan.id().unwrap(),
        &stream,
        &SealKey(rig.owners[0]),
        &SealKey(scalar(503)),
        &[4; 32],
        1001,
        &mut FixedEntropy(183),
    )
    .unwrap()
    .unwrap();
    (layout, ledger, input, rig.context.profile.wallet)
}
fn scope(ledger: &Ledger, i: &Input, wallet: [u8; 32]) -> Scope {
    Scope::new(
        roundtable_core::Network::Regtest,
        wallet,
        i.artifact.author.serialize(),
        ledger.history_identity(),
    )
    .unwrap()
}
fn duty(
    ledger: &Ledger,
    i: &Input,
    wallet: [u8; 32],
    work: &Write,
) -> (ProjectionKey, Moment, Deadline) {
    let key = ProjectionKey::new(
        OperationKey::new(
            scope(ledger, i, wallet),
            OwnerGeneration::from_fresh_id([71; 32]).unwrap(),
            OperationId::from_id([72; 32]).unwrap(),
        ),
        Phase::FIRST,
        work.plan(ledger).unwrap(),
    );
    let now = ClockSource::new([73; 16])
        .unwrap()
        .sample(UnixTime::from_seconds(1001), Duration::ZERO)
        .unwrap()
        .monotonic;
    (
        key,
        now,
        Deadline::after(now, Duration::from_secs(5)).unwrap(),
    )
}
fn owed(ledger: &Ledger, i: &Input) {
    let rows = ledger.owed().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event_id, i.event);
    assert!(rows[0].event_json == i.body, "exact original wrapper bytes");
}
#[test]
fn tally_proposer_queue_exact_candidate_refuses_stale_foreign_and_reopened_owners() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for case in 0..5 {
            let (layout, mut ledger, i, _) = released(scheme);
            let work = ledger.prepare_proposer_queue(i.clone()).unwrap();
            if case == 0 {
                ledger
                    .connection()
                    .execute_batch("CREATE TABLE queue_drift(x)")
                    .unwrap();
            } else if case == 1 {
                drop(ledger);
                ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            } else if case == 2 {
                ledger = released(scheme).1;
            } else if case == 3 {
                ledger.checkpoint_journal_for_test().unwrap();
            } else {
                ledger.musig2_chain_checked(i.artifact.txid, false);
            }
            let before = ledger.barriers().count();
            assert_eq!(
                ledger.complete_proposer_queue_report(work).outcome(),
                ProjectionOutcome::NotInvoked(LedgerError::StaleProposal)
            );
            assert_eq!(ledger.barriers().count(), before);
            assert!(ledger.owed().unwrap().is_empty());
        }
    }
}
#[test]
fn tally_proposer_queue_duplicate_preserves_all_accounting_and_ack_does_not_remint() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (layout, mut ledger, i, _) = released(scheme);
        let work = ledger.prepare_proposer_queue(i.clone()).unwrap();
        let plan = work.plan(&ledger).unwrap();
        assert_eq!(
            ledger.complete_proposer_queue_report(work).outcome(),
            ProjectionOutcome::Fact(Fact::Committed(plan))
        );
        owed(&ledger, &i);
        let credit = || {
            ledger
                .connection()
                .query_row(
                    "SELECT reserved_bytes FROM local_delivery_consumption WHERE event_id=?1",
                    [i.event.as_slice()],
                    |r| r.get::<_, u64>(0),
                )
                .unwrap()
        };
        let spent = credit();
        assert!(spent > 0);
        ledger.connection().execute_batch("UPDATE retained_artifacts SET refreshes=2,next_refresh_at=next_refresh_at+10;UPDATE musig2_delivery SET accepted=1;UPDATE outbox SET remints=2,relay_ok_mask=1;").unwrap();
        let work = ledger.prepare_proposer_queue(i.clone()).unwrap();
        let plan = work.plan(&ledger).unwrap();
        assert_eq!(plan.mutation(), Mutation::NoChange);
        let before = ledger.barriers().count();
        assert_eq!(
            ledger.complete_proposer_queue_report(work).outcome(),
            ProjectionOutcome::Fact(Fact::Unchanged(plan))
        );
        assert_eq!(ledger.barriers().count(), before);
        ledger
            .connection()
            .execute("DELETE FROM outbox WHERE event_id=?1", [i.event.as_slice()])
            .unwrap();
        assert!(ledger
            .fixed_proposer_artifact_projected(i.proposal, i.artifact.logical_id)
            .unwrap());
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert!(ledger
            .fixed_proposer_artifact_projected(i.proposal, i.artifact.logical_id)
            .unwrap());
        assert!(ledger.owed().unwrap().is_empty());
        assert_eq!(
            ledger
                .connection()
                .query_row(
                    "SELECT reserved_bytes FROM local_delivery_consumption WHERE event_id=?1",
                    [i.event.as_slice()],
                    |r| r.get::<_, u64>(0)
                )
                .unwrap(),
            spent
        );
    }
}
#[test]
fn tally_proposer_queue_every_linked_postcondition_aborts_corruption() {
    for (table, body) in [
        (
            "retained_artifacts",
            "UPDATE retained_artifacts SET next_refresh_at=next_refresh_at+1;",
        ),
        ("musig2_delivery", "UPDATE musig2_delivery SET accepted=1;"),
        ("outbox", "UPDATE outbox SET relay_list_hash=zeroblob(32);"),
        (
            "proposal_publications",
            "UPDATE proposal_publications SET retired=1;",
        ),
        (
            "local_delivery_consumption",
            "UPDATE local_delivery_consumption SET reserved_bytes=reserved_bytes+1;",
        ),
    ] {
        let (_, mut ledger, i, _) = released(Scheme::Frost);
        ledger
            .connection()
            .execute_batch(&format!(
                "CREATE TRIGGER corrupt AFTER INSERT ON {table} BEGIN {body} END;"
            ))
            .unwrap();
        let work = ledger.prepare_proposer_queue(i).unwrap();
        let before = ledger.barriers().count();
        assert_eq!(
            ledger.complete_proposer_queue_report(work).outcome(),
            ProjectionOutcome::Aborted(LedgerError::ContextMismatch),
            "{table}"
        );
        assert_eq!(ledger.barriers().count(), before);
        assert!(ledger.owed().unwrap().is_empty());
        assert!(ledger.ensure_usable().is_ok());
        for table in [
            "retained_artifacts",
            "musig2_delivery",
            "proposal_publications",
            "local_delivery_consumption",
        ] {
            let n: u64 = ledger
                .connection()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0);
        }
    }
}
#[test]
fn tally_proposer_queue_lost_commit_result_requires_exact_same_history_readback() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (layout, mut ledger, i, wallet) = released(scheme);
        let work = ledger.prepare_proposer_queue(i.clone()).unwrap();
        let (key, now, end) = duty(&ledger, &i, wallet, &work);
        let (mut task, flight) = work.bind(&ledger, key, end).unwrap();
        task.test_hook(|after| {
            if after {
                panic!("lost proposer queue result")
            }
        });
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| task.run(
                &mut ledger,
                key.operation().owner(),
                now
            )))
            .is_err()
        );
        assert!(matches!(flight.poll(),Poll::Ready(c) if c.state==State::Indeterminate));
        assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        owed(&ledger, &i);
        assert!(flight.readback().observe(&released(scheme).1).is_err());
        for (sql, restore) in [
            (
                "UPDATE retained_artifacts SET refreshes=refreshes+1",
                "UPDATE retained_artifacts SET refreshes=refreshes-1",
            ),
            (
                "UPDATE musig2_delivery SET accepted=1",
                "UPDATE musig2_delivery SET accepted=0",
            ),
            ("UPDATE outbox SET remints=1", "UPDATE outbox SET remints=0"),
            (
                "UPDATE proposal_publications SET retired=1",
                "UPDATE proposal_publications SET retired=0",
            ),
            (
                "UPDATE local_delivery_consumption SET reserved_bytes=reserved_bytes+1",
                "UPDATE local_delivery_consumption SET reserved_bytes=reserved_bytes-1",
            ),
        ] {
            ledger.connection().execute_batch(sql).unwrap();
            assert!(flight.readback().observe(&ledger).is_err());
            ledger.connection().execute_batch(restore).unwrap();
        }
        flight
            .reconcile(&flight.readback().observe(&ledger).unwrap())
            .unwrap();
        assert!(matches!(flight.poll(),Poll::Ready(c) if c.state==State::Reconciled));
        assert!(!flight.can_continue(key.operation().owner(), now));
    }
}
struct Refuse {
    at: usize,
    call: Cell<usize>,
}
impl TallyStorageAdmission for Refuse {
    fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError> {
        self.call.set(self.call.get() + 1);
        if self.call.get() == self.at {
            return Err(LedgerError::StaleProposal);
        }
        work();
        Ok(())
    }
}
#[test]
fn tally_proposer_queue_native_admission_and_capacity_precede_each_invocation() {
    for at in [1, 2] {
        let (_, mut ledger, i, wallet) = released(Scheme::Musig2);
        let mut execution = TallyIntakeExecution::test_new(
            scope(&ledger, &i, wallet),
            crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
            1,
        );
        let retained = execution.receipts();
        assert_eq!(
            execution.run_proposer(
                &mut ledger,
                i,
                &Refuse {
                    at,
                    call: Cell::new(0)
                }
            ),
            Err(LedgerError::StaleProposal)
        );
        assert!(ledger.owed().unwrap().is_empty());
        let Poll::Ready(facts) = retained.poll() else {
            panic!("finished")
        };
        assert_eq!(facts.len(), at - 1);
        assert!(retained.accounted());
    }
    let (_, mut ledger, i, wallet) = released(Scheme::Musig2);
    let mut execution = TallyIntakeExecution::test_new(
        scope(&ledger, &i, wallet),
        crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        1,
    );
    execution
        .run_proposer(
            &mut ledger,
            i.clone(),
            &TallyIntakeExecution::test_admission(),
        )
        .unwrap();
    let before = ledger.barriers().count();
    assert_eq!(
        execution.run_proposer(
            &mut ledger,
            i.clone(),
            &TallyIntakeExecution::test_admission()
        ),
        Err(LedgerError::Capacity)
    );
    assert_eq!(before, ledger.barriers().count());
    owed(&ledger, &i);
}

#[test]
fn tally_proposer_queue_raw_job_never_renews_original_owner_deadline_or_input() {
    use crate::{socket::hub::Authority, store::orderings::proposer_queue_job::Job};
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for case in 0..5 {
            let (layout, mut ledger, input, wallet) = released(scheme);
            let writer = Authority::adopted();
            let end = if case == 0 {
                crate::elapsed::Deadline::expired()
            } else {
                crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap()
            };
            let mut job = Job::new(&ledger, input.clone(), end, writer.clone());
            let mut execution = TallyIntakeExecution::test_new(
                scope(&ledger, &input, wallet),
                crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
                1,
            );
            job.retain(&execution).unwrap();
            assert!(job.retain(&execution).is_err());
            if case == 1 {
                writer.revoke();
            }
            if case == 2 {
                execution = TallyIntakeExecution::test_new(
                    scope(&ledger, &input, wallet),
                    crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
                    1,
                );
            }
            if case == 3 {
                drop(ledger);
                ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
                ledger.musig2_chain_checked(input.artifact.txid, true);
            }
            if case == 4 {
                job.refuse(LedgerError::StaleProposal);
            }
            let before = ledger.barriers().count();
            job.run(
                &mut ledger,
                execution,
                &TallyIntakeExecution::test_admission(),
            );
            assert!(matches!(job.poll(), Poll::Ready(Err(_))));
            assert!(job.deadline().is_none());
            assert!(job.take_recovery().is_none());
            assert!(
                job.event().0 == input.event && job.event().1 == input.body,
                "the original input must remain unchanged"
            );
            assert!(ledger.owed().unwrap().is_empty());
            assert_eq!(ledger.barriers().count(), before);
        }
    }
}
