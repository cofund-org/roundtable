//! Exact real SQLite deletion units and independently retained uncertainty.
use super::*;
use crate::store::orderings::tally_notice_store::NoticeCleanupWrite;
use roundtable_core::store::tally_projection::NoticeCleanupScope;

fn orphan(f: &mut NoticeFixture, seed: u8) -> NoticeCleanupScope {
    let slot = [seed; 32];
    let event = [seed + 1; 32];
    let checkpoint = [seed + 2; 32];
    let routes = [77u8; 32];
    let body = b"public orphan";
    f.ledger.connection().execute("INSERT INTO tally_notice_events(slot,checkpoint,event,body,relay_hash,accepted) VALUES(?1,?2,?3,?4,?5,0)",rusqlite::params![slot.as_slice(),checkpoint.as_slice(),event.as_slice(),body.as_slice(),routes.as_slice()]).unwrap();
    f.ledger.connection().execute("INSERT INTO outbox(event_id,txid,event_json,relay_list_hash,size_class,created_at) VALUES(?1,NULL,?2,?3,?4,100)",rusqlite::params![event.as_slice(),body.as_slice(),routes.as_slice(),body.len()]).unwrap();
    f.ledger.connection().execute("INSERT INTO outbox_attempts(event_id,relay,state,deadline,failures,reason) VALUES(?1,7,'pending',13,2,'banned')",[event.as_slice()]).unwrap();
    NoticeCleanupScope::Slot { slot, event }
}
fn cleanup_key(f: &NoticeFixture, work: &NoticeCleanupWrite) -> (ProjectionKey, Moment, Deadline) {
    let queue = prepare(f);
    let (old, now, deadline) = duty(f, &queue);
    (
        ProjectionKey::new(old.operation(), Phase::FIRST, work.plan(&f.ledger).unwrap()),
        now,
        deadline,
    )
}
#[test]
fn tally_notice_cleanup_protects_pending_header_and_shared_slot() {
    let mut f = fixture();
    f.queue();
    let header = f.offer.header.id().unwrap();
    assert!(f
        .ledger
        .prepare_tally_notice_cleanup(NoticeCleanupScope::Header { header })
        .is_err());
    assert!(f.ledger.next_tally_notice_cleanup().unwrap().is_none());
    f.ledger.connection().execute("INSERT INTO tally_notice_items(header,checkpoint,slot) SELECT ?1,checkpoint,slot FROM tally_notice_items WHERE header=?2",rusqlite::params![[99u8;32].as_slice(),header.as_slice()]).unwrap();
    let target = f.ledger.next_tally_notice_cleanup().unwrap().unwrap();
    assert_eq!(target, NoticeCleanupScope::Header { header: [99; 32] });
    let work = f.ledger.prepare_tally_notice_cleanup(target).unwrap();
    assert!(matches!(
        f.ledger
            .complete_tally_notice_cleanup_report(work)
            .outcome(),
        ProjectionOutcome::Fact(Fact::Committed(_))
    ));
    assert_eq!(f.ledger.owed_tally_notices().unwrap().len(), 2);
    assert!(f.ledger.next_tally_notice_cleanup().unwrap().is_none());
    let (slot, event): (Vec<u8>, Vec<u8>) = f
        .ledger
        .connection()
        .query_row(
            "SELECT slot,event FROM tally_notice_events LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(f
        .ledger
        .prepare_tally_notice_cleanup(NoticeCleanupScope::Slot {
            slot: slot.try_into().unwrap(),
            event: event.try_into().unwrap()
        })
        .is_err());
}
#[test]
fn tally_notice_cleanup_candidate_cannot_cross_revision_opening_or_history() {
    for variant in 0..3 {
        let mut f = fixture();
        let target = orphan(&mut f, 80);
        let work = f.ledger.prepare_tally_notice_cleanup(target).unwrap();
        if variant == 0 {
            f.ledger
                .connection()
                .execute_batch("UPDATE outbox_attempts SET deadline=deadline+1")
                .unwrap();
        } else if variant == 1 {
            f.reopen();
        } else {
            let mut other = fixture();
            orphan(&mut other, 80);
            f = other;
        }
        assert_eq!(
            f.ledger
                .complete_tally_notice_cleanup_report(work)
                .outcome(),
            ProjectionOutcome::NotInvoked(LedgerError::StaleProposal)
        );
        assert_eq!(f.ledger.owed_tally_notices().unwrap().len(), 1);
    }
}
#[test]
fn tally_notice_cleanup_removes_one_slot_and_all_attempts_without_unrelated_deletes() {
    let mut f = fixture();
    let target = orphan(&mut f, 80);
    let other = orphan(&mut f, 90);
    let work = f.ledger.prepare_tally_notice_cleanup(target).unwrap();
    let plan = work.plan(&f.ledger).unwrap();
    assert_eq!(
        f.ledger
            .complete_tally_notice_cleanup_report(work)
            .outcome(),
        ProjectionOutcome::Fact(Fact::Committed(plan))
    );
    assert_eq!(f.ledger.next_tally_notice_cleanup().unwrap(), Some(other));
    assert_eq!(f.ledger.owed_tally_notices().unwrap().len(), 1);
    let attempts: usize = f
        .ledger
        .connection()
        .query_row("SELECT COUNT(*) FROM outbox_attempts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(attempts, 1);
    assert_eq!(f.ledger.tally_supply().unwrap().notices.len(), 1);
}
#[test]
fn tally_notice_cleanup_postcondition_rolls_back_reintroduced_links_or_outbox() {
    for trigger in [
        "CREATE TRIGGER restore_link AFTER DELETE ON tally_notice_events BEGIN INSERT INTO tally_notice_items(header,checkpoint,slot) VALUES(zeroblob(32),OLD.checkpoint,OLD.slot); END;",
        "CREATE TRIGGER restore_outbox AFTER DELETE ON tally_notice_events BEGIN INSERT INTO outbox(event_id,event_json,relay_list_hash,size_class,created_at) VALUES(OLD.event,OLD.body,OLD.relay_hash,length(OLD.body),100); END;",
    ] {
        let mut f=fixture();let target=orphan(&mut f,80);f.ledger.connection().execute_batch(trigger).unwrap();
        let work=f.ledger.prepare_tally_notice_cleanup(target).unwrap();
        assert_eq!(f.ledger.complete_tally_notice_cleanup_report(work).outcome(),ProjectionOutcome::Aborted(LedgerError::ContextMismatch));
        assert_eq!(f.ledger.owed_tally_notices().unwrap().len(),1);
        let attempts:usize=f.ledger.connection().query_row("SELECT COUNT(*) FROM outbox_attempts",[],|r|r.get(0)).unwrap();assert_eq!(attempts,1);
    }
}
#[test]
fn tally_notice_cleanup_lost_result_reconciles_absence_without_restoring_permission() {
    let mut f = fixture();
    let target = orphan(&mut f, 80);
    let work = f.ledger.prepare_tally_notice_cleanup(target).unwrap();
    let (key, now, deadline) = cleanup_key(&f, &work);
    let (mut task, flight) = work.bind(&f.ledger, key, deadline).unwrap();
    task.test_hook(|after| {
        if after {
            panic!("lost cleanup result")
        }
    });
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| task.run(
            &mut f.ledger,
            key.operation().owner(),
            now
        )))
        .is_err()
    );
    assert_eq!(f.ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    let Poll::Ready(completed) = flight.poll() else {
        panic!("completion owed")
    };
    assert_eq!(completed.state, State::Indeterminate);
    f.reopen();
    let NoticeCleanupScope::Slot { slot, .. } = target else {
        unreachable!()
    };
    f.ledger
        .connection()
        .execute(
            "INSERT INTO tally_notice_items(header,checkpoint,slot) VALUES(?1,?2,?3)",
            rusqlite::params![
                [98u8; 32].as_slice(),
                [99u8; 32].as_slice(),
                slot.as_slice()
            ],
        )
        .unwrap();
    assert!(flight.readback().observe(&f.ledger).is_err());
    f.ledger
        .connection()
        .execute(
            "DELETE FROM tally_notice_items WHERE slot=?1",
            [slot.as_slice()],
        )
        .unwrap();
    let observation = flight.readback().observe(&f.ledger).unwrap();
    flight.reconcile(&observation).unwrap();
    let Poll::Ready(completed) = flight.poll() else {
        panic!("accounted")
    };
    assert_eq!(completed.state, State::Reconciled);
    assert!(!flight.can_continue(key.operation().owner(), now));
    assert!(f.ledger.owed_tally_notices().unwrap().is_empty());
}
#[test]
fn tally_notice_cleanup_bounds_capture_and_refuses_unrelated_outbox_identity() {
    let mut f = fixture();
    let target = orphan(&mut f, 80);
    f.ledger
        .connection()
        .execute_batch("UPDATE outbox_attempts SET reason=printf('%010000d',0)")
        .unwrap();
    assert!(f.ledger.prepare_tally_notice_cleanup(target).is_err());
    f.ledger
        .connection()
        .execute_batch(
            "UPDATE outbox_attempts SET reason='other'; UPDATE outbox SET txid=zeroblob(32)",
        )
        .unwrap();
    assert!(f.ledger.prepare_tally_notice_cleanup(target).is_err());
    for checkpoint in [[91u8; 32], [92; 32], [93; 32]] {
        f.ledger
            .connection()
            .execute(
                "INSERT INTO tally_notice_items(header,checkpoint,slot) VALUES(?1,?2,?3)",
                rusqlite::params![
                    [94u8; 32].as_slice(),
                    checkpoint.as_slice(),
                    [80u8; 32].as_slice()
                ],
            )
            .unwrap();
    }
    assert!(f
        .ledger
        .prepare_tally_notice_cleanup(NoticeCleanupScope::Header { header: [94; 32] })
        .is_err());
}

fn cleanup_execution(
    f: &NoticeFixture,
    end: crate::elapsed::Deadline,
) -> crate::store::TallyIntakeExecution {
    crate::store::TallyIntakeExecution::test_new(
        Scope::new(
            roundtable_core::Network::Regtest,
            f.policy.wallet,
            f.policy.roster[1].0,
            f.ledger.history_identity(),
        )
        .unwrap(),
        end,
        1,
    )
}
#[test]
fn tally_notice_cleanup_worker_checks_each_original_admission_boundary() {
    struct Refuse {
        call: std::cell::Cell<usize>,
        at: usize,
    }
    impl crate::store::TallyStorageAdmission for Refuse {
        fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError> {
            self.call.set(self.call.get() + 1);
            if self.call.get() == self.at {
                return Err(LedgerError::StaleProposal);
            }
            work();
            Ok(())
        }
    }
    for at in 1..=3 {
        let mut f = fixture();
        let target = orphan(&mut f, 80);
        let mut execution = cleanup_execution(
            &f,
            crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        );
        let operation = execution.operation();
        let receipts = execution.receipts();
        assert_eq!(
            execution.run_notice_cleanup(
                &mut f.ledger,
                target,
                &Refuse {
                    call: std::cell::Cell::new(0),
                    at
                }
            ),
            Err(LedgerError::StaleProposal)
        );
        assert_eq!(
            f.ledger.owed_tally_notices().unwrap().len(),
            if at == 3 { 0 } else { 1 }
        );
        let Poll::Ready(facts) = receipts.poll() else {
            panic!("complete")
        };
        if at == 1 {
            assert!(facts.is_empty());
        } else {
            assert_eq!(facts.len(), 1);
            assert_eq!(facts[0].key.operation(), operation);
            assert_eq!(
                facts[0].state,
                if at == 2 {
                    State::NotStarted
                } else {
                    State::Committed
                }
            );
        }
    }
}
#[test]
fn tally_notice_cleanup_worker_stop_and_deadline_keep_durable_deletion_without_continuation() {
    for expired in [false, true] {
        let mut f = fixture();
        let target = orphan(&mut f, 80);
        let end = crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap();
        let mut execution = cleanup_execution(&f, end);
        let receipts = execution.receipts();
        let stop = receipts.clone();
        execution.test_hook(move |after| {
            if after {
                if expired {
                    std::thread::sleep(
                        end.remaining().unwrap_or_default() + Duration::from_millis(1),
                    );
                } else {
                    stop.stop();
                }
            }
        });
        assert_eq!(
            execution.run_notice_cleanup(
                &mut f.ledger,
                target,
                &crate::store::TallyIntakeExecution::test_admission()
            ),
            Err(LedgerError::StaleProposal)
        );
        assert!(f.ledger.owed_tally_notices().unwrap().is_empty());
        let Poll::Ready(facts) = receipts.poll() else {
            panic!("complete")
        };
        assert_eq!(facts[0].state, State::Committed);
        assert!(receipts.accounted());
    }
}
