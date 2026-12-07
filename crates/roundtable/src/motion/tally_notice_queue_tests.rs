//! Actual SQLite queue candidates and independent completion/readback accounting.
use super::*;
use crate::store::orderings::OutboxRow;
use crate::store::{LedgerError, NoticeQueueWrite, ProjectionOutcome};
use roundtable_core::{
    runtime::{
        identity::{OperationId, OperationKey, OwnerGeneration, Phase, ProjectionKey, Scope},
        projections::State,
        time::{ClockSource, Deadline, Moment, UnixTime},
    },
    store::tally_projection::{Fact, Mutation},
};
use std::{task::Poll, time::Duration};
fn rows(routes: &[u8; 32]) -> [OutboxRow<'_>; 2] {
    [
        OutboxRow {
            event_id: &[71; 32],
            event_json: b"activation wrap",
            relay_list_hash: routes,
            size_class: 15,
            created_at: 100,
        },
        OutboxRow {
            event_id: &[72; 32],
            event_json: b"retirement wrap",
            relay_list_hash: routes,
            size_class: 15,
            created_at: 100,
        },
    ]
}
fn fixture() -> NoticeFixture {
    let mut f = NoticeFixture::new();
    f.retire();
    f
}
fn prepare(f: &NoticeFixture) -> NoticeQueueWrite {
    f.ledger
        .prepare_tally_notice_queue(f.offer.header.id().unwrap(), &rows(&[77; 32]))
        .unwrap()
}
fn duty(f: &NoticeFixture, work: &NoticeQueueWrite) -> (ProjectionKey, Moment, Deadline) {
    let key = ProjectionKey::new(
        OperationKey::new(
            Scope::new(
                roundtable_core::Network::Regtest,
                f.policy.wallet,
                f.policy.roster[1].0,
                f.ledger.history_identity(),
            )
            .unwrap(),
            OwnerGeneration::from_fresh_id([81; 32]).unwrap(),
            OperationId::from_id([82; 32]).unwrap(),
        ),
        Phase::FIRST,
        work.plan(&f.ledger).unwrap(),
    );
    let now = ClockSource::new([83; 16])
        .unwrap()
        .sample(UnixTime::from_seconds(100), Duration::ZERO)
        .unwrap()
        .monotonic;
    (
        key,
        now,
        Deadline::after(now, Duration::from_secs(5)).unwrap(),
    )
}
#[test]
fn tally_notice_queue_exact_candidate_refuses_stale_and_reopened_store() {
    for reopen in [false, true] {
        let mut f = fixture();
        let work = prepare(&f);
        if reopen {
            f.reopen();
        } else {
            f.ledger
                .connection()
                .execute_batch("CREATE TABLE changed(x); INSERT INTO changed VALUES(1);")
                .unwrap();
        }
        let before = f.ledger.barriers().count();
        assert_eq!(
            f.ledger.complete_tally_notice_queue_report(work).outcome(),
            ProjectionOutcome::NotInvoked(LedgerError::StaleProposal)
        );
        assert_eq!(f.ledger.barriers().count(), before);
        assert!(f.ledger.owed().unwrap().is_empty());
    }
    let f = fixture();
    let mut other = fixture();
    let work = prepare(&f);
    assert_eq!(
        other
            .ledger
            .complete_tally_notice_queue_report(work)
            .outcome(),
        ProjectionOutcome::NotInvoked(LedgerError::StaleProposal)
    );
    assert!(other.ledger.owed().unwrap().is_empty());
}
#[test]
fn tally_notice_queue_shared_wrap_preserves_exact_retry_columns_and_duplicate_is_read_only() {
    let mut f = fixture();
    let events = f.queue();
    f.ledger.connection().execute_batch("UPDATE outbox SET relay_ok_mask=1,remints=2,size_class=size_class+1,created_at=created_at+1;").unwrap();
    let work = prepare(&f);
    let plan = work.plan(&f.ledger).unwrap();
    assert_eq!(plan.mutation(), Mutation::NoChange);
    let before = f.ledger.barriers().count();
    assert_eq!(
        f.ledger.complete_tally_notice_queue_report(work).outcome(),
        ProjectionOutcome::Fact(Fact::Unchanged(plan))
    );
    assert_eq!(f.ledger.barriers().count(), before);
    let actual = f.ledger.owed().unwrap();
    assert_eq!(actual.len(), 2);
    assert!(actual.iter().all(|r| events.contains(&r.event_id)));
    let preserved:usize=f.ledger.connection().query_row("SELECT COUNT(*) FROM outbox WHERE relay_ok_mask=1 AND remints=2 AND created_at=1700000021",[],|r|r.get(0)).unwrap();
    assert_eq!(preserved, 2);
}
#[test]
fn tally_notice_queue_postcondition_aborts_route_or_link_corruption() {
    for trigger in [
        "CREATE TRIGGER corrupt AFTER INSERT ON outbox BEGIN UPDATE outbox SET relay_list_hash=zeroblob(32) WHERE event_id=NEW.event_id; END;",
        "CREATE TRIGGER corrupt AFTER INSERT ON tally_notice_items BEGIN INSERT OR IGNORE INTO tally_notice_items(header,checkpoint,slot) VALUES(NEW.header,zeroblob(32),NEW.slot); END;",
        "CREATE TRIGGER corrupt AFTER INSERT ON outbox BEGIN UPDATE outbox SET created_at=created_at+1 WHERE event_id=NEW.event_id; END;",
    ] {
        let mut f=fixture();f.ledger.connection().execute_batch(trigger).unwrap();let work=prepare(&f);
        let before=f.ledger.barriers().count();
        assert_eq!(f.ledger.complete_tally_notice_queue_report(work).outcome(),ProjectionOutcome::Aborted(LedgerError::ContextMismatch));
        assert_eq!(f.ledger.barriers().count(),before);
        assert!(f.ledger.owed().unwrap().is_empty());
        assert!(f.ledger.ensure_usable().is_ok());
    }
}
#[test]
fn tally_notice_queue_lost_worker_return_reads_exact_rows_without_publication_permission() {
    let mut f = fixture();
    let work = prepare(&f);
    let (key, now, deadline) = duty(&f, &work);
    let (mut task, flight) = work.bind(&f.ledger, key, deadline).unwrap();
    task.test_hook(|after| {
        if after {
            panic!("lost queue result after SQL commit")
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
    assert!(matches!(flight.poll(),Poll::Ready(c) if c.state==State::Indeterminate));
    f.reopen();
    let observation = flight.readback().observe(&f.ledger).unwrap();
    flight.reconcile(&observation).unwrap();
    assert!(matches!(flight.poll(),Poll::Ready(c) if c.state==State::Reconciled));
    assert!(!flight.can_continue(key.operation().owner(), now));
    assert_eq!(f.ledger.owed().unwrap().len(), 2);
    // Stored state can be recovered; changing a single independent column is
    // not the exact completion, even though the event/body still match.
    for (sql, restore) in [
        (
            "UPDATE outbox SET remints=remints+1;",
            "UPDATE outbox SET remints=remints-1;",
        ),
        (
            "UPDATE tally_notice_events SET accepted=1;",
            "UPDATE tally_notice_events SET accepted=0;",
        ),
    ] {
        f.ledger.connection().execute_batch(sql).unwrap();
        assert!(matches!(
            flight.readback().observe(&f.ledger),
            Err(LedgerError::StaleProposal)
        ));
        f.ledger.connection().execute_batch(restore).unwrap();
        assert!(flight.readback().observe(&f.ledger).is_ok());
    }
}
#[test]
fn tally_notice_queue_bounds_and_conflicting_rows_refuse_before_write() {
    let mut f = fixture();
    let header = f.offer.header.id().unwrap();
    assert!(f
        .ledger
        .prepare_tally_notice_queue(header, &rows(&[77; 32])[..1])
        .is_err());
    let body = vec![0; crate::socket::event::MAX_EVENT_BYTES + 1];
    let mut input = rows(&[77; 32]);
    input[0].event_json = &body;
    assert!(f.ledger.prepare_tally_notice_queue(header, &input).is_err());
    f.ledger
        .enqueue_tally_notice(header, &rows(&[77; 32]))
        .unwrap();
    f.ledger
        .connection()
        .execute_batch("UPDATE outbox SET relay_list_hash=zeroblob(32);")
        .unwrap();
    let before = f.ledger.barriers().count();
    assert!(matches!(
        f.ledger
            .prepare_tally_notice_queue(header, &rows(&[77; 32])),
        Err(LedgerError::ContextMismatch)
    ));
    assert_eq!(f.ledger.barriers().count(), before);
}
#[test]
fn tally_notice_queue_does_not_prune_unrelated_orphan_events() {
    let mut f = fixture();
    f.ledger.connection().execute("INSERT INTO tally_notice_events(slot,checkpoint,event,body,relay_hash,accepted) VALUES(?1,?2,?3,?4,?5,0)",rusqlite::params![[94u8;32].as_slice(),[95u8;32].as_slice(),[96u8;32].as_slice(),b"orphan".as_slice(),[77u8;32].as_slice()]).unwrap();
    let work = prepare(&f);
    assert!(matches!(
        f.ledger.complete_tally_notice_queue_report(work).outcome(),
        ProjectionOutcome::Fact(Fact::Committed(_))
    ));
    let count = |f: &NoticeFixture| {
        f.ledger
            .connection()
            .query_row::<usize, _, _>("SELECT COUNT(*) FROM tally_notice_events", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count(&f), 3);
    f.ledger.cleanup_tally_notices().unwrap();
    assert_eq!(count(&f), 2);
}

#[path = "tally_notice_execution_tests.rs"]
mod execution;

#[path = "tally_notice_cleanup_tests.rs"]
mod cleanup;
