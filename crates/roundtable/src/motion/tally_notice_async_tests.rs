//! Actual receipt SQL, journal worker and retained proof cleanup ordering.
use super::*;
use crate::store::orderings::{journal_worker, LedgerError, NoticeAcceptanceFlight};
use std::{
    task::Poll,
    time::{Duration, Instant},
};

fn accepted() -> NoticeFixture {
    let mut f = NoticeFixture::new();
    f.retire();
    f.owner
        .cleanup_retired(&mut f.ledger, &f.marker, &f.policy, 1)
        .unwrap();
    let events = f.queue();
    f.ack(&[], &events);
    f
}
fn drain(flight: &mut NoticeAcceptanceFlight, ledger: &mut Ledger) -> Result<(), LedgerError> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(ledger) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
pub(super) fn finish(ledger: &mut Ledger, header: [u8; 32]) {
    let lane = journal_worker::Reservation::new().unwrap();
    let mut flight = ledger
        .prepare_tally_notice_acceptance(header, [77; 32])
        .unwrap()
        .dispatch(ledger, lane)
        .unwrap();
    drain(&mut flight, ledger).unwrap();
}
fn notice_rows(ledger: &Ledger) -> usize {
    ledger
        .connection()
        .query_row("SELECT COUNT(*) FROM tally_notice_events", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn tally_notice_async_requires_both_exact_accepted_proofs_and_routes() {
    let mut f = NoticeFixture::new();
    let id = f.offer.header.id().unwrap();
    f.retire();
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .is_err());
    let events = f.queue();
    f.ack(&[(events[0], 1), (events[1], 1)], &[]);
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .is_err());
    f.ack(&[], &[events[0]]);
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .is_err());
    f.ack(&[], &[events[1]]);
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance(id, [78; 32])
        .is_err());
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance([99; 32], [77; 32])
        .is_err());
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .is_ok());
    // The exact slot and checkpoint/route columns must agree, not merely join.
    f.ledger
        .connection()
        .execute(
            "UPDATE tally_notice_events SET relay_hash=?1",
            [[78u8; 32].as_slice()],
        )
        .unwrap();
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .is_err());
    assert!(f.ledger.tally_supply().unwrap().notices.contains_key(&id));
}

#[test]
fn tally_notice_async_candidate_refuses_stale_sql_foreign_and_reopened_owners() {
    for change in ["unrelated", "receipt", "foreign", "reopen"] {
        let mut f = accepted();
        let id = f.offer.header.id().unwrap();
        let proof = f.ledger.tally_supply().unwrap().notices[&id].clone();
        let mut other = NoticeFixture::new();
        let candidate = f
            .ledger
            .prepare_tally_notice_acceptance(id, [77; 32])
            .unwrap();
        match change {
            "unrelated" => f
                .ledger
                .connection()
                .execute_batch("CREATE TABLE notice_test(x); INSERT INTO notice_test VALUES(1);")
                .unwrap(),
            "receipt" => f
                .ledger
                .connection()
                .execute_batch("UPDATE tally_notice_events SET accepted=0;")
                .unwrap(),
            "reopen" => f.reopen(),
            "foreign" => {}
            _ => unreachable!(),
        }
        let target = if change == "foreign" {
            &mut other.ledger
        } else {
            &mut f.ledger
        };
        let barriers = target.barriers().count();
        assert!(
            matches!(
                candidate.dispatch(target, journal_worker::Reservation::new().unwrap()),
                Err(LedgerError::StaleProposal)
            ),
            "{change}"
        );
        assert_eq!(target.barriers().count(), barriers);
        assert_eq!(f.ledger.tally_supply().unwrap().notices[&id], proof);
        assert_eq!(notice_rows(&f.ledger), 2);
        assert!(f.ledger.tally_checkpoint_event(&proof.activation).is_ok());
    }
}

#[test]
fn tally_notice_async_pending_receipt_retains_proofs_and_foreign_poll_cannot_consume() {
    let mut f = accepted();
    let id = f.offer.header.id().unwrap();
    let proof = f.ledger.tally_supply().unwrap().notices[&id].clone();
    let candidate = f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .unwrap();
    let before = f.ledger.barriers().count();
    assert_eq!(notice_rows(&f.ledger), 2);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = candidate.dispatch(&mut f.ledger, lane).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let mut other = NoticeFixture::new();
    assert!(matches!(
        flight.poll(&mut other.ledger),
        Poll::Ready(Err(LedgerError::ContextMismatch))
    ));
    for _ in 0..10 {
        assert!(matches!(flight.poll(&mut f.ledger), Poll::Pending));
    }
    assert_eq!(f.ledger.barriers().count(), before);
    assert_eq!(
        notice_rows(&f.ledger),
        2,
        "receipt SQL must survive until protected acceptance"
    );
    assert!(matches!(f.ledger.tally_supply(), Err(LedgerError::Pending)));
    f.owner.close();
    release.send(()).unwrap();
    drain(&mut flight, &mut f.ledger).unwrap();
    assert!(f.ledger.tally_supply().unwrap().notices.is_empty());
    assert_eq!(notice_rows(&f.ledger), 0);
    assert!(f.ledger.tally_checkpoint_event(&proof.activation).is_err());
    assert!(matches!(flight.poll(&mut f.ledger), Poll::Ready(Err(_))));
    f.reopen();
    assert!(f.ledger.tally_supply().unwrap().notices.is_empty());
}

#[test]
fn tally_notice_async_failed_append_keeps_original_proofs_and_requires_reopen() {
    let mut f = accepted();
    let id = f.offer.header.id().unwrap();
    let proof = f.ledger.tally_supply().unwrap().notices[&id].clone();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .unwrap()
        .dispatch(&mut f.ledger, lane)
        .unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let held = f.root.0.join("held-journal");
    std::fs::rename(f.root.layout().log, &held).unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        drain(&mut flight, &mut f.ledger),
        Err(LedgerError::ReopenRequired)
    ));
    assert_eq!(notice_rows(&f.ledger), 2);
    std::fs::rename(&held, f.root.layout().log).unwrap();
    drop(flight);
    f.reopen();
    assert_eq!(f.ledger.tally_supply().unwrap().notices[&id], proof);
    assert!(f.ledger.tally_checkpoint_event(&proof.activation).is_ok());
    assert!(f.ledger.tally_checkpoint_event(&proof.retirement).is_ok());
    assert!(f.ledger.tally_notice_accepted(id, [77; 32]).unwrap());
    finish(&mut f.ledger, id);
    assert!(f.ledger.tally_supply().unwrap().notices.is_empty());
}

#[test]
fn tally_notice_async_abandoned_write_holds_lease_and_reopens_only_as_accepted_fact() {
    let mut f = accepted();
    let id = f.offer.header.id().unwrap();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let flight = f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .unwrap()
        .dispatch(&mut f.ledger, lane)
        .unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(flight);
    f.owner.close();
    let spare = Ledger::open(&StoreLayout::beside(&f.root.0, "spare"), &mut OsEntropy).unwrap();
    drop(std::mem::replace(&mut f.ledger, spare));
    assert!(matches!(
        Ledger::open(&f.root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match Ledger::open(&f.root.layout(), &mut OsEntropy) {
            Ok(ledger) => {
                f.ledger = ledger;
                break;
            }
            Err(crate::store::open::OpenRefusal::AlreadyLeased) => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("unexpected reopen: {error:?}"),
        }
    }
    assert!(f.ledger.tally_supply().unwrap().notices.is_empty());
    f.ledger.cleanup_tally_notices().unwrap();
    assert_eq!(notice_rows(&f.ledger), 0);
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .is_err());
    assert!(f.ledger.owed().unwrap().is_empty());
}

#[test]
fn tally_notice_async_cleanup_rollback_keeps_acceptance_and_does_not_replay_append() {
    let mut f = accepted();
    let id = f.offer.header.id().unwrap();
    let proof = f.ledger.tally_supply().unwrap().notices[&id].clone();
    f.ledger.connection().execute_batch("CREATE TRIGGER refuse_notice_cleanup BEFORE DELETE ON tally_notice_items BEGIN SELECT RAISE(ABORT, 'fixture cleanup refusal'); END;").unwrap();
    let mut flight = f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .unwrap()
        .dispatch(&mut f.ledger, journal_worker::Reservation::new().unwrap())
        .unwrap();
    assert!(matches!(
        drain(&mut flight, &mut f.ledger),
        Err(LedgerError::Io)
    ));
    assert!(
        f.ledger.tally_supply().unwrap().notices.is_empty(),
        "durable acceptance survives disposable cleanup failure"
    );
    assert_eq!(notice_rows(&f.ledger), 2, "aborted SQL preserves both rows");
    assert!(f.ledger.tally_checkpoint_event(&proof.activation).is_ok());
    let log_len = std::fs::metadata(f.root.layout().log).unwrap().len();
    assert!(f
        .ledger
        .prepare_tally_notice_acceptance(id, [77; 32])
        .is_err());
    f.ledger
        .connection()
        .execute_batch("DROP TRIGGER refuse_notice_cleanup;")
        .unwrap();
    f.ledger.cleanup_tally_notices().unwrap();
    assert_eq!(notice_rows(&f.ledger), 0);
    assert_eq!(
        std::fs::metadata(f.root.layout().log).unwrap().len(),
        log_len
    );
    drop(flight);
    f.reopen();
    assert!(f.ledger.tally_supply().unwrap().notices.is_empty());
    assert!(f.ledger.tally_checkpoint_event(&proof.activation).is_err());
}
