//! The same executor used by the original Member receive worker.
use super::*;
use crate::store::{TallyIntakeExecution, TallyStorageAdmission};
use std::cell::Cell;
fn execution(
    f: &NoticeFixture,
    end: crate::elapsed::Deadline,
    limit: usize,
) -> TallyIntakeExecution {
    TallyIntakeExecution::test_new(
        Scope::new(
            roundtable_core::Network::Regtest,
            f.policy.wallet,
            f.policy.roster[1].0,
            f.ledger.history_identity(),
        )
        .unwrap(),
        end,
        limit,
    )
}
struct Refuse {
    call: Cell<usize>,
    at: usize,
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
fn tally_notice_worker_each_native_admission_boundary_preserves_prior_facts() {
    for at in 1..=3 {
        let mut f = fixture();
        let id = f.offer.header.id().unwrap();
        let mut execution = execution(
            &f,
            crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
            1,
        );
        let retained = execution.receipts();
        let mut sent = Vec::new();
        let result = execution.run_notice(
            &mut f.ledger,
            id,
            &rows(&[77; 32]),
            &Refuse {
                call: Cell::new(0),
                at,
            },
            |outgoing| sent = outgoing,
        );
        assert_eq!(result, Err(LedgerError::StaleProposal));
        assert!(sent.is_empty());
        assert_eq!(f.ledger.owed().unwrap().len(), if at == 3 { 2 } else { 0 });
        let Poll::Ready(facts) = retained.poll() else {
            panic!("worker finished")
        };
        if at == 1 {
            assert!(facts.is_empty());
        } else {
            assert_eq!(facts.len(), 1);
            assert_eq!(
                facts[0].state,
                if at == 2 {
                    State::NotStarted
                } else {
                    State::Committed
                }
            );
        }
        assert!(retained.accounted());
    }
}
#[test]
fn tally_notice_worker_stop_after_commit_keeps_rows_without_publishing() {
    let mut f = fixture();
    let id = f.offer.header.id().unwrap();
    let mut execution = execution(
        &f,
        crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        1,
    );
    let retained = execution.receipts();
    let stop = retained.clone();
    execution.test_hook(move |after| {
        if after {
            stop.stop()
        }
    });
    assert_eq!(
        execution.run_notice(
            &mut f.ledger,
            id,
            &rows(&[77; 32]),
            &TallyIntakeExecution::test_admission(),
            |_| panic!("stopped publication")
        ),
        Err(LedgerError::StaleProposal)
    );
    assert_eq!(f.ledger.owed().unwrap().len(), 2);
    let Poll::Ready(facts) = retained.poll() else {
        panic!("worker finished")
    };
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].state, State::Committed);
    assert!(retained.accounted());
}
#[test]
fn tally_notice_worker_original_deadline_is_checked_after_durability() {
    let mut f = fixture();
    let id = f.offer.header.id().unwrap();
    let end = crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap();
    let mut execution = execution(&f, end, 1);
    let retained = execution.receipts();
    execution.test_hook(move |after| {
        if after {
            std::thread::sleep(end.remaining().unwrap_or_default() + Duration::from_millis(1));
        }
    });
    assert_eq!(
        execution.run_notice(
            &mut f.ledger,
            id,
            &rows(&[77; 32]),
            &TallyIntakeExecution::test_admission(),
            |_| panic!("expired publication")
        ),
        Err(LedgerError::StaleProposal)
    );
    assert_eq!(f.ledger.owed().unwrap().len(), 2);
    let Poll::Ready(facts) = retained.poll() else {
        panic!("worker finished")
    };
    assert_eq!(facts[0].state, State::Committed);
}
#[test]
fn tally_notice_worker_lost_return_retains_uncertainty_before_publication() {
    let mut f = fixture();
    let id = f.offer.header.id().unwrap();
    let mut execution = execution(
        &f,
        crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        1,
    );
    let retained = execution.receipts();
    execution.test_hook(|after| {
        if after {
            panic!("lost queue write return")
        }
    });
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execution.run_notice(
            &mut f.ledger,
            id,
            &rows(&[77; 32]),
            &TallyIntakeExecution::test_admission(),
            |_| panic!("uncertain publication")
        )))
        .is_err()
    );
    assert!(!retained.accounted());
    assert_eq!(f.ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(execution);
    f.reopen();
    retained.reconcile(&f.ledger).unwrap();
    assert!(retained.accounted());
    assert_eq!(f.ledger.owed().unwrap().len(), 2);
    let Poll::Ready(facts) = retained.poll() else {
        panic!("worker finished")
    };
    assert_eq!(facts[0].state, State::Reconciled);
}
#[test]
fn tally_notice_worker_reserves_capacity_and_preserves_exact_shared_outgoing() {
    let mut f = fixture();
    let id = f.offer.header.id().unwrap();
    let mut execution = execution(
        &f,
        crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        2,
    );
    let retained = execution.receipts();
    let mut sent = Vec::new();
    execution
        .run_notice(
            &mut f.ledger,
            id,
            &rows(&[77; 32]),
            &TallyIntakeExecution::test_admission(),
            |outgoing| sent = outgoing,
        )
        .unwrap();
    assert_eq!(
        sent,
        vec![
            ([71; 32], b"activation wrap".to_vec()),
            ([72; 32], b"retirement wrap".to_vec())
        ]
    );
    execution
        .run_notice(
            &mut f.ledger,
            id,
            &rows(&[77; 32]),
            &TallyIntakeExecution::test_admission(),
            |outgoing| assert!(outgoing.is_empty()),
        )
        .unwrap();
    let Poll::Ready(facts) = retained.poll() else {
        panic!("worker finished")
    };
    assert_eq!(facts.len(), 2);
    assert_eq!(facts[0].state, State::Committed);
    assert_eq!(facts[1].state, State::Unchanged);
    assert_eq!(facts[1].key.phase(), facts[0].key.phase().next().unwrap());
    assert_eq!(facts[0].key.operation(), facts[1].key.operation());
    let before = f.ledger.barriers().count();
    assert_eq!(
        execution.run_notice(
            &mut f.ledger,
            id,
            &rows(&[77; 32]),
            &TallyIntakeExecution::test_admission(),
            |_| panic!("over capacity")
        ),
        Err(LedgerError::Capacity)
    );
    assert_eq!(before, f.ledger.barriers().count());
}
