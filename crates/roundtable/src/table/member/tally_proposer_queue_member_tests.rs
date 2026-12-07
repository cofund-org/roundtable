//! Actual Member queue scheduling, independent result retention and retirement.
use super::*;
use crate::store::TallyIntakeExecution;
fn released(musig: bool) -> ApprovalFixture {
    let mut f = signed(musig);
    progress(&mut f);
    drain_storage(&mut f.members[0]).unwrap();
    f
}
fn execution(member: &mut Member) -> TallyIntakeExecution {
    let e = TallyIntakeExecution::test_new(
        member.runtime_scope().unwrap(),
        member.tally_proposer_queue_deadline().unwrap(),
        1,
    );
    member.retain_tally_proposer_queue_execution(&e).unwrap();
    e
}
#[test]
fn tally_proposer_queue_member_close_before_dispatch_cannot_enqueue_or_sign() {
    for musig in [false, true] {
        let mut f = released(musig);
        let auth = f.members[0].ledger.exact_authorization(&f.txid).unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        progress(&mut f);
        assert!(f.members[0].storage_pending());
        assert!(f.members[0].tally_proposer_queue_deadline().is_some());
        let events = f.history.lock().unwrap().events.clone();
        let mut retired = f.members.remove(0).retire_tally_completion().unwrap();
        assert_eq!(drain_retirement(&mut retired), R::ReopenRequired);
        assert!(!retired.has_public_result());
        let ledger = Ledger::open(&f.layouts[0], &mut OsEntropy).unwrap();
        assert!(ledger
            .owed()
            .unwrap()
            .iter()
            .all(|r| r.txid != Some(f.txid)));
        assert_eq!(ledger.exact_authorization(&f.txid).unwrap(), auth);
        assert_eq!(f.history.lock().unwrap().events, events);
        assert!(capture.entries().is_empty());
    }
}
#[test]
fn tally_proposer_queue_member_lost_return_retains_exact_event_through_reopen() {
    for musig in [false, true] {
        let mut f = released(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        progress(&mut f);
        let event = f.members[0].tally_test_queue_event();
        let history = f.history.lock().unwrap().events.clone();
        let mut e = execution(&mut f.members[0]);
        e.test_hook(|after| {
            if after {
                panic!("lost proposer queue worker return")
            }
        });
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || f.members[0].run_tally_proposer_queue(e, &TallyIntakeExecution::test_admission())
        ))
        .is_err());
        assert_eq!(
            f.members[0].poll_tally_storage_completion(),
            Err(SpendError::Store(LedgerError::ReopenRequired))
        );
        assert!(
            f.members[0].tally_test_queue_event() == event,
            "exact public queue input remains retained"
        );
        let mut retired = f.members.remove(0).retire_tally_completion().unwrap();
        assert_eq!(drain_retirement(&mut retired), R::ReopenRequired);
        assert!(retired.has_public_result());
        assert!(retired.reconcile(&mut f.members[0]).is_err());
        f.members[0].ledger = Ledger::open(&f.layouts[0], &mut OsEntropy).unwrap();
        f.members[0].clear_tally_chain();
        f.members[0].frost_share = None;
        retired.reconcile(&mut f.members[0]).unwrap();
        let before = f.members[0].ledger.barriers().count();
        retired.reconcile(&mut f.members[0]).unwrap();
        assert_eq!(before, f.members[0].ledger.barriers().count());
        let rows = f.members[0].ledger.owed().unwrap();
        let row = rows.iter().find(|r| r.event_id == event.0).unwrap();
        assert!(
            row.event_json == event.1,
            "recovery must not mint a replacement wrapper"
        );
        assert_eq!(f.history.lock().unwrap().events, history);
        assert!(capture.entries().is_empty());
    }
}
#[test]
fn tally_proposer_queue_member_stop_after_commit_accounts_without_sending_or_next_fragment() {
    for musig in [false, true] {
        let mut f = released(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        progress(&mut f);
        let event = f.members[0].tally_test_queue_event();
        let history = f.history.lock().unwrap().events.clone();
        let mut e = execution(&mut f.members[0]);
        let retained = e.receipts();
        let stopped = retained.clone();
        e.test_hook(move |after| {
            if after {
                stopped.stop()
            }
        });
        f.members[0].run_tally_proposer_queue(e, &TallyIntakeExecution::test_admission());
        assert!(f.members[0].poll_tally_storage_completion().unwrap());
        assert!(retained.accounted());
        let rows = f.members[0].ledger.owed().unwrap();
        let own = rows
            .iter()
            .filter(|r| r.txid == Some(f.txid))
            .collect::<Vec<_>>();
        assert_eq!(own.len(), 1);
        assert!(own[0].event_id == event.0 && own[0].event_json == event.1);
        assert_eq!(f.history.lock().unwrap().events, history);
        assert!(capture.entries().is_empty());
        assert!(f.members[0].tally_proposer_queue_deadline().is_none());
    }
}

#[test]
fn tally_proposer_queue_member_repeated_approval_retains_raw_queue_before_return() {
    for musig in [false, true] {
        let mut f = released(musig);
        let review = f.members[0].review_motion(&f.wallet, &f.txid).unwrap();
        let old = f.members[0].ledger.exact_authorization(&f.txid).unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        f.members[0]
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        assert!(
            f.members[0].tally_proposer_queue_deadline().is_some(),
            "direct repeated approval queues raw outgoing work"
        );
        assert!(f.members[0]
            .ledger
            .owed()
            .unwrap()
            .iter()
            .all(|r| r.txid != Some(f.txid)));
        let e = execution(&mut f.members[0]);
        f.members[0].run_tally_proposer_queue(e, &TallyIntakeExecution::test_admission());
        assert!(f.members[0].poll_tally_storage_completion().unwrap());
        assert_eq!(
            old,
            f.members[0].ledger.exact_authorization(&f.txid).unwrap()
        );
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_proposer_queue_member_raw_refusal_is_settled_without_private_or_public_effects() {
    for musig in [false, true] {
        let mut f = released(musig);
        progress(&mut f);
        let member = &mut f.members[0];
        assert!(member.tally_proposer_queue_deadline().is_some());
        let auth = member.ledger.exact_authorization(&f.txid).unwrap();
        let barriers = member.ledger.barriers().count();
        let history = f.history.lock().unwrap().events.clone();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        member.refuse_tally_proposer_queue(LedgerError::StaleProposal);
        assert_eq!(
            member.poll_tally_storage_completion(),
            Err(SpendError::Store(LedgerError::StaleProposal))
        );
        assert!(member.tally_receive_drained());
        assert!(member.tally_storage_completion_ready().is_none());
        assert!(member.poll_tally_storage_completion().unwrap());
        assert_eq!(member.ledger.barriers().count(), barriers);
        assert_eq!(member.ledger.exact_authorization(&f.txid).unwrap(), auth);
        assert!(member
            .ledger
            .owed()
            .unwrap()
            .iter()
            .all(|r| r.txid != Some(f.txid)));
        assert_eq!(f.history.lock().unwrap().events, history);
        assert!(capture.entries().is_empty());
    }
}
