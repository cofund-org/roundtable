//! Inherited checkpoint bits use retained negative-state completion.
use super::*;
use crate::{
    store::orderings::{journal_worker, LedgerError},
    table::tally_supply::{Error, MaintenanceRequest, Step},
};
use std::{
    task::Poll,
    time::{Duration, Instant},
};
fn evidence(f: &mut NoticeFixture) -> MaintenanceRequest {
    let scope = (f.policy.id().unwrap(), f.policy.roster[1].0);
    let slot = f.ledger.tally_checkpoint_slot(scope).unwrap();
    let mut cp = slot.latest().unwrap().unwrap().checkpoint().unwrap();
    cp.previous = cp.digest().unwrap();
    cp.sequence += 1;
    cp.timestamp += 1;
    let id = f.offer.header.id().unwrap();
    cp.windows
        .iter_mut()
        .find(|w| w.header == id)
        .unwrap()
        .unavailable = 1;
    cp.context = [43; 32];
    cp.plan = [44; 32];
    cp.delta = vec![crate::motion::tally_checkpoint::Delta {
        header: id,
        mask: 1,
    }];
    let original = original(&f.policy, &cp, &f.rig.owners[1]);
    f.ledger.observe_tally_checkpoint(&original).unwrap();
    let before = f.ledger.nonce_windows().unwrap();
    let work = match f
        .owner
        .prepare_reconciliation(&mut f.ledger, &f.marker, &f.policy, 1)
        .unwrap()
    {
        Step::Maintenance(work) => work,
        Step::Ready(_) => panic!("proof must yield to storage completion"),
    };
    assert_eq!(
        f.ledger.nonce_windows().unwrap(),
        before,
        "planning records no bits"
    );
    work
}
#[test]
fn tally_reconciliation_async_requires_original_revision_and_live_admission() {
    for change in ["sql", "closed", "reopen", "foreign"] {
        let mut f = NoticeFixture::new();
        let mut other = NoticeFixture::new();
        let work = evidence(&mut f);
        match change {
            "sql"=>f.ledger.connection().execute_batch("CREATE TEMP TABLE reconciliation_test(x); INSERT INTO reconciliation_test VALUES(1)").unwrap(),
            "closed"=>f.owner.close(),"reopen"=>f.reopen(),_=>{},
        }
        let ledger = if change == "foreign" {
            &mut other.ledger
        } else {
            &mut f.ledger
        };
        let before = ledger.nonce_windows().unwrap();
        let result = work.dispatch(
            ledger,
            &f.marker,
            journal_worker::Reservation::new().unwrap(),
        );
        assert!(matches!(
            result,
            Err(Error::Closed
                | Error::Storage(LedgerError::ContextMismatch | LedgerError::StaleProposal))
        ));
        assert_eq!(ledger.nonce_windows().unwrap(), before);
    }
}
#[test]
fn tally_reconciliation_async_close_finishes_negative_evidence_without_claims_or_retiring_supply() {
    let mut f = NoticeFixture::new();
    let work = evidence(&mut f);
    let id = f.offer.header.id().unwrap();
    let allocation = f.ledger.tally_supply().unwrap().windows[&id].allocation;
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = work.dispatch(&mut f.ledger, &f.marker, lane).unwrap();
    // After admission even total marker unavailability owes the journal duty.
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(flight.poll(&mut f.ledger, None).is_pending());
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    f.owner.close();
    assert!(!flight.ready());
    assert_eq!(f.ledger.ensure_usable(), Err(LedgerError::Pending));
    release.send(()).unwrap();
    loop {
        match flight.poll(&mut f.ledger, None) {
            Poll::Ready(result) => {
                assert_eq!(result, Ok(()));
                break;
            }
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    let w = f.ledger.nonce_windows().unwrap().windows[&allocation].clone();
    assert_eq!(w.skipped, 1);
    assert!(w.claims.is_empty());
    assert!(w.retired.is_none());
    assert!(!f.ledger.tally_supply().unwrap().windows[&id].retired);
    f.reopen();
    assert_eq!(f.ledger.nonce_windows().unwrap().windows[&allocation], w);
    // The old host is now behind; it cannot silently regain permission.
    assert!(crate::table::nonce_windows::reconcile(
        &mut f.ledger,
        &f.marker,
        allocation,
        &crate::store::tally_supply::scope(&f.offer.header)
    )
    .is_err());
    assert!(f.ledger.nonce_windows().unwrap().windows[&allocation]
        .retired
        .is_some());
}
