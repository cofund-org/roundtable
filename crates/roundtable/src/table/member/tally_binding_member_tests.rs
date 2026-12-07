use super::*;
use crate::store::orderings::journal_worker;
use crate::table::member::TallyRetirementStatus;
use std::sync::atomic::AtomicBool;

fn prepared(lane: journal_worker::Reservation, armed: &AtomicBool) -> (ApprovalFixture, [u8; 32]) {
    let (mut f, id, _) = preparation_tests::prepared(Some(lane));
    assert!(f.members[1].tally_test_preparation_pending());
    drain_storage(&mut f.members[1]).unwrap();
    // Reconciliation is complete; the same lane's next append is Bound.
    armed.store(true, Ordering::Release);
    for _ in 0..20 {
        if f.members[1].tally_test_binding_pending() {
            return (f, id);
        }
        drain_storage(&mut f.members[1]).unwrap();
        f.now += 1;
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, Ordering::Relaxed);
        sample(&mut f.members[1], 150);
        f.members[1].ledger.musig2_chain_checked(f.txid, true);
        f.members[1].drive_once(&f.wallet, &At, f.now).unwrap();
        run_receive(&mut f.members[1], &f.wallet).unwrap();
    }
    panic!("did not retain the Bound write");
}
fn bound_only(ledger: &Ledger, id: [u8; 32]) {
    let state = ledger.fixed_act(id).unwrap().tally.unwrap();
    assert!(state.confirmed.is_none());
    assert_eq!(state.entered, 0);
    assert!(state.saved.is_empty());
    let windows = ledger.nonce_windows().unwrap();
    for binding in state.bindings {
        assert_eq!(windows.windows[&binding.allocation].used(), 0);
        assert!(windows.windows[&binding.allocation].claims.is_empty());
    }
}

#[test]
fn tally_binding_member_retirement_finishes_bound_without_claim_or_scalar() {
    let armed = Arc::new(AtomicBool::new(false));
    let (lane, observed, release) = journal_worker::Reservation::gated_when(armed.clone());
    let (mut f, id) = prepared(lane, &armed);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    assert_eq!(f.members[1].tally_storage_completion_ready(), Some(false));
    let sent = f.history.lock().unwrap().events.clone();
    let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), TallyRetirementStatus::Pending);
    assert!(matches!(
        Ledger::open(&f.layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    assert_eq!(
        drain_retirement(&mut retired),
        TallyRetirementStatus::Released
    );
    let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    bound_only(&reopened, id);
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_binding_member_chain_loss_adopts_record_without_creating_claims() {
    let armed = Arc::new(AtomicBool::new(false));
    let (lane, observed, release) = journal_worker::Reservation::gated_when(armed.clone());
    let (mut f, id) = prepared(lane, &armed);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    f.members[1].clear_tally_chain();
    release.send(()).unwrap();
    assert!(matches!(
        drain_storage(&mut f.members[1]),
        Err(SpendError::StaleChain)
    ));
    bound_only(&f.members[1].ledger, id);
    assert!(!f.members[1].tally_test_reservation_pending());
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_binding_member_healthy_completion_schedules_claims_on_later_turn() {
    let armed = Arc::new(AtomicBool::new(false));
    let (lane, observed, release) = journal_worker::Reservation::gated_when(armed.clone());
    let (mut f, id) = prepared(lane, &armed);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while f.members[1].tally_storage_completion_ready() == Some(false) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    // Exercise the outer driver too: adoption must yield while the next stage
    // holds its pinned revision, before inbox/proposal mutations can run.
    assert!(
        f.members[1]
            .drive_once(&f.wallet, &At, f.now)
            .unwrap()
            .cooperative_yield
    );
    bound_only(&f.members[1].ledger, id);
    assert!(f.members[1].tally_test_reservation_pending());
    assert!(capture.entries().is_empty());
    // Even a healthy completed write did not consume a nonce in its adoption
    // turn. Closing now must prevent the newly scheduled claim from doing so.
    let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(
        drain_retirement(&mut retired),
        TallyRetirementStatus::Released
    );
    let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    bound_only(&reopened, id);
}
