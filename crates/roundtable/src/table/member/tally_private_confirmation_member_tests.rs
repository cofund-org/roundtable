use super::*;
use crate::store::orderings::journal_worker;
use crate::table::member::TallyRetirementStatus;

fn prepared(private_record: bool) -> (ApprovalFixture, [u8; 32], std::sync::mpsc::SyncSender<()>) {
    let mut f = approval_fixture();
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    if private_record {
        f.members[1].tally_test_next_private_confirmation_lane(lane);
    } else {
        f.members[1].tally_test_next_confirmation_lane(lane);
    }
    // Setup watchdog only: original exchange/chain deadlines are never extended.
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if f.members[1].poll_tally_storage_completion().unwrap() {
            advance(&mut f);
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        f.members[1].tally_test_private_confirmation_pending(),
        private_record
    );
    assert!(!f.members[1].tally_test_private_ready());
    (f, id, release)
}
fn advance(f: &mut ApprovalFixture) {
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
    run_peer(&mut f.members[1]);
}
fn confirmed_only(ledger: &Ledger, id: [u8; 32]) {
    let act = ledger.fixed_act(id).unwrap();
    assert!(act.result.is_none());
    let state = act.tally.unwrap();
    assert!(state.confirmed.is_some());
    assert_eq!(state.entered, 0);
    assert!(state.saved.is_empty());
}

#[test]
fn tally_private_confirmation_member_retirement_finishes_record_without_private_permission() {
    let (mut f, id, release) = prepared(true);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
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
    assert!(!retired.has_public_result());
    let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    confirmed_only(&reopened, id);
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_private_confirmation_member_disconnect_cannot_restore_original_signer() {
    let (mut f, id, release) = prepared(true);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let sent = f.history.lock().unwrap().events.clone();
    f.members[1].set_transport_authority(Authority::adopted());
    for _ in 0..10 {
        assert!(!f.members[1].poll_tally_storage_completion().unwrap());
        assert!(
            f.members[1]
                .drive_once_until(
                    &f.wallet,
                    &At,
                    f.now,
                    crate::elapsed::Deadline::expired()
                )
                .unwrap()
                .cooperative_yield
        );
    }
    release.send(()).unwrap();
    drain_storage(&mut f.members[1]).unwrap();
    confirmed_only(&f.members[1].ledger, id);
    assert!(!f.members[1].tally_test_private_ready());
    assert!(!f.members[1].tally_test_signing_pending());
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_private_confirmation_member_adoption_does_not_enter_private_signing() {
    let (mut f, id, release) = prepared(true);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    release.send(()).unwrap();
    drain_storage(&mut f.members[1]).unwrap();
    confirmed_only(&f.members[1].ledger, id);
    assert!(f.members[1].tally_test_private_ready());
    assert!(!f.members[1].tally_test_private_confirmation_pending());
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_private_confirmation_member_pool_pressure_preserves_original_exchange_and_reserved_vector()
{
    let (mut f, id, release) = prepared(false);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    release.send(()).unwrap();
    drain_storage(&mut f.members[1]).unwrap();
    let original = f.members[1].tally_test_confirmable_attempt().unwrap();
    // Other fixture members may retain a supply worker. Fill the available
    // capacity rather than assuming every worker belongs to this test.
    let mut lanes = Vec::new();
    loop {
        match journal_worker::Reservation::new() {
            Ok(lane) => lanes.push(lane),
            Err(LedgerError::Capacity) => break,
            Err(e) => panic!("unexpected worker admission error: {e:?}"),
        }
    }
    assert!(
        !lanes.is_empty(),
        "test must own capacity to release afterward"
    );
    let sent = f.history.lock().unwrap().events.clone();
    for _ in 0..4 {
        assert!(matches!(
            journal_worker::Reservation::new(),
            Err(LedgerError::Capacity)
        ));
        advance(&mut f);
        assert!(matches!(
            journal_worker::Reservation::new(),
            Err(LedgerError::Capacity)
        ));
        assert_eq!(
            f.members[1].tally_test_confirmable_attempt(),
            Some(original)
        );
        assert!(!f.members[1].tally_test_private_confirmation_pending());
        assert!(!f.members[1].tally_test_private_ready());
        let state = f.members[1].ledger.fixed_act(id).unwrap().tally.unwrap();
        assert!(state.confirmed.is_none());
        assert_eq!(state.entered, 0);
    }
    assert_eq!(f.history.lock().unwrap().events, sent);
    drop(lanes);
    let until = Instant::now() + Duration::from_secs(2);
    while !f.members[1].tally_test_private_confirmation_pending() {
        advance(&mut f);
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    drain_storage(&mut f.members[1]).unwrap();
    let state = f.members[1].ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!((state.runtime, state.attempt), original);
    confirmed_only(&f.members[1].ledger, id);
    assert!(f.members[1].tally_test_private_ready());
    assert!(capture.entries().is_empty());
}
