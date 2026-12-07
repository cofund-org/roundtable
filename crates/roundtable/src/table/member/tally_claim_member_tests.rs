use super::*;
use crate::store::orderings::journal_worker;
use crate::table::member::TallyRetirementStatus;
use std::sync::atomic::AtomicBool;

fn prepared(lane: Option<journal_worker::Reservation>) -> (ApprovalFixture, [u8; 32]) {
    prepared_from(approval_fixture(), lane)
}
pub(super) fn prepared_from(
    mut f: ApprovalFixture,
    lane: Option<journal_worker::Reservation>,
) -> (ApprovalFixture, [u8; 32]) {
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
    if let Some(lane) = lane {
        f.members[1].tally_test_next_vector_lane(lane);
    }
    for _ in 0..100 {
        let until = Instant::now() + Duration::from_secs(3);
        while f.members[1].tally_test_binding_pending() {
            assert!(!f.members[1].poll_tally_storage_completion().unwrap());
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
        if f.members[1].tally_test_reservation_pending() {
            return (f, id);
        }
        drain_storage(&mut f.members[1]).unwrap();
        if f.members[1].tally_test_reservation_pending() {
            return (f, id);
        }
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
    panic!("did not retain a reservation");
}
// A pending Member deliberately refuses public chain-acquisition APIs. Inject
// an independently acquired observation to exercise the stricter continuation
// gate even if its current view changes while the original candidate survives.
fn replace_sample(member: &mut Member, height: u32) {
    let heights = member
        .ledger
        .tally_supply()
        .unwrap()
        .windows
        .values()
        .map(|w| w.decoded().unwrap().header.created_height)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let view = View::acquire(
        &mut ChainReader(height),
        &crate::Network::Regtest.negotiation_chain(),
        &heights,
        crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
    )
    .unwrap();
    member.tally.as_mut().unwrap().view = Some(view);
}
fn assert_claims(ledger: &Ledger, id: [u8; 32], claimed: bool) {
    let act = ledger.fixed_act(id).unwrap();
    let state = act.tally.unwrap();
    assert_eq!(state.entered, 0);
    assert!(state.saved.is_empty());
    let windows = ledger.nonce_windows().unwrap();
    for binding in state.bindings {
        let window = &windows.windows[&binding.allocation];
        if claimed {
            assert!(window.claimed_by(crate::store::nonce_windows::Claim {
                mask: binding.mask,
                owner: act.plan.manifest,
                transcript: id
            }));
        } else {
            assert!(window.claims.is_empty());
        }
    }
}
#[test]
fn tally_claim_member_retirement_before_consume_keeps_bound_vector_without_claims() {
    let (mut f, id) = prepared(None);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    assert_claims(&f.members[1].ledger, id, false);
    let sent = f.history.lock().unwrap().events.clone();
    let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(
        drain_retirement(&mut retired),
        TallyRetirementStatus::Released
    );
    let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    assert_claims(&reopened, id, false);
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_claim_member_retirement_after_consume_keeps_claim_without_publication_or_entry() {
    let armed = Arc::new(AtomicBool::new(false));
    let (lane, observed, release) = journal_worker::Reservation::gated_when(armed.clone());
    let (mut f, id) = prepared(Some(lane));
    assert_claims(&f.members[1].ledger, id, false);
    armed.store(true, Ordering::Release);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(!f.members[1].poll_tally_storage_completion().unwrap());
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    let sent = f.history.lock().unwrap().events.clone();
    assert!(f.members[1].storage_pending());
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
    assert_claims(&reopened, id, true);
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_claim_member_chain_loss_before_consume_cannot_use_retained_old_view() {
    let (mut f, id) = prepared(None);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    f.members[1].clear_tally_chain();
    assert!(matches!(
        drain_storage(&mut f.members[1]),
        Err(SpendError::StaleChain)
    ));
    assert_claims(&f.members[1].ledger, id, false);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_claim_member_new_expired_view_before_consume_overrides_old_eligible_height() {
    let (mut f, id) = prepared(None);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let first = f.members[1]
        .ledger
        .fixed_act(id)
        .unwrap()
        .tally
        .unwrap()
        .bindings[0]
        .header;
    let expiry = f.members[1].ledger.tally_supply().unwrap().windows[&first]
        .decoded()
        .unwrap()
        .header
        .expires_height;
    replace_sample(&mut f.members[1], expiry);
    assert!(matches!(
        drain_storage(&mut f.members[1]),
        Err(SpendError::StaleChain)
    ));
    assert_claims(&f.members[1].ledger, id, false);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_claim_member_fresh_sample_cannot_renew_the_original_reservation_view() {
    let (mut f, id) = prepared(None);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    std::thread::sleep(Duration::from_millis(3100));
    replace_sample(&mut f.members[1], 150);
    assert!(matches!(
        drain_storage(&mut f.members[1]),
        Err(SpendError::StaleChain)
    ));
    assert_claims(&f.members[1].ledger, id, false);
    assert!(capture.entries().is_empty());
}
