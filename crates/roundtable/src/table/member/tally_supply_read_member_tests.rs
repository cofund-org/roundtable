use super::*;
use crate::{
    store::orderings::nonce_domain_read::Reader as DomainReader,
    table::member::TallyRetirementStatus,
};
use std::sync::atomic::AtomicBool;

struct Valid(Arc<AtomicBool>);
impl tally_chain::Validity for Valid {
    fn is_current(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}
struct Guarded {
    reader: ChainReader,
    valid: Arc<AtomicBool>,
}
impl Reader for Guarded {
    fn network(&self) -> crate::Network {
        self.reader.network()
    }
    fn validity(&self) -> Option<Arc<dyn tally_chain::Validity>> {
        Some(Arc::new(Valid(self.valid.clone())))
    }
    fn tip(&mut self) -> Result<Tip, tally_chain::Error> {
        self.reader.tip()
    }
    fn block_hash(&mut self, h: u32) -> Result<bitcoin::BlockHash, tally_chain::Error> {
        self.reader.block_hash(h)
    }
}
struct SupplyFixture {
    members: Vec<Member>,
    layouts: Vec<StoreLayout>,
    wallet: Wallet,
    history: Arc<Mutex<History>>,
    valid: Arc<AtomicBool>,
}
impl SupplyFixture {
    fn new(musig: bool) -> Self {
        let (mut members, layouts, wallet, _) = setup_mode(musig);
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        Self {
            members,
            layouts,
            wallet,
            history,
            valid: Arc::new(AtomicBool::new(true)),
        }
    }
    fn sample(&mut self) {
        self.sample_at(150);
    }
    fn sample_at(&mut self, height: u32) {
        let member = &mut self.members[1];
        let heights = member.tally_chain_heights().unwrap().unwrap();
        let view = View::acquire(
            &mut Guarded {
                reader: ChainReader(height),
                valid: self.valid.clone(),
            },
            &crate::Network::Regtest.negotiation_chain(),
            &heights,
            crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        member.observe_tally_chain(view).unwrap();
    }
    fn scope(&self) -> crate::store::nonce_domain::Scope {
        crate::store::nonce_domain::Scope::from_policy(
            &self.members[1].ledger.tally_policy().unwrap().unwrap(),
            1,
        )
        .unwrap()
    }
}
fn held(musig: bool, stage: u8) -> (SupplyFixture, std::sync::mpsc::SyncSender<()>) {
    held_with_lane(musig, stage, None)
}
fn held_with_lane(
    musig: bool,
    stage: u8,
    lane: Option<crate::store::orderings::journal_worker::Reservation>,
) -> (SupplyFixture, std::sync::mpsc::SyncSender<()>) {
    let mut f = SupplyFixture::new(musig);
    if stage == 1 {
        let scope = f.scope();
        let m = &mut f.members[1];
        m.ledger
            .initialize_nonce_domain(&scope, &m.seal.secret, &mut OsEntropy)
            .unwrap();
    }
    if let Some(lane) = lane {
        f.members[1].tally_test_next_allocation_lane(lane);
    }
    let (reader, observed, release) = DomainReader::gated();
    f.members[1].tally_test_supply_reader(stage == 2, reader);
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        if f.members[1].poll_tally_storage_completion().unwrap() {
            f.sample();
            f.members[1].tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < end, "supply read stage {stage}");
        std::thread::sleep(Duration::from_millis(1));
    }
    (f, release)
}

#[test]
fn tally_supply_read_member_retirement_discards_absent_existing_and_allocated_reads_both_schemes() {
    for musig in [false, true] {
        for stage in 0..3 {
            let (mut f, release) = held(musig, stage);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let scope = f.scope();
            let reference = f.members[1].ledger.nonce_domain_reference(&scope).unwrap();
            let allocations = f.members[1].ledger.nonce_windows().unwrap();
            let supply = f.members[1].ledger.tally_supply().unwrap();
            let journal = std::fs::read(&f.layouts[1].log).unwrap();
            assert_eq!(reference.is_none(), stage == 0);
            assert_eq!(allocations.windows.len(), usize::from(stage == 2));
            assert!(supply.windows.is_empty());
            for _ in 0..5 {
                assert_eq!(f.members[1].tally_storage_completion_ready(), Some(false));
                assert!(!f.members[1].poll_tally_storage_completion().unwrap());
                assert!(
                    f.members[1]
                        .drive_once_until(
                            &f.wallet,
                            &At,
                            NOW,
                            crate::elapsed::Deadline::expired()
                        )
                        .unwrap()
                        .cooperative_yield
                );
            }
            let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
            assert_eq!(retired.poll(), TallyRetirementStatus::Pending);
            release.send(()).unwrap();
            assert_eq!(
                drain_retirement(&mut retired),
                TallyRetirementStatus::Released
            );
            let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
            assert_eq!(reopened.nonce_domain_reference(&scope).unwrap(), reference);
            assert_eq!(reopened.nonce_windows().unwrap(), allocations);
            assert_eq!(reopened.tally_supply().unwrap(), supply);
            assert_eq!(std::fs::read(&f.layouts[1].log).unwrap(), journal);
            assert!(f.history.lock().unwrap().events.is_empty());
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_supply_read_member_healthy_generation_keeps_original_height_and_domain_both_schemes() {
    for musig in [false, true] {
        for stage in 0..3 {
            let (mut f, release) = held(musig, stage);
            let scope = f.scope();
            let original = f.members[1].ledger.nonce_domain_reference(&scope).unwrap();
            release.send(()).unwrap();
            drain_storage(&mut f.members[1]).unwrap();
            assert!(
                f.members[1]
                    .ledger
                    .tally_supply()
                    .unwrap()
                    .windows
                    .is_empty(),
                "adoption cannot derive/generate"
            );
            let end = Instant::now() + Duration::from_secs(8);
            loop {
                sample(&mut f.members[1], 151);
                f.members[1].prime_test_supply(NOW + 1).unwrap();
                let supply = f.members[1].ledger.tally_supply().unwrap();
                if let Some(window) = supply.windows.values().next() {
                    assert_eq!(supply.windows.len(), 1);
                    assert!(window.activated.is_none());
                    assert_eq!(window.decoded().unwrap().header.created_height, 150);
                    break;
                }
                assert!(Instant::now() < end);
            }
            let reference = f.members[1]
                .ledger
                .nonce_domain_reference(&scope)
                .unwrap()
                .unwrap();
            if let Some(original) = original {
                assert_eq!(reference, original);
            }
            assert!(f.history.lock().unwrap().events.is_empty());
        }
    }
}

#[test]
fn tally_supply_read_member_fresh_view_cannot_replace_original_chain_authority_both_schemes() {
    for musig in [false, true] {
        for stage in [0, 2] {
            let (mut f, release) = held(musig, stage);
            let before = f.members[1].ledger.nonce_windows().unwrap();
            f.valid.store(false, Ordering::Release);
            release.send(()).unwrap();
            drain_storage(&mut f.members[1]).unwrap();
            sample(&mut f.members[1], 151);
            assert!(matches!(
                f.members[1].tally_prime_supply(NOW + 1, None),
                Err(SpendError::StaleChain)
            ));
            assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), before);
            assert!(f.members[1]
                .ledger
                .tally_supply()
                .unwrap()
                .windows
                .is_empty());
            assert!(f.history.lock().unwrap().events.is_empty());
        }
    }
}

#[test]
fn tally_supply_read_member_bad_reference_revision_or_custody_never_reinitializes_both_schemes() {
    for musig in [false, true] {
        for fault in 0..4 {
            let (mut f, release) = held(musig, 1);
            let scope = f.scope();
            let reference = f.members[1]
                .ledger
                .nonce_domain_reference(&scope)
                .unwrap()
                .unwrap();
            let path = f.layouts[1]
                .signing
                .join("objects")
                .join(crate::socket::event::lower_hex(&reference.digest));
            match fault {
                0 => std::fs::remove_file(path).unwrap(),
                1 => std::fs::write(path, vec![0; reference.length as usize]).unwrap(),
                2 => f.members[1]
                    .ledger
                    .connection()
                    .execute_batch("CREATE TABLE supply_read_probe (v INTEGER)")
                    .unwrap(),
                _ => {}
            }
            release.send(()).unwrap();
            if fault == 3 {
                drain_storage(&mut f.members[1]).unwrap();
                f.members[1].seal.secret =
                    bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
                assert!(f.members[1].tally_prime_supply(NOW, None).is_err());
            } else {
                assert!(drain_storage(&mut f.members[1]).is_err());
            }
            assert_eq!(
                f.members[1].ledger.nonce_domain_reference(&scope).unwrap(),
                Some(reference)
            );
            assert!(f.members[1]
                .ledger
                .nonce_windows()
                .unwrap()
                .windows
                .is_empty());
            assert!(f.members[1]
                .ledger
                .tally_supply()
                .unwrap()
                .windows
                .is_empty());
            assert!(f.history.lock().unwrap().events.is_empty());
        }
    }
}

#[test]
fn tally_supply_read_member_keeps_original_write_worker_under_pool_pressure_both_schemes() {
    use crate::store::orderings::journal_worker;
    for musig in [false, true] {
        let (lane, observed, release_write) = journal_worker::Reservation::gated_once();
        let (mut f, release_read) = held_with_lane(musig, 1, Some(lane));
        let others = (0..3)
            .map(|_| journal_worker::Reservation::new().unwrap())
            .collect::<Vec<_>>();
        assert!(matches!(
            journal_worker::Reservation::new(),
            Err(LedgerError::Capacity)
        ));
        release_read.send(()).unwrap();
        drain_storage(&mut f.members[1]).unwrap();
        f.members[1].tally_prime_supply(NOW, None).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if observed.try_recv().is_ok() {
                break;
            }
            assert!(!f.members[1].poll_tally_storage_completion().unwrap());
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
        release_write.send(()).unwrap();
        drain_storage(&mut f.members[1]).unwrap();
        assert_eq!(
            f.members[1].ledger.nonce_windows().unwrap().windows.len(),
            1
        );
        assert!(f.members[1]
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .is_empty());
        assert!(f.history.lock().unwrap().events.is_empty());
        drop(others);
    }
}

#[test]
fn tally_supply_read_member_read_capacity_does_not_renew_queued_creation() {
    let mut f = SupplyFixture::new(true);
    let readers = (0..4)
        .map(|_| DomainReader::new().unwrap())
        .collect::<Vec<_>>();
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if f.members[1].poll_tally_storage_completion().unwrap() {
            f.sample();
            f.members[1].tally_prime_supply(NOW, None).unwrap();
        }
        if f.members[1].tally_test_supply_waiting() {
            break;
        }
        assert!(Instant::now() < end);
    }
    let scope = f.scope();
    assert!(!f.members[1].ledger.has_nonce_domain(&scope).unwrap());
    f.valid.store(false, Ordering::Release);
    sample(&mut f.members[1], 151);
    assert!(matches!(
        f.members[1].tally_prime_supply(NOW + 1, None),
        Err(SpendError::StaleChain)
    ));
    assert!(!f.members[1].ledger.has_nonce_domain(&scope).unwrap());
    assert!(f.members[1]
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .is_empty());
    drop(readers);
}

#[test]
fn tally_supply_read_member_driver_resumes_before_unrelated_projections_both_schemes() {
    for musig in [false, true] {
        for stage in 0..3 {
            let (mut f, release) = held(musig, stage);
            release.send(()).unwrap();
            drain_storage(&mut f.members[1]).unwrap();
            let result = f.members[1].drive_once(&f.wallet, &At, NOW);
            assert!(
                result.is_ok(),
                "driver must consume the original observation before projections: {result:?}"
            );
            let turn = result.unwrap();
            assert!(
                f.members[1].tally_receive_deadline().is_none(),
                "driver must dispatch the original observation before projections"
            );
            assert!(
                turn.cooperative_yield,
                "driver must dispatch the original observation before projections"
            );
            assert!(
                f.members[1].storage_pending(),
                "driver must dispatch the original observation before projections"
            );
            assert_eq!(turn.arrivals, 0);
            assert_eq!(turn.published, 0);
            drain_storage(&mut f.members[1]).unwrap();
            assert!(f.history.lock().unwrap().events.is_empty());
            let supply = f.members[1].ledger.tally_supply().unwrap();
            assert_eq!(supply.windows.len(), usize::from(stage == 2));
            assert!(supply.windows.values().all(|w| w.activated.is_none()));
        }
    }
}

#[test]
fn tally_supply_read_member_changed_adopted_observation_cancels_without_renewal_both_schemes() {
    for musig in [false, true] {
        for stage in 0..3 {
            let (mut f, release) = held(musig, stage);
            release.send(()).unwrap();
            drain_storage(&mut f.members[1]).unwrap();
            let scope = f.scope();
            let reference = f.members[1].ledger.nonce_domain_reference(&scope).unwrap();
            let allocations = f.members[1].ledger.nonce_windows().unwrap();
            let journal = std::fs::read(&f.layouts[1].log).unwrap();
            f.members[1]
                .ledger
                .connection()
                .execute_batch("CREATE TABLE adopted_supply_probe (v INTEGER)")
                .unwrap();
            assert!(f.members[1].tally.as_ref().unwrap().supply_read_pending());
            let turn = f.members[1].drive_once(&f.wallet, &At, NOW).unwrap();
            assert!(turn.cooperative_yield);
            assert!(!f.members[1].tally.as_ref().unwrap().supply_read_pending());
            assert!(
                f.members[1].tally.as_ref().unwrap().view.is_some(),
                "cancel only the speculative refill, not the wallet context"
            );
            assert!(!f.members[1].storage_pending());
            assert_eq!(
                f.members[1].ledger.nonce_domain_reference(&scope).unwrap(),
                reference
            );
            assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), allocations);
            assert_eq!(std::fs::read(&f.layouts[1].log).unwrap(), journal);
            assert!(f.members[1]
                .ledger
                .tally_supply()
                .unwrap()
                .windows
                .is_empty());
            assert!(f.history.lock().unwrap().events.is_empty());
        }
    }
}

fn relays(f: &SupplyFixture, sockets_lost: bool, host_signal: bool) {
    let history = f.history.lock().unwrap();
    history.sockets_lost.store(sockets_lost, Ordering::Release);
    history.host_signal.store(host_signal, Ordering::Release);
}

/// The refill is gone and the wallet's Tally owner and chain view are not.
fn only_the_refill_ended(f: &SupplyFixture, owner: [u8; 32], case: &str) {
    let state = f.members[1].tally.as_ref().unwrap();
    assert!(!state.supply_local_pending(), "{case}");
    assert!(
        state.view.is_some(),
        "a lost refill is not the end of the wallet context ({case})"
    );
    assert_eq!(
        f.members[1].tally_test_supply_owner(),
        Some((owner, true, None)),
        "the wallet's Tally owner stays and the lost refill does not ({case})"
    );
}

/// Wait out any storage work in flight; the ledger refuses reads meanwhile.
fn storage_idle(f: &mut SupplyFixture) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f.members[1].poll_tally_storage_completion().unwrap() {
        assert!(Instant::now() < end, "storage never settled");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Drive supply turns until the same owner has begun another refill.
fn until_new_refill(
    f: &mut SupplyFixture,
    owner: [u8; 32],
    case: &str,
    mut each: impl FnMut(&Member),
) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        if f.members[1].poll_tally_storage_completion().unwrap() {
            each(&f.members[1]);
            f.sample();
            let _ = f.members[1].tally_prime_supply(NOW, None);
        }
        let (now_owner, _, exchange) = f.members[1].tally_test_supply_owner().unwrap();
        assert_eq!(now_owner, owner, "{case}");
        if exchange.is_some() {
            return;
        }
        assert!(Instant::now() < end, "no new refill ({case})");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Drive supply turns until the kept owner's new refill has generated a
/// window, and return that window's allocation. Shows the member was left able
/// to refill, not merely able to start.
fn until_window_generated(f: &mut SupplyFixture, owner: [u8; 32], case: &str) -> [u8; 16] {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        if f.members[1].poll_tally_storage_completion().unwrap() {
            if let Some(window) = f.members[1]
                .ledger
                .tally_supply()
                .unwrap()
                .windows
                .values()
                .next()
            {
                return window.allocation;
            }
            f.sample();
            let _ = f.members[1].tally_prime_supply(NOW, None);
        }
        let (now_owner, standing, _) = f.members[1].tally_test_supply_owner().unwrap();
        assert_eq!((now_owner, standing), (owner, true), "{case}");
        assert!(
            Instant::now() < end,
            "the new refill made no window ({case})"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A refill's relay exchange can end while the refill is doing local work: a
/// relay closes its socket, the host reports a network change, or the
/// exchange's deadline passes. That ends the refill and nothing else. The
/// wallet's owner and chain view stay, nothing is written for the lost refill,
/// it is never resumed, and a new one starts once the relays allow.
#[test]
fn tally_supply_read_member_lost_exchange_ends_only_the_refill_both_schemes() {
    for musig in [false, true] {
        for stage in 0..3 {
            for cause in ["sockets", "sockets during the read", "host", "deadline"] {
                let case = format!("musig={musig} stage={stage} cause={cause}");
                let (mut f, release) = held(musig, stage);
                if cause == "sockets during the read" {
                    relays(&f, true, false);
                }
                release.send(()).unwrap();
                drain_storage(&mut f.members[1]).unwrap();
                let scope = f.scope();
                let reference = f.members[1].ledger.nonce_domain_reference(&scope).unwrap();
                let allocations = f.members[1].ledger.nonce_windows().unwrap();
                let journal = std::fs::read(&f.layouts[1].log).unwrap();
                assert!(f.members[1].tally.as_ref().unwrap().supply_read_pending());
                let (owner, _, exchange) = f.members[1].tally_test_supply_owner().unwrap();
                assert!(exchange.is_some());
                match cause {
                    "sockets" => relays(&f, true, false),
                    "host" => relays(&f, false, true),
                    "deadline" => f.members[1].tally_test_expire_supply_exchange(),
                    _ => {}
                }

                f.members[1].drive_once(&f.wallet, &At, NOW).unwrap();
                only_the_refill_ended(&f, owner, &case);
                assert!(!f.members[1].storage_pending(), "{case}");
                // Nothing was written, generated or activated for it.
                assert_eq!(
                    f.members[1].ledger.nonce_domain_reference(&scope).unwrap(),
                    reference,
                    "{case}"
                );
                assert_eq!(
                    f.members[1].ledger.nonce_windows().unwrap(),
                    allocations,
                    "{case}"
                );
                assert_eq!(std::fs::read(&f.layouts[1].log).unwrap(), journal, "{case}");
                assert!(f.members[1]
                    .ledger
                    .tally_supply()
                    .unwrap()
                    .windows
                    .is_empty());
                // One case per scheme is enough here: each waits out the
                // five-second pause that follows a refill that cannot begin.
                if cause == "sockets" && stage == 1 {
                    // With the relays still away the next turns cannot begin a
                    // refill, and that too costs only the refill.
                    for _ in 0..3 {
                        f.sample();
                        let _ = f.members[1].tally_prime_supply(NOW, None);
                        storage_idle(&mut f);
                        only_the_refill_ended(&f, owner, &case);
                    }
                }

                relays(&f, false, false);
                until_new_refill(&mut f, owner, &case, |_| {});
                until_window_generated(&mut f, owner, &case);
            }
        }
    }
}

/// The same loss after the refill has durably allocated a window and before it
/// has generated it. The allocation is never generated: the ordinary turn
/// retires it before the same owner may begin another refill.
#[test]
fn tally_allocated_supply_relay_loss_retires_the_allocation_before_a_new_refill_both_schemes() {
    for musig in [false, true] {
        let case = format!("musig={musig}");
        let mut f = allocated_before_generation(musig);
        let allocations = f.members[1].ledger.nonce_windows().unwrap();
        let allocation = *allocations.windows.keys().next().unwrap();
        let (owner, _, exchange) = f.members[1].tally_test_supply_owner().unwrap();
        assert!(exchange.is_some());
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();

        relays(&f, true, false);
        f.sample();
        f.members[1].drive_once(&f.wallet, &At, NOW).unwrap();
        only_the_refill_ended(&f, owner, &case);
        assert!(!f.members[1].storage_pending(), "{case}");
        assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), allocations);
        assert!(f.members[1]
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .is_empty());

        relays(&f, false, false);
        until_new_refill(&mut f, owner, &case, |member| {
            assert!(
                member
                    .ledger
                    .tally_supply()
                    .unwrap()
                    .windows
                    .values()
                    .all(|window| window.allocation != allocation),
                "the lost refill's allocation is never generated"
            );
        });
        storage_idle(&mut f);
        assert!(
            !f.members[1]
                .ledger
                .nonce_windows()
                .unwrap()
                .windows
                .contains_key(&allocation),
            "the lost allocation is retired before another refill begins"
        );
        assert_ne!(until_window_generated(&mut f, owner, &case), allocation);
        assert!(capture.entries().is_empty());
    }
}

/// Only the refill's own exchange ending is treated that way. If the wallet's
/// Tally owner has ended too, or the refill failed for a reason that is not
/// its exchange, all live Tally work is dropped as before.
#[test]
fn tally_supply_read_member_other_failures_still_drop_all_live_work_both_schemes() {
    for musig in [false, true] {
        for cause in ["owner ended as well", "wrong key with a live exchange"] {
            let (mut f, release) = held(musig, 1);
            release.send(()).unwrap();
            drain_storage(&mut f.members[1]).unwrap();
            assert!(f.members[1].tally.as_ref().unwrap().supply_read_pending());
            if cause == "owner ended as well" {
                relays(&f, true, false);
                f.members[1].tally_test_revoke_supply_owner();
            } else {
                f.members[1].seal.secret =
                    bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
            }
            assert!(
                f.members[1].tally_prime_supply(NOW, None).is_err(),
                "{cause}"
            );
            let state = f.members[1].tally.as_ref().unwrap();
            assert!(state.view.is_none(), "{cause}");
            assert_eq!(f.members[1].tally_test_supply_owner(), None, "{cause}");
            assert!(f.members[1]
                .ledger
                .tally_supply()
                .unwrap()
                .windows
                .is_empty());
        }
    }
}

/// Drive supply turns until this many publishes in a row have been refused.
fn until_refusals(f: &mut SupplyFixture, count: u32, case: &str) {
    let end = Instant::now() + Duration::from_secs(20);
    while f.members[1].tally_test_supply_refusals().0 < count {
        if f.members[1].poll_tally_storage_completion().unwrap() {
            f.sample();
            let _ = f.members[1].tally_prime_supply(NOW, None);
        }
        assert!(Instant::now() < end, "refusal {count} never came ({case})");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A relay can turn a supply publish away. On Mutinynet relay.damus.io
/// answered every one with "banned: too many rate-limit violations, try again
/// later" while each member retried within seconds, keeping itself banned.
/// After a refusal the member waits 30 seconds before its next publish,
/// doubling each time; neither more turns nor a new block cut the wait short,
/// and a publish that every relay accepts clears it.
#[test]
fn tally_supply_waits_after_a_relay_refuses_its_publish_both_schemes() {
    for musig in [false, true] {
        let case = format!("musig={musig}");
        let mut f = SupplyFixture::new(musig);
        f.history.lock().unwrap().refusal =
            Some("banned: too many rate-limit violations, try again later".into());
        until_refusals(&mut f, 1, &case);
        let (_, wait) = f.members[1].tally_test_supply_refusals();
        let wait = wait.expect("a refusal sets a wait");
        assert!(
            wait > Duration::from_secs(25) && wait <= Duration::from_secs(30),
            "{case}: first wait {wait:?}"
        );

        // While it waits, neither more turns nor new blocks begin a publish.
        let published = f.history.lock().unwrap().publications;
        for height in 151..181 {
            storage_idle(&mut f);
            f.sample_at(height);
            let _ = f.members[1].tally_prime_supply(NOW, None);
            let exchange = f.members[1].tally_test_supply_owner().and_then(|o| o.2);
            assert!(exchange.is_none(), "{case}: no supply exchange while waiting");
        }
        storage_idle(&mut f);
        assert_eq!(
            f.history.lock().unwrap().publications,
            published,
            "{case}: nothing was published while waiting"
        );
        assert_eq!(f.members[1].tally_test_supply_refusals().0, 1, "{case}");

        // Once the wait has run out the next publish goes out; another refusal
        // doubles the wait.
        f.members[1].tally_test_end_supply_wait();
        until_refusals(&mut f, 2, &case);
        assert!(
            f.history.lock().unwrap().publications > published,
            "{case}: the next publish went out after the wait"
        );
        let wait = f.members[1].tally_test_supply_refusals().1.unwrap();
        assert!(
            wait > Duration::from_secs(55) && wait <= Duration::from_secs(60),
            "{case}: second wait {wait:?}"
        );

        // When the relays accept again, the next publish activates supply and
        // clears the count and the wait.
        f.history.lock().unwrap().refusal = None;
        f.members[1].tally_test_end_supply_wait();
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            if f.members[1].poll_tally_storage_completion().unwrap() {
                if f.members[1]
                    .ledger
                    .tally_supply()
                    .unwrap()
                    .windows
                    .values()
                    .any(|w| w.activated.is_some())
                {
                    break;
                }
                f.sample();
                let _ = f.members[1].tally_prime_supply(NOW, None);
            }
            assert!(Instant::now() < end, "{case}: supply never activated");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(f.members[1].tally_test_supply_refusals(), (0, None), "{case}");
    }
}

#[path = "tally_orphan_member_tests.rs"]
mod orphan;

fn allocated_before_generation(musig: bool) -> SupplyFixture {
    let (mut f, release) = held(musig, 1);
    release.send(()).unwrap();
    drain_storage(&mut f.members[1]).unwrap();
    // Consume the verified domain observation and complete exactly one durable
    // allocation. Its original creation facts must survive the next live turn.
    f.members[1].tally_prime_supply(NOW, None).unwrap();
    drain_storage(&mut f.members[1]).unwrap();
    assert_eq!(
        f.members[1].ledger.nonce_windows().unwrap().windows.len(),
        1
    );
    assert!(f.members[1]
        .ledger
        .tally_supply()
        .unwrap()
        .windows
        .is_empty());
    assert!(!f.members[1].tally.as_ref().unwrap().supply_read_pending());
    f
}

#[test]
fn tally_allocated_supply_driver_resumes_before_new_receive_both_schemes() {
    for musig in [false, true] {
        let mut f = allocated_before_generation(musig);
        let allocations = f.members[1].ledger.nonce_windows().unwrap();
        let allocation = *allocations.windows.keys().next().unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        // A later current sample cannot replace the original height captured by
        // this allocation. There is no approval and no private signing entry.
        sample(&mut f.members[1], 151);
        let turn = f.members[1].drive_once(&f.wallet, &At, NOW).unwrap();
        assert!(
            f.members[1].tally_receive_deadline().is_none(),
            "saved allocation must dispatch its original domain read before a relay/inbox turn"
        );
        assert!(turn.cooperative_yield);
        assert!(f.members[1].storage_pending());
        drain_storage(&mut f.members[1]).unwrap();
        assert!(f.members[1]
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .is_empty());
        let turn = f.members[1].drive_once(&f.wallet, &At, NOW).unwrap();
        assert!(turn.cooperative_yield);
        drain_storage(&mut f.members[1]).unwrap();
        let supply = f.members[1].ledger.tally_supply().unwrap();
        assert_eq!(supply.windows.len(), 1);
        let window = supply.windows.values().next().unwrap();
        assert_eq!(window.allocation, allocation);
        assert_eq!(window.decoded().unwrap().header.created_height, 150);
        assert!(window.activated.is_none());
        assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), allocations);
        assert!(f.history.lock().unwrap().events.is_empty());
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_allocated_supply_driver_cannot_renew_lost_original_authority_both_schemes() {
    for musig in [false, true] {
        let mut f = allocated_before_generation(musig);
        let allocations = f.members[1].ledger.nonce_windows().unwrap();
        let journal = std::fs::read(&f.layouts[1].log).unwrap();
        f.valid.store(false, Ordering::Release);
        sample(&mut f.members[1], 151);
        // Drive the original read then attempted generation. Receipt adoption
        // alone cannot generate, and a fresh current view grants no renewal.
        for _ in 0..2 {
            let turn = f.members[1].drive_once(&f.wallet, &At, NOW).unwrap();
            assert!(f.members[1].tally_receive_deadline().is_none());
            assert!(turn.cooperative_yield);
            drain_storage(&mut f.members[1]).unwrap();
        }
        assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), allocations);
        assert_eq!(std::fs::read(&f.layouts[1].log).unwrap(), journal);
        assert!(f.members[1]
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .is_empty());
        assert!(f.history.lock().unwrap().events.is_empty());
    }
}

#[test]
fn tally_allocation_ready_slice_stops_at_each_journal_barrier_both_schemes() {
    for musig in [false, true] {
        let (lane, observed, journal_release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        let (mut f, read_release) = held_with_lane(musig, 1, Some(lane));
        read_release.send(()).unwrap();
        drain_storage(&mut f.members[1]).unwrap();
        f.members[1].tally_prime_supply(NOW, None).unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(!f.members[1].poll_tally_storage_completion().unwrap());
        assert!(
            observed.recv_timeout(Duration::from_secs(1)).is_ok(),
            "one ready allocation slice should reach the first actual journal wait"
        );
        let before = std::fs::read(&f.layouts[1].log).unwrap();
        for _ in 0..5 {
            assert_eq!(f.members[1].tally_storage_completion_ready(), Some(false));
            assert!(!f.members[1].poll_tally_storage_completion().unwrap());
            assert_eq!(std::fs::read(&f.layouts[1].log).unwrap(), before);
        }
        journal_release.send(()).unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        while f.members[1].tally_storage_completion_ready() != Some(true) {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!f.members[1].poll_tally_storage_completion().unwrap());
        assert!(
            observed.recv_timeout(Duration::from_secs(1)).is_ok(),
            "ready marker steps should reach the second journal wait without controller sleeps"
        );
        assert_eq!(f.members[1].tally_storage_completion_ready(), Some(false));
        journal_release.send(()).unwrap();
        drain_storage(&mut f.members[1]).unwrap();
        assert_eq!(
            f.members[1].ledger.nonce_windows().unwrap().windows.len(),
            1
        );
        assert!(
            f.members[1]
                .ledger
                .tally_supply()
                .unwrap()
                .windows
                .is_empty(),
            "storage completion cannot derive an offer"
        );
        assert!(!f.members[1].tally.as_ref().unwrap().supply_read_pending());
        assert!(f.history.lock().unwrap().events.is_empty());
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_allocation_ready_slice_refuses_changed_revision_before_next_marker_both_schemes() {
    for musig in [false, true] {
        let (lane, observed, journal_release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        let (mut f, read_release) = held_with_lane(musig, 1, Some(lane));
        read_release.send(()).unwrap();
        drain_storage(&mut f.members[1]).unwrap();
        f.members[1].tally_prime_supply(NOW, None).unwrap();
        assert!(!f.members[1].poll_tally_storage_completion().unwrap());
        assert!(
            observed.recv_timeout(Duration::from_secs(1)).is_ok(),
            "ready allocation must reach its journal wait in one bounded slice"
        );
        f.members[1].ledger.connection().execute_batch(
            "CREATE TEMP TABLE allocation_revision_control(value); INSERT INTO allocation_revision_control VALUES(1);"
        ).unwrap();
        journal_release.send(()).unwrap();
        assert_eq!(
            drain_storage(&mut f.members[1]),
            Err(SpendError::Store(LedgerError::ReopenRequired))
        );
        assert!(f.history.lock().unwrap().events.is_empty());
        assert_eq!(
            f.members[1].ledger.ensure_usable(),
            Err(LedgerError::ReopenRequired)
        );
    }
}
