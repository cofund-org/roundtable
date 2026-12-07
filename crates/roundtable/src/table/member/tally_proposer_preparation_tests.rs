//! Actual initial proposal commands and retained public persistence, both schemes.
use super::*;
use crate::{
    store::orderings::{journal_worker, ProposerOutcome, ProposerPreparation},
    table::nonce_marker::{self, MarkerError, MarkerKey, NonceMarker},
};
use roundtable_core::runtime::approval_preparation::Action;
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU8},
        mpsc::{Receiver, SyncSender},
    },
    task::Poll,
};

fn draft(musig: bool) -> (ApprovalFixture, crate::table::member::ReviewedPayment) {
    let (mut members, layouts, wallet, psbt) = setup_mode(musig);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    for _ in 0..60 {
        now += 1;
        for m in &mut members {
            tick(m, &wallet, &history, None, now);
        }
        let available = fixture_peer_candidates(&mut members[0]).unwrap();
        if available.iter().map(|v| v.0).collect::<BTreeSet<_>>().len() == members.len() - 1 {
            break;
        }
    }
    let review = members[0]
        .review_payment_at(
            &wallet,
            &psbt.serialize(),
            "retained proposal preparation",
            now,
        )
        .unwrap();
    let txid = review.txid();
    for _ in 0..100 {
        if members[0].tally_proposal_readiness(&wallet, &txid).unwrap()
            == Some(crate::table::member::TallyProposalReadiness::Ready)
        {
            return (
                ApprovalFixture {
                    members,
                    layouts,
                    wallet,
                    history,
                    txid,
                    now,
                },
                review,
            );
        }
        now += 1;
        tick(&mut members[0], &wallet, &history, Some(txid), now);
    }
    panic!("draft never became ready");
}
fn plan(f: &mut ApprovalFixture) -> crate::motion::signing_context::PreparedProposal {
    let stored = f.members[0].ledger.motion(&f.txid).unwrap().unwrap();
    let context = f.members[0]
        .fixed_context(&f.wallet, &stored.psbt, 0)
        .unwrap();
    f.members[0]
        .tally_select_proposer_plan(&context, &stored)
        .unwrap()
}
fn start(
    f: &mut ApprovalFixture,
    review: &crate::table::member::ReviewedPayment,
) -> (Receiver<()>, SyncSender<()>) {
    let (lane, observed, release) = journal_worker::Reservation::gated();
    f.members[0].tally_test_next_proposer_lane(lane);
    f.members[0]
        .commit_approval(&f.wallet, &Chain, review, f.now)
        .unwrap();
    assert!(f.members[0].storage_pending());
    assert!(f.members[0]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    (observed, release)
}
fn wait(f: &mut ApprovalFixture, observed: &Receiver<()>) -> Action {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(!f.members[0].poll_tally_storage_completion().unwrap());
        if observed.try_recv().is_ok() {
            return f.members[0].tally_test_proposer_action().unwrap();
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn at(f: &mut ApprovalFixture, observed: &Receiver<()>, release: &SyncSender<()>, target: Action) {
    for _ in 0..8 {
        let action = wait(f, observed);
        if action == target {
            return;
        }
        release.send(()).unwrap();
    }
    panic!("did not reach {target:?}");
}
fn no_private(f: &ApprovalFixture, original: &crate::store::nonce_windows::Index) {
    assert_eq!(&f.members[0].ledger.nonce_windows().unwrap(), original);
    assert!(f.members[0]
        .ledger
        .fixed_proposer_for_payment(&f.txid, 0)
        .unwrap()
        .is_none_or(|p| p.manifest.is_none()));
}
fn drain_job(
    job: &mut ProposerPreparation,
    ledger: &mut Ledger,
) -> Result<Option<ProposerOutcome>, crate::table::fixed_signing::Error> {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match job.poll(ledger) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn tally_proposer_member_closure_at_every_append_preserves_atomic_consent_and_lease_both_schemes() {
    for musig in [false, true] {
        for target in [
            Action::PaymentBudget,
            Action::Payment,
            Action::Capacity,
            Action::Consent,
        ] {
            let (mut f, review) = draft(musig);
            let expected = plan(&mut f);
            let old = f.members[0].ledger.nonce_windows().unwrap();
            let events = f.history.lock().unwrap().events.clone();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (observed, release) = start(&mut f, &review);
            at(&mut f, &observed, &release, target);
            for _ in 0..3 {
                assert!(f.members[0].snapshot_at(f.now).storage_pending);
                assert!(
                    f.members[0]
                        .drive_once_until(
                            &f.wallet,
                            &At,
                            f.now,
                            crate::elapsed::Deadline::expired()
                        )
                        .unwrap()
                        .cooperative_yield
                );
                assert!(!f.members[0].poll_tally_storage_completion().unwrap());
            }
            let mut retired = f.members.remove(0).retire_tally_completion().unwrap();
            assert_eq!(
                retired.poll(),
                crate::table::member::TallyRetirementStatus::Pending
            );
            assert!(matches!(
                Ledger::open(&f.layouts[0], &mut OsEntropy),
                Err(crate::store::open::OpenRefusal::AlreadyLeased)
            ));
            release.send(()).unwrap();
            assert_eq!(
                drain_retirement(&mut retired),
                crate::table::member::TallyRetirementStatus::Released
            );
            let ledger = Ledger::open(&f.layouts[0], &mut OsEntropy).unwrap();
            let saved = target == Action::Consent;
            assert_eq!(
                ledger.exact_authorization(&f.txid).unwrap().is_some(),
                saved
            );
            let proposal = ledger.fixed_proposer_for_payment(&f.txid, 0).unwrap();
            assert_eq!(
                proposal.is_some(),
                saved,
                "consent and exact plan are one durable frame"
            );
            if let Some(p) = proposal {
                assert_eq!(p.id, expected.id().unwrap());
                assert_eq!(
                    ledger.fixed_read(&p.plan).unwrap(),
                    expected.encode().unwrap()
                );
                assert!(p.manifest.is_none());
            }
            assert_eq!(ledger.nonce_windows().unwrap(), old);
            assert_eq!(f.history.lock().unwrap().events, events);
            assert!(capture.entries().is_empty());
        }
    }
}
struct Admission(Arc<AtomicBool>);
impl crate::store::TallyStorageAdmission for Admission {
    fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError> {
        if !self.0.load(Ordering::Acquire) {
            return Err(LedgerError::StaleProposal);
        }
        work();
        Ok(())
    }
}
#[test]
fn tally_proposer_member_original_command_cancel_expiry_revocation_and_capacity_both_schemes() {
    for musig in [false, true] {
        let (mut f, review) = draft(musig);
        let old = f.members[0].ledger.nonce_windows().unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let mut lanes = Vec::new();
        while let Ok(lane) = journal_worker::Reservation::new() {
            lanes.push(lane);
        }
        assert!(!lanes.is_empty());
        assert!(matches!(
            f.members[0].commit_approval(&f.wallet, &Chain, &review, f.now),
            Err(SpendError::Store(LedgerError::Pending))
        ));
        assert!(!f.members[0].storage_pending());
        drop(lanes);
        for case in 0..3 {
            let until = Instant::now() + Duration::from_secs(5);
            let lane = loop {
                match journal_worker::Reservation::new() {
                    Ok(lane) => break lane,
                    Err(LedgerError::Capacity) => {
                        assert!(Instant::now() < until, "dropped workers did not release");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("worker reservation: {error:?}"),
                }
            };
            f.members[0].tally_test_next_proposer_lane(lane);
            f.members[0]
                .commit_approval(&f.wallet, &Chain, &review, f.now)
                .unwrap();
            // Command delivery may record Opened/Stopped before job capture.
            // Cancellation must leave the captured job entirely uninvoked.
            let before = std::fs::read(&f.layouts[0].log).unwrap();
            let deadline = if case == 1 {
                crate::elapsed::Deadline::expired()
            } else {
                crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap()
            };
            let guard = f.members[0]
                .retain_pending_tally_approval(
                    &review,
                    deadline,
                    Arc::new(Admission(Arc::new(AtomicBool::new(case != 2)))),
                )
                .unwrap()
                .unwrap();
            let receipt = guard.receipt();
            assert!(!receipt.saved());
            if case == 0 {
                drop(guard);
                drain_storage(&mut f.members[0]).unwrap();
            } else {
                let result = drain_storage(&mut f.members[0]);
                if case == 1 {
                    result.unwrap();
                } else {
                    assert!(matches!(
                        result,
                        Err(SpendError::Store(LedgerError::StaleProposal))
                    ));
                }
                drop(guard);
            }
            assert!(
                !receipt.saved(),
                "refused original consent is not a receipt"
            );
            assert!(!f.members[0].approval_saved_for_review(&review).unwrap());
            assert!(f.members[0]
                .ledger
                .fixed_proposer_for_payment(&f.txid, 0)
                .unwrap()
                .is_none());
            assert!(
                std::fs::read(&f.layouts[0].log).unwrap() == before,
                "cancelled job appended a journal frame (scheme={musig}, case={case})"
            );
            no_private(&f, &old);
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_proposer_member_failed_or_stale_consent_needs_reopen_without_private_work_both_schemes() {
    for musig in [false, true] {
        for stale in [false, true] {
            let (mut f, review) = draft(musig);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (observed, release) = start(&mut f, &review);
            let guard = f.members[0]
                .retain_pending_tally_approval(
                    &review,
                    crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
                    Arc::new(Admission(Arc::new(AtomicBool::new(true)))),
                )
                .unwrap()
                .unwrap();
            let receipt = guard.receipt();
            at(&mut f, &observed, &release, Action::Consent);
            let held = f.layouts[0].log.with_extension("held-consent");
            if stale {
                f.members[0]
                    .ledger
                    .connection()
                    .execute_batch(
                        "CREATE TABLE proposer_drift(x); INSERT INTO proposer_drift VALUES(1);",
                    )
                    .unwrap();
            } else {
                std::fs::rename(&f.layouts[0].log, &held).unwrap();
            }
            release.send(()).unwrap();
            assert!(matches!(
                drain_storage(&mut f.members[0]),
                Err(SpendError::Store(LedgerError::ReopenRequired))
            ));
            assert!(
                !receipt.saved(),
                "uncertain persistence cannot mint a positive receipt"
            );
            drop(guard);
            if !stale {
                std::fs::rename(held, &f.layouts[0].log).unwrap();
            }
            restart(&mut f.members[0], &f.layouts[0], "proposer-failed-consent");
            assert!(
                !receipt.saved(),
                "reopen cannot retrofit an old uncertain receipt"
            );
            assert_eq!(
                f.members[0]
                    .ledger
                    .exact_authorization(&f.txid)
                    .unwrap()
                    .is_some(),
                stale
            );
            assert_eq!(
                f.members[0]
                    .ledger
                    .fixed_proposer_for_payment(&f.txid, 0)
                    .unwrap()
                    .is_some(),
                stale
            );
            assert!(capture.entries().is_empty());
        }
    }
}

struct MarkerSwitch {
    original: Arc<dyn NonceMarker>,
    fail: AtomicU8,
}
impl NonceMarker for MarkerSwitch {
    fn installation_binding(&self, h: [u8; 32]) -> Result<[u8; 32], MarkerError> {
        match self.fail.load(Ordering::Acquire) {
            0 => self.original.installation_binding(h),
            1 => Err(MarkerError::Unavailable),
            _ => Err(MarkerError::Refused),
        }
    }
    fn bind_proposal(&self, k: MarkerKey, m: [u8; 32]) -> Result<(), MarkerError> {
        self.original.bind_proposal(k, m)
    }
    fn read(&self, k: MarkerKey) -> Result<Option<u64>, MarkerError> {
        self.original.read(k)
    }
    fn advance(&self, k: MarkerKey, v: u64) -> Result<(), MarkerError> {
        self.original.advance(k, v)
    }
    fn consume(&self, _: MarkerKey, _: u64, _: u64) -> Result<(), MarkerError> {
        panic!("public preparation cannot consume nonces")
    }
    fn remove(&self, k: MarkerKey) -> Result<(), MarkerError> {
        self.original.remove(k)
    }
}
#[test]
fn tally_proposer_member_host_failure_saves_only_original_approval_and_keeps_original_marker() {
    for musig in [false, true] {
        for failure in [1, 2] {
            let (mut f, review) = draft(musig);
            let original = nonce_marker::installed().unwrap();
            let switch = Arc::new(MarkerSwitch {
                original: original.clone(),
                fail: AtomicU8::new(0),
            });
            nonce_marker::install_for_this_thread(switch.clone());
            f.members[0]
                .commit_approval(&f.wallet, &Chain, &review, f.now)
                .unwrap();
            switch.fail.store(failure, Ordering::Release);
            // A healthy replacement service cannot replace this job's service.
            nonce_marker::install_for_this_thread(original);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let old = f.members[0].ledger.nonce_windows().unwrap();
            drain_storage(&mut f.members[0]).unwrap();
            assert!(f.members[0].approval_saved_for_review(&review).unwrap());
            assert!(f.members[0]
                .ledger
                .fixed_proposer_for_payment(&f.txid, 0)
                .unwrap()
                .is_none());
            no_private(&f, &old);
            assert!(capture.entries().is_empty());
            let authorization = f.members[0].ledger.exact_authorization(&f.txid).unwrap();
            let expected = plan(&mut f);
            sample(&mut f.members[0], 150);
            f.members[0].ledger.musig2_chain_checked(f.txid, true);
            // Resume through the actual payment driver, retaining saved consent.
            f.members[0]
                .fixed_progress_pending(&f.wallet, f.now)
                .unwrap();
            assert!(f.members[0].storage_pending());
            drain_storage(&mut f.members[0]).unwrap();
            let prepared = f.members[0]
                .ledger
                .fixed_proposer_for_payment(&f.txid, 0)
                .unwrap()
                .unwrap();
            assert_eq!(prepared.id, expected.id().unwrap());
            assert_eq!(
                f.members[0].ledger.fixed_read(&prepared.plan).unwrap(),
                expected.encode().unwrap()
            );
            assert_eq!(
                f.members[0].ledger.exact_authorization(&f.txid).unwrap(),
                authorization
            );
            no_private(&f, &old);
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_proposer_member_exact_saved_plan_is_recoverable_without_new_marker_or_consent_both_schemes(
) {
    for musig in [false, true] {
        let (mut f, review) = draft(musig);
        let expected = plan(&mut f);
        let old = f.members[0].ledger.nonce_windows().unwrap();
        f.members[0]
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        drain_storage(&mut f.members[0]).unwrap();
        let p = f.members[0]
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .unwrap();
        assert_eq!(p.id, expected.id().unwrap());
        assert_eq!(
            f.members[0].ledger.fixed_read(&p.plan).unwrap(),
            expected.encode().unwrap()
        );
        no_private(&f, &old);
        f.members[0].set_transport_authority(Authority::default());
        restart(&mut f.members[0], &f.layouts[0], "proposer-idempotent");
        let bytes = std::fs::read(&f.layouts[0].log).unwrap();
        let owner = Arc::new(());
        let lane = journal_worker::Reservation::new().unwrap();
        let worker = lane.worker_id();
        let mut job = f.members[0]
            .ledger
            .prepare_proposer(&expected, None, lane, None, Arc::downgrade(&owner))
            .unwrap();
        assert_eq!(job.worker_id(), Some(worker));
        assert!(matches!(
            job.poll(&mut f.members[1].ledger),
            Poll::Ready(Err(crate::table::fixed_signing::Error::Binding))
        ));
        match drain_job(&mut job, &mut f.members[0].ledger)
            .unwrap()
            .unwrap()
        {
            ProposerOutcome::Prepared(found) => assert_eq!(found, p),
            _ => panic!("saved public plan must recover without host access"),
        }
        assert_eq!(std::fs::read(&f.layouts[0].log).unwrap(), bytes);
        no_private(&f, &old);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_proposer_member_crash_child() {
    let Ok(info) = std::env::var("TALLY_PROPOSER_INFO") else {
        return;
    };
    let musig = std::env::var("TALLY_PROPOSER_SCHEME").unwrap() == "musig";
    let (mut f, review) = draft(musig);
    let expected = plan(&mut f);
    let data = json!({
        "roots": f.layouts.iter().map(|l| l.database.parent().unwrap().to_str().unwrap()).collect::<Vec<_>>(),
        "txid": f.txid, "plan": expected.encode().unwrap(), "id": expected.id().unwrap(),
        "nonces": f.members[0].ledger.nonce_windows().unwrap()
    });
    std::fs::write(&info, serde_json::to_vec(&data).unwrap()).unwrap();
    std::fs::File::open(&info).unwrap().sync_all().unwrap();
    std::env::set_var(
        crate::table::cut::Cut::VARIABLE,
        std::env::var("TALLY_PROPOSER_POINT").unwrap(),
    );
    f.members[0]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    drain_storage(&mut f.members[0]).unwrap();
    panic!("proposer crash cut was not reached");
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_proposer_member_process_death_keeps_plan_before_atomic_consent_both_schemes() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    for musig in [false, true] {
        for cut in [
            Cut::FixedCapacityReserved,
            Cut::FixedCapacityChildAllocated,
            Cut::FixedProposerPlanSlotSynced,
            Cut::FixedProposerPlanStored,
            Cut::FixedProposerPlanRecorded,
            Cut::AfterSigningLatched,
        ] {
            let info = std::env::temp_dir().join(format!(
                "tally-proposer-{}-{musig}-{}.json",
                std::process::id(),
                cut.name()
            ));
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "table::member::frost_session::tests::tally_members::proposer_preparation_tests::tally_proposer_member_crash_child", "--nocapture"])
                .env("TALLY_PROPOSER_INFO", &info)
                .env("TALLY_PROPOSER_SCHEME", if musig { "musig" } else { "frost" })
                .env("TALLY_PROPOSER_POINT", cut.name())
                .stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
            assert_eq!(status.signal(), Some(6), "{musig}: {cut:?}");
            let data: Value = serde_json::from_slice(&std::fs::read(&info).unwrap()).unwrap();
            let root = std::path::PathBuf::from(data["roots"][0].as_str().unwrap());
            let layout = StoreLayout::beside(&root, "member");
            let txid: Txid = serde_json::from_value(data["txid"].clone()).unwrap();
            let expected: Vec<u8> = serde_json::from_value(data["plan"].clone()).unwrap();
            let id: [u8; 32] = serde_json::from_value(data["id"].clone()).unwrap();
            let old: crate::store::nonce_windows::Index =
                serde_json::from_value(data["nonces"].clone()).unwrap();
            let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            let saved = matches!(
                cut,
                Cut::FixedProposerPlanRecorded | Cut::AfterSigningLatched
            );
            assert_eq!(ledger.exact_authorization(&txid).unwrap().is_some(), saved);
            let proposer = ledger.fixed_proposer_for_payment(&txid, 0).unwrap();
            assert_eq!(proposer.is_some(), saved, "consent and plan must be atomic");
            if let Some(p) = proposer {
                assert_eq!(p.id, id);
                assert_eq!(ledger.fixed_read(&p.plan).unwrap(), expected);
                assert!(p.manifest.is_none());
            }
            assert_eq!(ledger.nonce_windows().unwrap(), old);
            drop(ledger);
            // All roots came from this child fixture; no user profiles are touched.
            for root in data["roots"].as_array().unwrap() {
                std::fs::remove_dir_all(root.as_str().unwrap()).unwrap();
            }
            std::fs::remove_file(info).unwrap();
        }
    }
}

#[path = "tally_proposer_output_tests.rs"]
mod output_tests;

#[test]
fn tally_proposer_terminal_receipt_survives_late_cancel_and_reopen_both_schemes() {
    for musig in [false, true] {
        for cancel_after_invocation in [false, true] {
            let (mut f, review) = draft(musig);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (observed, release) = start(&mut f, &review);
            let mut changed = review.clone();
            changed.baseline_commitment[0] ^= 1;
            assert!(matches!(
                f.members[0].retain_pending_tally_approval(
                    &changed,
                    crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
                    Arc::new(Admission(Arc::new(AtomicBool::new(true))))
                ),
                Err(SpendError::ReviewChanged)
            ));
            let mut guard = Some(
                f.members[0]
                    .retain_pending_tally_approval(
                        &review,
                        crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
                        Arc::new(Admission(Arc::new(AtomicBool::new(true)))),
                    )
                    .unwrap()
                    .unwrap(),
            );
            let receipt = guard.as_ref().unwrap().receipt();
            assert!(!receipt.saved());
            at(&mut f, &observed, &release, Action::Consent);
            assert!(
                !receipt.saved(),
                "invoked but unadopted consent is not completion"
            );
            if cancel_after_invocation {
                drop(guard.take());
            }
            release.send(()).unwrap();
            drain_storage(&mut f.members[0]).unwrap();
            assert!(f.members[0].approval_saved_for_review(&review).unwrap());
            assert!(receipt.saved());
            drop(guard);
            assert!(capture.entries().is_empty());
            // The passive receipt must not retain the original OS lease or an
            // approval guard. Reopen cannot create new private work from it.
            restart(&mut f.members[0], &f.layouts[0], "terminal-consent-receipt");
            assert!(receipt.saved());
            assert!(f.members[0].approval_saved_for_review(&review).unwrap());
            assert!(capture.entries().is_empty());
        }
    }
}
