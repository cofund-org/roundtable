//! Real Member output persistence; public completion survives closure/failure.
use super::*;
use crate::table::member::TallyRetirementStatus as R;

fn prepared(musig: bool) -> ApprovalFixture {
    let (mut f, review) = draft(musig);
    f.members[0]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    drain_storage(&mut f.members[0]).unwrap();
    assert!(f.members[0]
        .ledger
        .fixed_proposer_for_payment(&f.txid, 0)
        .unwrap()
        .unwrap()
        .manifest
        .is_none());
    f
}
fn progress(f: &mut ApprovalFixture) {
    sample(&mut f.members[0], 150);
    f.members[0].ledger.musig2_chain_checked(f.txid, true);
    f.members[0]
        .fixed_progress_pending(&f.wallet, f.now)
        .unwrap();
}
fn start_output(f: &mut ApprovalFixture) -> (Vec<u8>, Receiver<()>, SyncSender<()>) {
    let (lane, observed, release) = journal_worker::Reservation::gated();
    f.members[0].tally_test_next_output_lane(lane);
    progress(f);
    assert!(f.members[0].storage_pending());
    assert_eq!(f.members[0].tally_test_output_phase(), Some("files"));
    (f.members[0].tally_test_output_bytes(), observed, release)
}
fn wait_output(f: &mut ApprovalFixture, observed: &Receiver<()>) {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(!f.members[0].poll_tally_storage_completion().unwrap());
        if observed.try_recv().is_ok() {
            return;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn at_output(
    f: &mut ApprovalFixture,
    observed: &Receiver<()>,
    release: &SyncSender<()>,
    journal: bool,
) {
    wait_output(f, observed);
    if journal {
        release.send(()).unwrap();
        wait_output(f, observed);
        assert_eq!(f.members[0].tally_test_output_phase(), Some("journal"));
    }
}
fn saved(ledger: &Ledger, txid: &Txid, expected: &[u8]) {
    let p = ledger.fixed_proposer_for_payment(txid, 0).unwrap().unwrap();
    assert_eq!(
        ledger.fixed_read(p.manifest.as_ref().unwrap()).unwrap(),
        expected
    );
    assert!(
        p.originals.is_none() && p.released.is_none(),
        "storage adoption must not publish"
    );
}
#[test]
fn tally_proposer_output_close_at_each_write_preserves_exact_result_and_original_lease() {
    for musig in [false, true] {
        for journal in [false, true] {
            let mut f = prepared(musig);
            let old = f.members[0].ledger.nonce_windows().unwrap();
            let mut auth = f.members[0].ledger.exact_authorization(&f.txid).unwrap();
            let events = f.history.lock().unwrap().events.clone();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (bytes, observed, release) = start_output(&mut f);
            let entries = capture.entries();
            assert!(!entries.is_empty());
            at_output(&mut f, &observed, &release, journal);
            assert!(f.members[0].snapshot_at(f.now).storage_pending);
            let mut retired = f.members.remove(0).retire_tally_completion().unwrap();
            assert_eq!(retired.poll(), R::Pending);
            assert!(matches!(
                Ledger::open(&f.layouts[0], &mut OsEntropy),
                Err(crate::store::open::OpenRefusal::AlreadyLeased)
            ));
            release.send(()).unwrap();
            // The closed original owner may finish its owed next journal write.
            if !journal {
                let until = Instant::now() + Duration::from_secs(5);
                loop {
                    assert_eq!(retired.poll(), R::Pending);
                    if observed.try_recv().is_ok() {
                        break;
                    }
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
                release.send(()).unwrap();
            }
            assert_eq!(drain_retirement(&mut retired), R::Released);
            assert!(!retired.has_public_result());
            let ledger = Ledger::open(&f.layouts[0], &mut OsEntropy).unwrap();
            saved(&ledger, &f.txid, &bytes);
            assert_eq!(ledger.nonce_windows().unwrap(), old);
            auth.as_mut().unwrap().state = crate::store::latch::LatchState::Signed;
            assert_eq!(ledger.exact_authorization(&f.txid).unwrap(), auth);
            assert_eq!(f.history.lock().unwrap().events, events);
            assert_eq!(capture.entries(), entries);
        }
    }
}
#[test]
fn tally_proposer_output_failed_write_or_stale_state_retains_public_recovery_both_schemes() {
    for musig in [false, true] {
        for journal in [false, true] {
            for stale in [false, true] {
                let mut f = prepared(musig);
                let p = f.members[0]
                    .ledger
                    .fixed_proposer_for_payment(&f.txid, 0)
                    .unwrap()
                    .unwrap();
                let capture =
                    crate::motion::signing_context::private_entry_observer::Capture::start();
                let (bytes, observed, release) = start_output(&mut f);
                let entries = capture.entries();
                assert!(!entries.is_empty());
                at_output(&mut f, &observed, &release, journal);
                let path = if journal {
                    f.layouts[0].log.clone()
                } else {
                    f.layouts[0].signing.join("slots").join(format!(
                        "{}.{}",
                        crate::socket::event::lower_hex(&p.plan.execution),
                        crate::store::signing_blobs::Kind::FixedProposedManifest as u8
                    ))
                };
                let held = path.with_extension("held-output");
                if stale {
                    f.members[0]
                        .ledger
                        .connection()
                        .execute_batch(
                            "CREATE TABLE output_drift(x); INSERT INTO output_drift VALUES(1)",
                        )
                        .unwrap();
                } else {
                    std::fs::rename(&path, &held).unwrap();
                    if !journal {
                        std::fs::create_dir(&path).unwrap();
                    }
                }
                release.send(()).unwrap();
                assert!(
                    matches!(
                        drain_storage(&mut f.members[0]),
                        Err(SpendError::Store(LedgerError::ReopenRequired))
                    ),
                    "failed/stale output cannot be adopted"
                );
                let mut retired = f.members.remove(0).retire_tally_completion().unwrap();
                assert_eq!(drain_retirement(&mut retired), R::ReopenRequired);
                assert!(retired.has_public_result());
                if !stale {
                    if !journal {
                        std::fs::remove_dir(&path).unwrap();
                    }
                    std::fs::rename(&held, &path).unwrap();
                }
                assert!(retired.reconcile(&mut f.members[0]).is_err());
                // Public recovery needs the original history, not the old key,
                // chain view, transport owner or a new signing invocation.
                f.members[0].ledger = Ledger::open(&f.layouts[0], &mut OsEntropy).unwrap();
                f.members[0].clear_tally_chain();
                f.members[0].frost_share = None;
                retired.reconcile(&mut f.members[0]).unwrap();
                saved(&f.members[0].ledger, &f.txid, &bytes);
                let once = f.members[0].ledger.fixed_test_journal().journal_bytes();
                retired.reconcile(&mut f.members[0]).unwrap();
                assert_eq!(
                    f.members[0].ledger.fixed_test_journal().journal_bytes(),
                    once
                );
                assert_eq!(capture.entries(), entries);
            }
        }
    }
}
struct BindingMarker {
    original: Arc<dyn NonceMarker>,
    fail: AtomicBool,
    calls: std::sync::atomic::AtomicUsize,
}
impl NonceMarker for BindingMarker {
    fn installation_binding(&self, h: [u8; 32]) -> Result<[u8; 32], MarkerError> {
        self.original.installation_binding(h)
    }
    fn bind_proposal(&self, key: MarkerKey, value: [u8; 32]) -> Result<(), MarkerError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if self.fail.load(Ordering::Acquire) {
            Err(MarkerError::Unavailable)
        } else {
            self.original.bind_proposal(key, value)
        }
    }
    fn read(&self, k: MarkerKey) -> Result<Option<u64>, MarkerError> {
        self.original.read(k)
    }
    fn advance(&self, k: MarkerKey, n: u64) -> Result<(), MarkerError> {
        self.original.advance(k, n)
    }
    fn consume(&self, _: MarkerKey, _: u64, _: u64) -> Result<(), MarkerError> {
        panic!("proposer output cannot consume preprocessing")
    }
    fn remove(&self, k: MarkerKey) -> Result<(), MarkerError> {
        self.original.remove(k)
    }
}
#[test]
fn tally_proposer_output_uses_original_marker_and_recovery_never_recomputes() {
    for musig in [false, true] {
        let mut f = prepared(musig);
        let original = nonce_marker::installed().unwrap();
        let marker = Arc::new(BindingMarker {
            original: original.clone(),
            fail: AtomicBool::new(false),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        nonce_marker::install_for_this_thread(marker.clone());
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        progress(&mut f);
        let bytes = f.members[0].tally_test_output_bytes();
        let entries = capture.entries();
        assert!(!entries.is_empty());
        marker.fail.store(true, Ordering::Release);
        nonce_marker::install_for_this_thread(original);
        assert!(matches!(
            drain_storage(&mut f.members[0]),
            Err(SpendError::Store(LedgerError::ReopenRequired))
        ));
        assert_eq!(
            marker.calls.load(Ordering::Acquire),
            1,
            "captured marker must be used"
        );
        assert!(f.members[0].poll_tally_storage_completion().is_err());
        assert_eq!(
            marker.calls.load(Ordering::Acquire),
            1,
            "failed duty must not retry itself"
        );
        let public = f.members[0].take_tally_public_completion().unwrap();
        f.members[0].set_transport_authority(Authority::default());
        restart(&mut f.members[0], &f.layouts[0], "output-marker");
        assert!(public.reconcile(&mut f.members[0]).is_err());
        marker.fail.store(false, Ordering::Release);
        public.reconcile(&mut f.members[0]).unwrap();
        saved(&f.members[0].ledger, &f.txid, &bytes);
        let calls = marker.calls.load(Ordering::Acquire);
        public.reconcile(&mut f.members[0]).unwrap();
        assert_eq!(
            marker.calls.load(Ordering::Acquire),
            calls,
            "saved public output needs no new binding"
        );
        assert_eq!(capture.entries(), entries);
    }
}
#[test]
fn tally_proposer_output_capacity_refusal_precedes_private_computation() {
    for musig in [false, true] {
        let mut f = prepared(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let mut lanes = Vec::new();
        while let Ok(lane) = journal_worker::Reservation::new() {
            lanes.push(lane);
        }
        assert!(!lanes.is_empty());
        progress(&mut f);
        assert!(!f.members[0].storage_pending());
        assert!(capture.entries().is_empty());
        f.members[0].tally_test_next_output_lane(lanes.pop().unwrap());
        progress(&mut f);
        assert!(f.members[0].storage_pending());
        assert!(!capture.entries().is_empty());
        drop(lanes);
        drain_storage(&mut f.members[0]).unwrap();
    }
}

/// Compare the exported qualification observer with the independent primitive
/// observer, before durable output, after completion, and after cold recovery.
#[test]
fn tally_proposer_output_observer_counts_backend_calls_and_one_vector_save() {
    use crate::motion::sign_protocol::Manifest;
    use crate::table::cut::{proposer, tally_private_hits};
    for musig in [false, true] {
        let mut f = prepared(musig);
        let before = proposer::hits(0, [0; 32]);
        let cosigner = tally_private_hits();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let (bytes, observed, release) = start_output(&mut f);
        let entries = capture.entries();
        let n = entries.len() as u64;
        assert!(n > 0);
        assert_eq!(entries.iter().collect::<BTreeSet<_>>().len() as u64, n);
        let id = Manifest::decode(&bytes).unwrap().id().unwrap();
        let computed = proposer::hits(0, id);
        assert_eq!(&computed[..3], &[before[0] + n, before[1] + n, before[2]]);
        assert_eq!(&computed[3..], &[n, n, 0, n, n]);
        assert_eq!(&proposer::hits(1, id)[3..], &[0; 5]);
        assert_eq!(&proposer::hits(0, [0xff; 32])[3..], &[0; 5]);
        at_output(&mut f, &observed, &release, true);
        assert_eq!(
            proposer::hits(0, id),
            computed,
            "unadopted write is not a saved vector"
        );
        release.send(()).unwrap();
        drain_storage(&mut f.members[0]).unwrap();
        let complete = proposer::hits(0, id);
        assert_eq!(
            &complete[..3],
            &[before[0] + n, before[1] + n, before[2] + 1]
        );
        assert_eq!(&complete[3..], &[n, n, 1, n, n]);
        saved(&f.members[0].ledger, &f.txid, &bytes);
        restart(&mut f.members[0], &f.layouts[0], "proposer-observer");
        saved(&f.members[0].ledger, &f.txid, &bytes);
        // Reading the exact saved vector and repeated storage polls cannot
        // manufacture process-local backend or save observations.
        assert!(f.members[0].poll_tally_storage_completion().unwrap());
        assert_eq!(proposer::hits(0, id), complete);
        assert_eq!(capture.entries(), entries);
        assert_eq!(tally_private_hits(), cosigner);
    }
}

#[path = "tally_proposer_publication_tests.rs"]
mod publication_tests;
