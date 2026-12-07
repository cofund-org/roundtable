use super::*;
use crate::table::{
    member::OsEntropy,
    nonce_marker::{MarkerError, MarkerKey, MemoryMarker},
};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
struct Root(std::path::PathBuf);
impl Root {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nonce-evidence-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn layout(&self) -> StoreLayout {
        StoreLayout::beside(&self.0, "member")
    }
    fn open(&self) -> Ledger {
        Ledger::open(&self.layout(), &mut OsEntropy).unwrap()
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct Marker {
    inner: MemoryMarker,
    calls: AtomicUsize,
    fail: AtomicUsize,
}
impl Marker {
    fn new() -> Self {
        Self {
            inner: MemoryMarker::default(),
            calls: AtomicUsize::new(0),
            fail: AtomicUsize::new(0),
        }
    }
}
impl NonceMarker for Marker {
    fn bind_proposal(&self, k: MarkerKey, v: [u8; 32]) -> Result<(), MarkerError> {
        self.inner.bind_proposal(k, v)
    }
    fn installation_binding(&self, h: [u8; 32]) -> Result<[u8; 32], MarkerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) == 1 {
            Err(MarkerError::Unavailable)
        } else {
            self.inner.installation_binding(h)
        }
    }
    fn read(&self, k: MarkerKey) -> Result<Option<u64>, MarkerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.read(k)
    }
    fn advance(&self, k: MarkerKey, v: u64) -> Result<(), MarkerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.advance(k, v)
    }
    fn consume(&self, k: MarkerKey, old: u64, new: u64) -> Result<(), MarkerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.consume(k, old, new)?;
        if self.fail.load(Ordering::SeqCst) == 2 {
            Err(MarkerError::Unavailable)
        } else {
            Ok(())
        }
    }
    fn remove(&self, k: MarkerKey) -> Result<(), MarkerError> {
        self.inner.remove(k)
    }
}
fn opened(ledger: &mut Ledger, marker: &Marker) -> crate::motion::nonce_window::Descriptor {
    let d = crate::motion::nonce_window::fixture();
    let d = nonce_windows::open(ledger, marker, d.scope, d.salt, d.count).unwrap();
    marker.calls.store(0, Ordering::SeqCst);
    d
}
fn start(
    ledger: &Ledger,
    d: &crate::motion::nonce_window::Descriptor,
    lane: journal_worker::Reservation,
) -> Evidence {
    ledger
        .prepare_nonce_burn(d.id(), d.scope.clone(), 1, lane)
        .unwrap()
}
fn drain(
    job: &mut Evidence,
    ledger: &mut Ledger,
    marker: Option<&dyn NonceMarker>,
) -> Result<Outcome, Error> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match job.poll(ledger, marker) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn dispatch(job: &mut Evidence, ledger: &mut Ledger, marker: &Marker) {
    for _ in 0..16 {
        assert!(job.poll(ledger, Some(marker)).is_pending());
        if job.pending.is_some() {
            return;
        }
    }
    panic!("no append dispatched")
}
fn mutate_sql(ledger: &Ledger) {
    ledger
        .connection()
        .execute_batch(
            "CREATE TEMP TABLE evidence_mutation(x); INSERT INTO evidence_mutation VALUES(1)",
        )
        .unwrap();
}
#[test]
fn tally_vector_evidence_retains_worker_and_revision_across_two_windows() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let first = opened(&mut ledger, &marker);
    let mut template = first.clone();
    template.salt = [55; 32];
    let second = nonce_windows::open(
        &mut ledger,
        &marker,
        template.scope,
        template.salt,
        template.count,
    )
    .unwrap();
    let lane = journal_worker::Reservation::new().unwrap();
    let worker = lane.worker_id();
    let mut job = ledger
        .prepare_nonce_reconciliation(first.id(), first.scope.clone(), lane)
        .unwrap();
    assert!(matches!(
        drain(&mut job, &mut ledger, Some(&marker)),
        Ok(Outcome::Window(_))
    ));
    let foreign_root = Root::new();
    let foreign = foreign_root.open();
    assert_eq!(
        job.continue_reconciliation(&foreign, second.id(), second.scope.clone()),
        Err(LedgerError::ContextMismatch.into())
    );
    job.continue_reconciliation(&ledger, second.id(), second.scope.clone())
        .unwrap();
    assert!(matches!(
        drain(&mut job, &mut ledger, Some(&marker)),
        Ok(Outcome::Window(_))
    ));
    assert_eq!(
        job.take_reconciliation_lane(&ledger).unwrap().worker_id(),
        worker
    );
    assert!(job.take_reconciliation_lane(&ledger).is_err());
}
#[test]
fn tally_vector_evidence_revision_drift_refuses_next_window_and_binding_handoff() {
    for handoff in [false, true] {
        let root = Root::new();
        let mut ledger = root.open();
        let marker = Marker::new();
        let d = opened(&mut ledger, &marker);
        let mut job = ledger
            .prepare_nonce_reconciliation(
                d.id(),
                d.scope.clone(),
                journal_worker::Reservation::new().unwrap(),
            )
            .unwrap();
        assert!(matches!(
            drain(&mut job, &mut ledger, Some(&marker)),
            Ok(Outcome::Window(_))
        ));
        mutate_sql(&ledger);
        let calls = marker.calls.load(Ordering::SeqCst);
        let result = if handoff {
            job.take_reconciliation_lane(&ledger).map(|_| ())
        } else {
            job.continue_reconciliation(&ledger, d.id(), d.scope.clone())
        };
        assert_eq!(result, Err(LedgerError::StaleProposal.into()));
        assert_eq!(marker.calls.load(Ordering::SeqCst), calls);
    }
}
#[test]
fn tally_vector_evidence_completed_fact_retains_original_history_lease() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let d = opened(&mut ledger, &marker);
    let mut job = ledger
        .prepare_nonce_reconciliation(
            d.id(),
            d.scope.clone(),
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        drain(&mut job, &mut ledger, Some(&marker)),
        Ok(Outcome::Window(_))
    ));
    drop(ledger);
    assert!(matches!(
        Ledger::open(&root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    drop(job);
    assert_eq!(
        root.open().nonce_windows().unwrap().windows[&d.id()].used(),
        0
    );
}
#[test]
fn tally_evidence_async_foreign_owner_cannot_consume_pending_receipt() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let d = opened(&mut ledger, &marker);
    let other = Root::new();
    let mut foreign = other.open();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = start(&ledger, &d, lane);
    dispatch(&mut job, &mut ledger, &marker);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
    assert!(!job.ready());
    assert_eq!(
        job.poll(&mut foreign, Some(&marker)),
        Poll::Ready(Err(LedgerError::ContextMismatch.into()))
    );
    release.send(()).unwrap();
    assert_eq!(
        drain(&mut job, &mut ledger, Some(&marker)),
        Ok(Outcome::Burn(core::Burn::Burned))
    );
    assert_eq!(ledger.nonce_windows().unwrap().windows[&d.id()].skipped, 1);
    assert_eq!(
        job.poll(&mut ledger, Some(&marker)),
        Poll::Ready(Err(Error::EvidenceState))
    );
}
#[test]
fn tally_evidence_async_sql_change_during_append_requires_reopen_before_adoption() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let d = opened(&mut ledger, &marker);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = start(&ledger, &d, lane);
    dispatch(&mut job, &mut ledger, &marker);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let before = marker.calls.load(Ordering::SeqCst);
    mutate_sql(&ledger);
    release.send(()).unwrap();
    assert_eq!(
        drain(&mut job, &mut ledger, Some(&marker)),
        Err(LedgerError::ReopenRequired.into())
    );
    assert_eq!(marker.calls.load(Ordering::SeqCst), before);
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(job);
    drop(ledger);
    let ledger = root.open();
    assert_eq!(
        ledger.nonce_windows().unwrap().windows[&d.id()].skipped,
        1,
        "durable negative fact survives refused in-memory adoption"
    );
}
#[test]
fn tally_evidence_async_revision_checked_between_marker_operations() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let d = opened(&mut ledger, &marker);
    let mut job = start(&ledger, &d, journal_worker::Reservation::new().unwrap());
    assert!(job.poll(&mut ledger, Some(&marker)).is_pending());
    assert!(job.poll(&mut ledger, Some(&marker)).is_pending());
    assert_eq!(marker.calls.load(Ordering::SeqCst), 1);
    mutate_sql(&ledger);
    assert_eq!(
        drain(&mut job, &mut ledger, Some(&marker)),
        Err(LedgerError::StaleProposal.into())
    );
    assert_eq!(marker.calls.load(Ordering::SeqCst), 1);
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
}
#[test]
fn tally_evidence_async_retains_history_lease_without_a_second_owner() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let d = opened(&mut ledger, &marker);
    let job = start(&ledger, &d, journal_worker::Reservation::new().unwrap());
    drop(ledger);
    assert!(matches!(
        Ledger::open(&root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    drop(job);
    assert_eq!(
        root.open().nonce_windows().unwrap().windows[&d.id()].used(),
        0
    );
}
#[test]
fn tally_evidence_async_absent_or_ambiguous_marker_does_not_drop_public_evidence() {
    for fail in 0..3 {
        let root = Root::new();
        let mut ledger = root.open();
        let marker = Marker::new();
        let d = opened(&mut ledger, &marker);
        marker.fail.store(fail, Ordering::SeqCst);
        let mut job = start(&ledger, &d, journal_worker::Reservation::new().unwrap());
        let host = if fail == 0 {
            None
        } else {
            Some(&marker as &dyn NonceMarker)
        };
        assert_eq!(
            drain(&mut job, &mut ledger, host),
            Ok(Outcome::Burn(core::Burn::Burned))
        );
        drop(job);
        drop(ledger);
        let ledger = root.open();
        let w = ledger.nonce_windows().unwrap().windows[&d.id()].clone();
        assert_eq!(w.skipped, 1);
        assert!(w.claims.is_empty());
        assert!(w.retired.is_none());
    }
}

#[test]
fn tally_evidence_async_failed_journal_is_sticky_and_reopen_reconciles_spent_marker() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let d = opened(&mut ledger, &marker);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = start(&ledger, &d, lane);
    dispatch(&mut job, &mut ledger, &marker);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let layout = root.layout();
    let held = layout.log.with_extension("held");
    std::fs::rename(&layout.log, &held).unwrap();
    std::fs::create_dir(&layout.log).unwrap();
    release.send(()).unwrap();
    let failure = drain(&mut job, &mut ledger, Some(&marker));
    assert_eq!(failure, Err(LedgerError::ReopenRequired.into()));
    assert_eq!(drain(&mut job, &mut ledger, Some(&marker)), failure);
    std::fs::remove_dir(&layout.log).unwrap();
    std::fs::rename(&held, &layout.log).unwrap();
    drop(job);
    drop(ledger);
    let mut ledger = root.open();
    assert_eq!(ledger.nonce_windows().unwrap().windows[&d.id()].used(), 0);
    let recovered = nonce_windows::reconcile(&mut ledger, &marker, d.id(), &d.scope).unwrap();
    assert_eq!(recovered.skipped, 1);
    assert!(recovered.claims.is_empty());
}

#[test]
fn tally_own_use_vector_retains_exact_attribution_worker_and_opening() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let first = opened(&mut ledger, &marker);
    let second = nonce_windows::open(
        &mut ledger,
        &marker,
        first.scope.clone(),
        [71; 32],
        first.count,
    )
    .unwrap();
    let context = ([6; 32], [7; 32]);
    nonce_windows::claim(
        &mut ledger,
        &marker,
        first.id(),
        &first.scope,
        crate::store::nonce_windows::Claim {
            mask: 1,
            owner: context.0,
            transcript: context.1,
        },
    )
    .unwrap();
    let lane = journal_worker::Reservation::new().unwrap();
    let worker = lane.worker_id();
    let mut job = ledger
        .prepare_verified_nonce_burn(first.id(), first.scope.clone(), 3, context, lane)
        .unwrap();
    assert_eq!(
        drain(&mut job, &mut ledger, None),
        Ok(Outcome::Burn(core::Burn::Burned))
    );
    assert!(
        ledger.nonce_windows().unwrap().windows[&first.id()]
            .retired
            .is_none(),
        "matching private claim must not be misattributed as checkpoint evidence"
    );
    assert_eq!(job.lane.as_ref().unwrap().worker_id(), worker);
    let foreign = Root::new();
    assert_eq!(
        job.continue_verified_burn(&foreign.open(), second.id(), second.scope.clone(), 4),
        Err(LedgerError::ContextMismatch.into())
    );
    job.continue_verified_burn(&ledger, second.id(), second.scope.clone(), 4)
        .unwrap();
    assert_eq!(
        drain(&mut job, &mut ledger, None),
        Ok(Outcome::Burn(core::Burn::Burned))
    );
    assert_eq!(job.lane.as_ref().unwrap().worker_id(), worker);
    let receipt = job.finish_verified_burn(&ledger).unwrap();
    assert!(receipt.owns(&ledger));
    assert!(!receipt.owns(&foreign.open()));
    let windows = ledger.nonce_windows().unwrap();
    assert_eq!(windows.windows[&first.id()].skipped, 2);
    assert_eq!(windows.windows[&second.id()].skipped, 4);
    drop(ledger);
    let reopened = root.open();
    assert!(!receipt.owns(&reopened));
    assert_eq!(reopened.nonce_windows().unwrap(), windows);
}

#[test]
fn tally_own_use_vector_conflict_retires_only_the_conflicting_allocation() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let d = opened(&mut ledger, &marker);
    let unrelated =
        nonce_windows::open(&mut ledger, &marker, d.scope.clone(), [72; 32], d.count).unwrap();
    nonce_windows::claim(
        &mut ledger,
        &marker,
        d.id(),
        &d.scope,
        crate::store::nonce_windows::Claim {
            mask: 1,
            owner: [6; 32],
            transcript: [7; 32],
        },
    )
    .unwrap();
    let before = ledger.nonce_windows().unwrap().windows[&unrelated.id()].clone();
    let mut job = ledger
        .prepare_verified_nonce_burn(
            d.id(),
            d.scope.clone(),
            1,
            ([6; 32], [8; 32]),
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    assert_eq!(
        drain(&mut job, &mut ledger, None),
        Ok(Outcome::Burn(core::Burn::Conflict))
    );
    job.finish_verified_burn(&ledger).unwrap();
    assert!(ledger.nonce_windows().unwrap().windows[&d.id()]
        .retired
        .is_some());
    assert_eq!(
        ledger.nonce_windows().unwrap().windows[&unrelated.id()],
        before
    );
}

#[test]
fn tally_own_use_vector_revision_drift_cannot_advance_or_complete() {
    for finish in [false, true] {
        let root = Root::new();
        let mut ledger = root.open();
        let marker = Marker::new();
        let d = opened(&mut ledger, &marker);
        let mut job = ledger
            .prepare_verified_nonce_burn(
                d.id(),
                d.scope.clone(),
                1,
                ([6; 32], [7; 32]),
                journal_worker::Reservation::new().unwrap(),
            )
            .unwrap();
        drain(&mut job, &mut ledger, None).unwrap();
        mutate_sql(&ledger);
        let result = if finish {
            job.finish_verified_burn(&ledger).map(|_| ())
        } else {
            job.continue_verified_burn(&ledger, d.id(), d.scope.clone(), 2)
        };
        assert_eq!(result, Err(LedgerError::StaleProposal.into()));
        assert_eq!(ledger.nonce_windows().unwrap().windows[&d.id()].used(), 1);
    }
}
