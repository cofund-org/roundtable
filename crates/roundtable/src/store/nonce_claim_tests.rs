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
            "nonce-claims-{}-{}",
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

fn windows(ledger: &mut Ledger, marker: &Marker) -> Vec<Descriptor> {
    (1..=2)
        .map(|salt| {
            let d = crate::motion::nonce_window::fixture();
            nonce_windows::open(ledger, marker, d.scope, [salt; 32], d.count).unwrap()
        })
        .collect()
}
fn binding() -> Claim {
    Claim {
        mask: 1,
        owner: [6; 32],
        transcript: [7; 32],
    }
}
fn specs(windows: &[Descriptor]) -> Vec<ClaimSpec> {
    windows
        .iter()
        .map(|d| ClaimSpec {
            descriptor: d.clone(),
            claim: binding(),
            act: None,
        })
        .collect()
}
fn drain(job: &mut NonceClaims, ledger: &mut Ledger, marker: &Marker) -> Result<bool, Error> {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        match job.poll(ledger, marker) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn dispatch(job: &mut NonceClaims, ledger: &mut Ledger, marker: &Marker) {
    for _ in 0..32 {
        assert!(job.poll(ledger, marker).is_pending());
        if job.pending.is_some() {
            return;
        }
    }
    panic!("claim did not dispatch");
}
fn mutate_sql(ledger: &Ledger) {
    ledger
        .connection()
        .execute_batch("CREATE TEMP TABLE claim_mutation(x); INSERT INTO claim_mutation VALUES(1)")
        .unwrap();
}
#[test]
fn tally_claim_async_validates_every_window_before_first_consume() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let windows = windows(&mut ledger, &marker);
    let mut claims = specs(&windows);
    claims[1].descriptor.scope.wallet = [99; 32];
    marker.calls.store(0, Ordering::SeqCst);
    assert!(ledger
        .prepare_nonce_claims(claims, journal_worker::Reservation::new().unwrap())
        .is_err());
    assert_eq!(marker.calls.load(Ordering::SeqCst), 0);
    assert!(ledger
        .nonce_windows()
        .unwrap()
        .windows
        .values()
        .all(|w| w.used() == 0));
}
#[test]
fn tally_claim_async_whole_vector_returns_original_worker_and_lease() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let windows = windows(&mut ledger, &marker);
    let lane = journal_worker::Reservation::new().unwrap();
    let worker = lane.worker_id();
    let mut job = ledger.prepare_nonce_claims(specs(&windows), lane).unwrap();
    assert_eq!(drain(&mut job, &mut ledger, &marker), Ok(true));
    for d in &windows {
        assert!(ledger.nonce_windows().unwrap().windows[&d.id()].claimed_by(binding()));
    }
    let returned = job.take_lane(&ledger).unwrap();
    assert_eq!(returned.worker_id(), worker);
    assert!(job.take_lane(&ledger).is_err());
    drop(ledger);
    assert!(matches!(
        Ledger::open(&root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    drop(job);
    drop(returned);
    let reopened = root.open();
    assert!(reopened
        .nonce_windows()
        .unwrap()
        .windows
        .values()
        .all(|w| w.claimed_by(binding())));
}
#[test]
fn tally_claim_async_close_after_consume_keeps_first_claim_and_never_consumes_second() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let windows = windows(&mut ledger, &marker);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = ledger.prepare_nonce_claims(specs(&windows), lane).unwrap();
    dispatch(&mut job, &mut ledger, &marker);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!job.ready());
    job.stop();
    let before = marker.calls.load(Ordering::SeqCst);
    release.send(()).unwrap();
    assert_eq!(drain(&mut job, &mut ledger, &marker), Ok(false));
    assert!(job.take_lane(&ledger).is_err());
    assert_eq!(marker.calls.load(Ordering::SeqCst), before);
    let state = ledger.nonce_windows().unwrap();
    assert!(state.windows[&windows[0].id()].claimed_by(binding()));
    assert_eq!(state.windows[&windows[1].id()].used(), 0);
}
#[test]
fn tally_claim_async_foreign_owner_cannot_take_pending_reply() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let windows = windows(&mut ledger, &marker);
    let other = Root::new();
    let mut foreign = other.open();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut job = ledger.prepare_nonce_claims(specs(&windows), lane).unwrap();
    dispatch(&mut job, &mut ledger, &marker);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(
        job.poll(&mut foreign, &marker),
        Poll::Ready(Err(LedgerError::ContextMismatch.into()))
    );
    assert!(job.take_lane(&foreign).is_err());
    release.send(()).unwrap();
    assert_eq!(drain(&mut job, &mut ledger, &marker), Ok(true));
}
#[test]
fn tally_claim_async_ambiguous_consume_is_only_skipped_after_recovery() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let windows = windows(&mut ledger, &marker);
    let mut job = ledger
        .prepare_nonce_claims(specs(&windows), journal_worker::Reservation::new().unwrap())
        .unwrap();
    marker.fail.store(2, Ordering::SeqCst);
    assert_eq!(
        drain(&mut job, &mut ledger, &marker),
        Err(Error::Marker(MarkerError::Unavailable))
    );
    assert!(ledger
        .nonce_windows()
        .unwrap()
        .windows
        .values()
        .all(|w| w.claims.is_empty()));
    marker.fail.store(0, Ordering::SeqCst);
    let recovered =
        nonce_windows::reconcile(&mut ledger, &marker, windows[0].id(), &windows[0].scope).unwrap();
    assert_eq!(recovered.skipped, 1);
    assert!(recovered.claims.is_empty());
    assert_eq!(
        ledger.nonce_windows().unwrap().windows[&windows[1].id()].used(),
        0
    );
}
#[test]
fn tally_claim_async_sql_change_refuses_adoption_before_exposing_claim() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let windows = windows(&mut ledger, &marker);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = ledger.prepare_nonce_claims(specs(&windows), lane).unwrap();
    dispatch(&mut job, &mut ledger, &marker);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    mutate_sql(&ledger);
    release.send(()).unwrap();
    assert_eq!(
        drain(&mut job, &mut ledger, &marker),
        Err(LedgerError::ReopenRequired.into())
    );
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    assert!(job.take_lane(&ledger).is_err());
    drop(job);
    drop(ledger);
    let reopened = root.open();
    let state = reopened.nonce_windows().unwrap();
    assert!(state.windows[&windows[0].id()].claimed_by(binding()));
    assert_eq!(state.windows[&windows[1].id()].used(), 0);
}
#[test]
fn tally_claim_async_revision_change_between_marker_effects_stops_before_consume() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let windows = windows(&mut ledger, &marker);
    let mut job = ledger
        .prepare_nonce_claims(specs(&windows), journal_worker::Reservation::new().unwrap())
        .unwrap();
    assert!(job.poll(&mut ledger, &marker).is_pending());
    let before = marker.calls.load(Ordering::SeqCst);
    mutate_sql(&ledger);
    assert_eq!(
        drain(&mut job, &mut ledger, &marker),
        Err(LedgerError::StaleProposal.into())
    );
    assert_eq!(marker.calls.load(Ordering::SeqCst), before);
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
}
#[test]
fn tally_claim_async_failed_append_recovers_only_unattributed_negative_evidence() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Marker::new();
    let windows = windows(&mut ledger, &marker);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = ledger.prepare_nonce_claims(specs(&windows), lane).unwrap();
    dispatch(&mut job, &mut ledger, &marker);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let layout = root.layout();
    let held = layout.log.with_extension("held");
    std::fs::rename(&layout.log, &held).unwrap();
    std::fs::create_dir(&layout.log).unwrap();
    release.send(()).unwrap();
    assert_eq!(
        drain(&mut job, &mut ledger, &marker),
        Err(LedgerError::ReopenRequired.into())
    );
    assert_eq!(
        drain(&mut job, &mut ledger, &marker),
        Err(LedgerError::ReopenRequired.into())
    );
    std::fs::remove_dir(&layout.log).unwrap();
    std::fs::rename(held, &layout.log).unwrap();
    drop(job);
    drop(ledger);
    let mut reopened = root.open();
    let recovered =
        nonce_windows::reconcile(&mut reopened, &marker, windows[0].id(), &windows[0].scope)
            .unwrap();
    assert_eq!(recovered.skipped, 1);
    assert!(recovered.claims.is_empty());
}
