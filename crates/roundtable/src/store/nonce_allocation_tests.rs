use super::*;
use crate::table::{
    member::OsEntropy,
    nonce_marker::{MarkerError, MarkerKey, MemoryMarker},
};
use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, Instant},
};
struct Root(std::path::PathBuf);
impl Root {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "allocation-effects-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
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
fn start(ledger: &Ledger, lane: journal_worker::Reservation) -> Allocation {
    let d = crate::motion::nonce_window::fixture();
    ledger
        .prepare_nonce_allocation(d.scope, d.salt, d.count, lane)
        .unwrap()
}
fn drain(
    job: &mut Allocation,
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
) -> Result<crate::motion::nonce_window::Descriptor, Error> {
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
fn mutate_sql(ledger: &Ledger) {
    ledger
        .connection()
        .execute_batch(
            "CREATE TEMP TABLE allocation_test(value); INSERT INTO allocation_test VALUES(1);",
        )
        .unwrap();
}
#[test]
fn tally_allocation_journal_gates_and_foreign_owner_preserve_original_request() {
    let root = Root::new();
    let mut ledger = root.open();
    let foreign_root = Root::new();
    let mut foreign = foreign_root.open();
    let marker = MemoryMarker::default();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = start(&ledger, lane);
    for _ in 0..4 {
        assert!(job.poll(&mut ledger, &marker).is_pending());
    }
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
    assert!(!job.ready());
    assert!(matches!(
        job.poll(&mut foreign, &marker),
        Poll::Ready(Err(Error::Store(LedgerError::ContextMismatch)))
    ));
    assert!(foreign.ensure_usable().is_ok());
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(job.poll(&mut ledger, &marker).is_pending());
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        marker
            .read(core::allocation_key(ledger.history_identity()))
            .unwrap(),
        Some(1)
    );
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
    release.send(()).unwrap();
    let descriptor = drain(&mut job, &mut ledger, &marker).unwrap();
    assert_eq!(
        ledger.nonce_windows().unwrap().windows[&descriptor.id()].descriptor,
        descriptor
    );
    assert_eq!(
        marker
            .read(core::window_key(ledger.history_identity(), descriptor.id()))
            .unwrap(),
        Some(0)
    );
    assert!(matches!(
        job.poll(&mut ledger, &marker),
        Poll::Ready(Err(Error::AllocationState))
    ));
}
#[test]
fn tally_allocation_stale_revision_refuses_before_marker_effect() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = MemoryMarker::default();
    let mut job = start(&ledger, journal_worker::Reservation::new().unwrap());
    mutate_sql(&ledger);
    assert!(matches!(
        job.poll(&mut ledger, &marker),
        Poll::Ready(Err(Error::Store(LedgerError::StaleProposal)))
    ));
    assert_eq!(
        marker
            .read(core::allocation_key(ledger.history_identity()))
            .unwrap(),
        None
    );
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
}
#[test]
fn tally_allocation_sql_mutation_during_append_is_not_adopted_as_permission() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = MemoryMarker::default();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = start(&ledger, lane);
    for _ in 0..4 {
        assert!(job.poll(&mut ledger, &marker).is_pending());
    }
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    mutate_sql(&ledger);
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let result = job.poll(&mut ledger, &marker);
        assert_eq!(
            marker
                .read(core::allocation_key(ledger.history_identity()))
                .unwrap(),
            Some(0),
            "SQL changed while the append was pending; no generation may be spent"
        );
        match result {
            Poll::Ready(result) => {
                assert_eq!(result, Err(Error::Store(LedgerError::ReopenRequired)));
                break;
            }
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
#[test]
fn tally_allocation_retains_original_history_lease_until_job_release() {
    let root = Root::new();
    let ledger = root.open();
    let job = start(&ledger, journal_worker::Reservation::new().unwrap());
    drop(ledger);
    assert!(matches!(
        Ledger::open(&root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    drop(job);
    let reopened = root.open();
    assert!(reopened.nonce_windows().unwrap().windows.is_empty());
}
struct Uncertain {
    inner: MemoryMarker,
    fail: AtomicBool,
}
impl NonceMarker for Uncertain {
    fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
        self.inner.bind_proposal(key, manifest)
    }
    fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
        self.inner.installation_binding(history)
    }
    fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
        self.inner.read(key)
    }
    fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
        self.inner.advance(key, value)
    }
    fn consume(&self, key: MarkerKey, expected: u64, value: u64) -> Result<(), MarkerError> {
        self.inner.consume(key, expected, value)?;
        if self.fail.swap(false, Ordering::AcqRel) {
            Err(MarkerError::Unavailable)
        } else {
            Ok(())
        }
    }
    fn remove(&self, key: MarkerKey) -> Result<(), MarkerError> {
        self.inner.remove(key)
    }
}
#[test]
fn tally_allocation_ambiguous_consume_is_sticky_and_spends_the_generation() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = Uncertain {
        inner: MemoryMarker::default(),
        fail: AtomicBool::new(true),
    };
    let mut job = start(&ledger, journal_worker::Reservation::new().unwrap());
    let error = Err(Error::Marker(MarkerError::Unavailable));
    assert_eq!(drain(&mut job, &mut ledger, &marker), error);
    assert_eq!(drain(&mut job, &mut ledger, &marker), error);
    assert!(ledger.nonce_windows().unwrap().windows.is_empty());
    let mut fresh = start(&ledger, journal_worker::Reservation::new().unwrap());
    assert_eq!(
        drain(&mut fresh, &mut ledger, &marker).unwrap().generation,
        2
    );
}
#[test]
fn tally_allocation_lost_append_completion_requires_explicit_reopen() {
    let root = Root::new();
    let mut ledger = root.open();
    let marker = MemoryMarker::default();
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut job = start(&ledger, lane);
    for _ in 0..4 {
        assert!(job.poll(&mut ledger, &marker).is_pending());
    }
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while !job.ready() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(job);
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(ledger);
    let reopened = root.open();
    assert!(reopened.nonce_windows().unwrap().allocation_initialized);
    assert!(reopened.nonce_windows().unwrap().windows.is_empty());
}

#[test]
fn tally_allocation_failed_journal_write_never_completes_or_reuses_spent_generation() {
    for target in 0..2 {
        let root = Root::new();
        let mut ledger = root.open();
        let marker = MemoryMarker::default();
        let (lane, observed, release) = journal_worker::Reservation::gated();
        let mut job = start(&ledger, lane);
        let until = Instant::now() + Duration::from_secs(3);
        let mut at = 0;
        loop {
            assert!(job.poll(&mut ledger, &marker).is_pending());
            if observed.try_recv().is_ok() {
                if at == target {
                    break;
                }
                at += 1;
                release.send(()).unwrap();
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
        let held = root.0.join("held-journal");
        std::fs::rename(root.layout().log, &held).unwrap();
        release.send(()).unwrap();
        assert_eq!(
            drain(&mut job, &mut ledger, &marker),
            Err(Error::Store(LedgerError::ReopenRequired))
        );
        assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
        std::fs::rename(&held, root.layout().log).unwrap();
        drop(job);
        drop(ledger);
        let mut reopened = root.open();
        assert!(reopened.nonce_windows().unwrap().windows.is_empty());
        let mut fresh = start(&reopened, journal_worker::Reservation::new().unwrap());
        assert_eq!(
            drain(&mut fresh, &mut reopened, &marker)
                .unwrap()
                .generation,
            1 + target
        );
    }
}
