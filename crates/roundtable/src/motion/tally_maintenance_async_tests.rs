//! Original store, durable tombstone, marker and public-proof obligations.
use super::*;
use crate::{
    store::orderings::{journal_worker, LedgerError},
    table::tally_supply::{Error, MaintenanceFlight, MaintenanceRequest, Step},
};
use std::{
    sync::Mutex,
    task::Poll,
    time::{Duration, Instant},
};

fn retire(f: &mut NoticeFixture) -> MaintenanceRequest {
    match f
        .owner
        .prepare_retirement(&mut f.ledger, &f.marker, f.offer.header.id().unwrap())
        .unwrap()
    {
        Step::Maintenance(work) => work,
        Step::Ready(()) => panic!("expected a new retirement"),
    }
}
fn clean(f: &NoticeFixture) -> MaintenanceRequest {
    match f.owner.prepare_cleanup(&f.ledger, &f.policy, 1).unwrap() {
        Step::Maintenance(work) => work,
        Step::Ready(_) => panic!("expected confirmed cleanup"),
    }
}
fn key(f: &NoticeFixture) -> MarkerKey {
    MarkerKey {
        history: crate::motion::nonce_window::digest(
            b"consumption-marker",
            &f.ledger.history_identity(),
        ),
        stream: f.ledger.tally_supply().unwrap().windows[&f.offer.header.id().unwrap()].allocation,
    }
}
fn drain(
    flight: &mut MaintenanceFlight,
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
) -> Result<(), Error> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match flight.poll(ledger, Some(marker)) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn tally_maintenance_async_plan_requires_original_opening_and_exact_revision() {
    for cleanup in [false, true] {
        for change in ["sql", "reopen", "foreign", "closed"] {
            let mut f = NoticeFixture::new();
            if cleanup {
                f.retire();
            }
            let mut other = NoticeFixture::new();
            let k = key(&f);
            let before_marker = f.marker.read(k).unwrap();
            let before = f.ledger.tally_supply().unwrap();
            let work = if cleanup { clean(&f) } else { retire(&mut f) };
            match change {
                "sql" => {
                    // Even an unrelated committed SQL row invalidates the captured revision.
                    f.ledger.connection().execute_batch("CREATE TABLE maintenance_test(x); INSERT INTO maintenance_test VALUES(1);").unwrap();
                }
                "reopen" => f.reopen(),
                "closed" => f.owner.close(),
                "foreign" => {}
                _ => unreachable!(),
            }
            let ledger = if change == "foreign" {
                &mut other.ledger
            } else {
                &mut f.ledger
            };
            let barriers = ledger.barriers().count();
            let result = work.dispatch(
                ledger,
                &f.marker,
                journal_worker::Reservation::new().unwrap(),
            );
            assert!(
                matches!(
                    result,
                    Err(Error::Closed | Error::Storage(LedgerError::StaleProposal))
                ),
                "{cleanup} {change}"
            );
            assert_eq!(ledger.barriers().count(), barriers);
            assert_eq!(f.marker.read(k).unwrap(), before_marker);
            assert_eq!(f.ledger.tally_supply().unwrap(), before);
        }
    }
}

#[test]
fn tally_maintenance_async_retirement_waits_for_receipt_then_finishes_after_owner_loss() {
    let mut f = NoticeFixture::new();
    let id = f.offer.header.id().unwrap();
    let k = key(&f);
    let before = f.marker.read(k).unwrap();
    assert_eq!(before, Some(0));
    let barriers = f.ledger.barriers().count();
    let work = retire(&mut f);
    assert_eq!(
        f.ledger.barriers().count(),
        barriers,
        "planning must not append"
    );
    assert!(!f.ledger.tally_supply().unwrap().windows[&id].retired);
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut flight = work.dispatch(&mut f.ledger, &f.marker, lane).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let mut other = NoticeFixture::new();
    assert!(matches!(
        flight.poll(&mut other.ledger, Some(&f.marker)),
        Poll::Ready(Err(Error::Storage(LedgerError::ContextMismatch)))
    ));
    assert!(matches!(
        flight.poll(&mut f.ledger, Some(&f.marker)),
        Poll::Pending
    ));
    assert_eq!(
        f.marker.read(k).unwrap(),
        before,
        "the marker must wait for durable retirement"
    );
    f.owner.close();
    release.send(()).unwrap();
    drain(&mut flight, &mut f.ledger, &f.marker).unwrap();
    assert!(f.ledger.tally_supply().unwrap().windows[&id].retired);
    assert_eq!(f.marker.read(k).unwrap(), None);
    assert!(!f
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&k.stream));
    assert!(matches!(
        flight.poll(&mut f.ledger, Some(&f.marker)),
        Poll::Ready(Err(_))
    ));
}

#[test]
fn tally_maintenance_async_failed_retirement_preserves_marker_and_requires_reopen() {
    let mut f = NoticeFixture::new();
    let id = f.offer.header.id().unwrap();
    let k = key(&f);
    let before = f.marker.read(k).unwrap();
    let layout = f.root.layout();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut flight = retire(&mut f)
        .dispatch(&mut f.ledger, &f.marker, lane)
        .unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let held = f.root.0.join("held-journal");
    std::fs::rename(&layout.log, &held).unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        drain(&mut flight, &mut f.ledger, &f.marker),
        Err(Error::Storage(LedgerError::ReopenRequired))
    ));
    assert_eq!(f.marker.read(k).unwrap(), before);
    assert!(matches!(
        f.ledger.tally_supply(),
        Err(LedgerError::ReopenRequired)
    ));
    std::fs::rename(held, &layout.log).unwrap();
    drop(flight);
    f.reopen();
    assert!(!f.ledger.tally_supply().unwrap().windows[&id].retired);
    assert!(f
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&k.stream));
}

#[test]
fn tally_maintenance_async_abandoned_retirement_keeps_lease_and_durable_tombstone() {
    let mut f = NoticeFixture::new();
    let id = f.offer.header.id().unwrap();
    let k = key(&f);
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let flight = retire(&mut f)
        .dispatch(&mut f.ledger, &f.marker, lane)
        .unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(flight);
    f.owner.close();
    let spare = Ledger::open(&StoreLayout::beside(&f.root.0, "spare"), &mut OsEntropy).unwrap();
    drop(std::mem::replace(&mut f.ledger, spare));
    assert!(matches!(
        Ledger::open(&f.root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match Ledger::open(&f.root.layout(), &mut OsEntropy) {
            Ok(ledger) => {
                f.ledger = ledger;
                break;
            }
            Err(crate::store::open::OpenRefusal::AlreadyLeased) => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("unexpected reopen: {e:?}"),
        }
    }
    assert!(f.ledger.tally_supply().unwrap().windows[&id].retired);
    assert_eq!(
        f.marker.read(k).unwrap(),
        Some(0),
        "no receipt owner finished marker work"
    );
    let fresh = Owner::new(&mut SequenceEntropy(90)).unwrap();
    let Step::Maintenance(work) = fresh
        .prepare_retirement(&mut f.ledger, &f.marker, id)
        .unwrap()
    else {
        panic!("recovery must retain the marker/journal stages");
    };
    assert_eq!(
        f.marker.read(k).unwrap(),
        Some(0),
        "planning cannot finish marker work"
    );
    let mut flight = work
        .dispatch(
            &mut f.ledger,
            &f.marker,
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    drain(&mut flight, &mut f.ledger, &f.marker).unwrap();
    assert_eq!(f.marker.read(k).unwrap(), None);
    assert!(!f
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&k.stream));
    assert!(fresh
        .advertisable(
            &f.ledger,
            &f.marker,
            id,
            &f.policy,
            &chain_view(100, &[100])
        )
        .unwrap()
        .is_none());
}

#[test]
fn tally_maintenance_async_cleanup_waits_for_confirmed_latest_omission() {
    let mut f = NoticeFixture::new();
    let id = f.offer.header.id().unwrap();
    let mut flight = retire(&mut f)
        .dispatch(
            &mut f.ledger,
            &f.marker,
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    drain(&mut flight, &mut f.ledger, &f.marker).unwrap();
    assert!(matches!(
        f.owner.prepare_cleanup(&f.ledger, &f.policy, 1).unwrap(),
        Step::Ready(0)
    ));
    let cp = f
        .owner
        .next_checkpoint(
            &f.ledger,
            &f.policy,
            1,
            &[],
            1_700_000_010,
            &mut SequenceEntropy(60),
        )
        .unwrap();
    let event = original(&f.policy, &cp, &f.rig.owners[1]);
    f.ledger.prepare_tally_checkpoint(&event).unwrap();
    assert!(matches!(
        f.owner.prepare_cleanup(&f.ledger, &f.policy, 1).unwrap(),
        Step::Ready(0)
    ));
    f.ledger
        .record_tally_confirmation((f.policy.id().unwrap(), f.policy.roster[1].0), event.id())
        .unwrap();
    let work = clean(&f);
    let cp = f
        .owner
        .next_checkpoint(
            &f.ledger,
            &f.policy,
            1,
            &[],
            1_700_000_020,
            &mut SequenceEntropy(80),
        )
        .unwrap();
    f.ledger
        .prepare_tally_checkpoint(&original(&f.policy, &cp, &f.rig.owners[1]))
        .unwrap();
    assert!(matches!(
        work.dispatch(
            &mut f.ledger,
            &f.marker,
            journal_worker::Reservation::new().unwrap()
        ),
        Err(Error::Storage(LedgerError::StaleProposal))
    ));
    assert!(matches!(
        f.owner.prepare_cleanup(&f.ledger, &f.policy, 1).unwrap(),
        Step::Ready(0)
    ));
    assert!(f.ledger.tally_supply().unwrap().windows.contains_key(&id));
}

#[test]
fn tally_maintenance_async_cleanup_failure_keeps_proofs_and_can_resume_after_reopen() {
    for failed in [false, true] {
        let mut f = NoticeFixture::new();
        let id = f.offer.header.id().unwrap();
        let k = key(&f);
        f.retire();
        let before = f.ledger.tally_supply().unwrap().notices[&id].clone();
        let work = clean(&f);
        let (lane, observed, release) = journal_worker::Reservation::gated_once();
        let mut flight = work.dispatch(&mut f.ledger, &f.marker, lane).unwrap();
        wait_for_append(&mut flight, &mut f.ledger, &f.marker, &observed);
        assert_eq!(f.marker.read(k).unwrap(), None);
        assert!(matches!(f.ledger.tally_supply(), Err(LedgerError::Pending)));
        let held = f.root.0.join("held-journal");
        if failed {
            std::fs::rename(f.root.layout().log, &held).unwrap();
        }
        f.owner.close();
        release.send(()).unwrap();
        let result = drain(&mut flight, &mut f.ledger, &f.marker);
        if failed {
            assert!(matches!(
                result,
                Err(Error::Storage(LedgerError::ReopenRequired))
            ));
            std::fs::rename(&held, f.root.layout().log).unwrap();
        } else {
            result.unwrap();
        }
        drop(flight);
        f.reopen();
        assert_eq!(
            f.ledger.tally_supply().unwrap().windows.contains_key(&id),
            failed
        );
        assert_eq!(f.ledger.tally_supply().unwrap().notices[&id], before);
        assert!(f.ledger.tally_checkpoint_event(&before.activation).is_ok());
        assert!(f.ledger.tally_checkpoint_event(&before.retirement).is_ok());
        assert!(!f
            .ledger
            .nonce_windows()
            .unwrap()
            .windows
            .contains_key(&k.stream));
        if failed {
            f.owner = Owner::new(&mut SequenceEntropy(90)).unwrap();
            let mut flight = clean(&f)
                .dispatch(
                    &mut f.ledger,
                    &f.marker,
                    journal_worker::Reservation::new().unwrap(),
                )
                .unwrap();
            drain(&mut flight, &mut f.ledger, &f.marker).unwrap();
        }
        assert!(!f.ledger.tally_supply().unwrap().windows.contains_key(&id));
        assert_eq!(f.ledger.tally_supply().unwrap().notices[&id], before);
        assert_eq!(
            f.queue().len(),
            2,
            "cleanup must preserve the public proof obligation"
        );
    }
}

fn wait_for_append(
    flight: &mut MaintenanceFlight,
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    observed: &std::sync::mpsc::Receiver<()>,
) {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(flight.poll(ledger, Some(marker)).is_pending());
        if observed.try_recv().is_ok() {
            return;
        }
        assert!(Instant::now() < until, "append boundary was not reached");
        std::thread::sleep(Duration::from_millis(1));
    }
}

struct TracedMarker<'a> {
    inner: &'a dyn NonceMarker,
    calls: Mutex<Vec<&'static str>>,
    fail: Option<&'static str>,
}
impl<'a> TracedMarker<'a> {
    fn new(inner: &'a dyn NonceMarker, fail: Option<&'static str>) -> Self {
        Self {
            inner,
            calls: Mutex::new(Vec::new()),
            fail,
        }
    }
    fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
    fn completed(
        &self,
        action: &'static str,
    ) -> Result<(), crate::table::nonce_marker::MarkerError> {
        self.calls.lock().unwrap().push(action);
        if self.fail == Some(action) {
            Err(crate::table::nonce_marker::MarkerError::Unavailable)
        } else {
            Ok(())
        }
    }
}
impl NonceMarker for TracedMarker<'_> {
    fn installation_binding(
        &self,
        history: [u8; 32],
    ) -> Result<[u8; 32], crate::table::nonce_marker::MarkerError> {
        self.completed("installation")?;
        self.inner.installation_binding(history)
    }
    fn bind_proposal(
        &self,
        key: MarkerKey,
        manifest: [u8; 32],
    ) -> Result<(), crate::table::nonce_marker::MarkerError> {
        self.completed("bind")?;
        self.inner.bind_proposal(key, manifest)
    }
    fn read(&self, key: MarkerKey) -> Result<Option<u64>, crate::table::nonce_marker::MarkerError> {
        self.completed("read")?;
        self.inner.read(key)
    }
    fn advance(
        &self,
        key: MarkerKey,
        value: u64,
    ) -> Result<(), crate::table::nonce_marker::MarkerError> {
        assert_eq!(
            value,
            1 << 32,
            "retirement must never recreate an empty marker"
        );
        self.inner.advance(key, value)?;
        self.completed("park")
    }
    fn consume(
        &self,
        _key: MarkerKey,
        _expected: u64,
        _value: u64,
    ) -> Result<(), crate::table::nonce_marker::MarkerError> {
        panic!("negative-state work cannot claim a nonce")
    }
    fn remove(&self, key: MarkerKey) -> Result<(), crate::table::nonce_marker::MarkerError> {
        self.inner.remove(key)?;
        self.completed("remove")
    }
}
fn one_turn(
    flight: &mut MaintenanceFlight,
    ledger: &mut Ledger,
    marker: &TracedMarker<'_>,
) -> Poll<Result<(), Error>> {
    let before = marker.count();
    let result = flight.poll(ledger, Some(marker));
    assert!(
        marker.count() - before <= 1,
        "at most one native marker operation per completion turn"
    );
    result
}
#[test]
fn tally_maintenance_async_each_nonce_append_and_marker_has_its_own_turn() {
    let mut f = NoticeFixture::new();
    let id = f.offer.header.id().unwrap();
    let k = key(&f);
    let work = retire(&mut f);
    let marker = TracedMarker::new(&f.marker, None);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = work.dispatch(&mut f.ledger, &marker, lane).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(marker.count(), 0);
    assert!(!flight.ready());
    release.send(()).unwrap();
    for stage in ["retired", "cleaned"] {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            assert!(one_turn(&mut flight, &mut f.ledger, &marker).is_pending());
            if observed.try_recv().is_ok() {
                break;
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!flight.ready());
        assert_eq!(f.ledger.tally_supply(), Err(LedgerError::Pending));
        if stage == "retired" {
            assert_eq!(
                *marker.calls.lock().unwrap(),
                ["installation", "read", "park"]
            );
            assert_eq!(f.marker.read(k).unwrap(), Some(1 << 32));
        } else {
            assert_eq!(
                *marker.calls.lock().unwrap(),
                ["installation", "read", "park", "remove"]
            );
            assert_eq!(f.marker.read(k).unwrap(), None);
        }
        release.send(()).unwrap();
    }
    drain(&mut flight, &mut f.ledger, &marker).unwrap();
    assert!(f.ledger.tally_supply().unwrap().windows[&id].retired);
    assert!(!f
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&k.stream));
}
fn changed_sql(ledger: &Ledger) {
    ledger
        .connection()
        .execute_batch(
            "CREATE TEMP TABLE retirement_revision(x); INSERT INTO retirement_revision VALUES(1);",
        )
        .unwrap();
}
#[test]
fn tally_maintenance_async_sql_change_during_tombstone_blocks_all_marker_work() {
    let mut f = NoticeFixture::new();
    let k = key(&f);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let work = retire(&mut f);
    let marker = TracedMarker::new(&f.marker, None);
    let mut flight = work.dispatch(&mut f.ledger, &marker, lane).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    changed_sql(&f.ledger);
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let result = flight.poll(&mut f.ledger, Some(&marker));
        assert_eq!(
            marker.count(),
            0,
            "changed SQL cannot be blessed by our append receipt"
        );
        match result {
            Poll::Ready(result) => {
                assert_eq!(result, Err(Error::Storage(LedgerError::ReopenRequired)));
                break;
            }
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    assert_eq!(marker.count(), 0);
    assert_eq!(f.marker.read(k).unwrap(), Some(0));
    assert_eq!(f.ledger.tally_supply(), Err(LedgerError::ReopenRequired));
}
#[test]
fn tally_maintenance_async_stale_between_marker_turns_never_removes_recovery_state() {
    let mut f = NoticeFixture::new();
    let k = key(&f);
    let work = retire(&mut f);
    let marker = TracedMarker::new(&f.marker, None);
    let mut flight = work
        .dispatch(
            &mut f.ledger,
            &marker,
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while f.marker.read(k).unwrap() != Some(1 << 32) {
        assert!(one_turn(&mut flight, &mut f.ledger, &marker).is_pending());
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(f.ledger.nonce_windows().unwrap().windows[&k.stream]
        .retired
        .is_none());
    changed_sql(&f.ledger);
    assert_eq!(
        one_turn(&mut flight, &mut f.ledger, &marker),
        Poll::Ready(Err(Error::Storage(LedgerError::StaleProposal)))
    );
    assert_eq!(
        one_turn(&mut flight, &mut f.ledger, &marker),
        Poll::Ready(Err(Error::Storage(LedgerError::StaleProposal)))
    );
    assert_eq!(f.marker.read(k).unwrap(), Some(1 << 32));
    assert_eq!(
        *marker.calls.lock().unwrap(),
        ["installation", "read", "park"]
    );
    assert_eq!(f.ledger.tally_supply(), Err(LedgerError::ReopenRequired));
}
#[test]
fn tally_maintenance_async_ambiguous_marker_changes_are_sticky_and_recover_negative_facts() {
    for fail in ["park", "remove"] {
        let mut f = NoticeFixture::new();
        let id = f.offer.header.id().unwrap();
        let k = key(&f);
        let work = retire(&mut f);
        let marker = TracedMarker::new(&f.marker, Some(fail));
        let mut flight = work
            .dispatch(
                &mut f.ledger,
                &marker,
                journal_worker::Reservation::new().unwrap(),
            )
            .unwrap();
        assert_eq!(
            drain(&mut flight, &mut f.ledger, &marker),
            Err(Error::Marker)
        );
        let calls = marker.count();
        assert_eq!(
            flight.poll(&mut f.ledger, Some(&marker)),
            Poll::Ready(Err(Error::Marker))
        );
        assert_eq!(
            marker.count(),
            calls,
            "never retry an ambiguous invocation on this operation"
        );
        assert!(f.ledger.tally_supply().unwrap().windows[&id].retired);
        let allocation = f.ledger.nonce_windows().unwrap().windows[&k.stream].clone();
        assert_eq!(allocation.retired.is_some(), fail == "remove");
        assert_eq!(
            f.marker.read(k).unwrap(),
            if fail == "park" { Some(1 << 32) } else { None }
        );
        drop(marker);
        drop(flight);
        f.reopen();
        f.owner = Owner::new(&mut SequenceEntropy(90)).unwrap();
        f.owner.retire(&mut f.ledger, &f.marker, id).unwrap();
        assert_eq!(f.marker.read(k).unwrap(), None);
        assert!(!f
            .ledger
            .nonce_windows()
            .unwrap()
            .windows
            .contains_key(&k.stream));
        assert_eq!(
            f.ledger.nonce_windows().unwrap().last_generation,
            allocation.descriptor.generation
        );
    }
}
#[test]
fn tally_maintenance_async_missing_marker_is_never_initialized_during_retirement() {
    let mut f = NoticeFixture::new();
    let k = key(&f);
    f.marker.remove(k).unwrap();
    let work = retire(&mut f);
    let marker = TracedMarker::new(&f.marker, None);
    let mut flight = work
        .dispatch(
            &mut f.ledger,
            &marker,
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    drain(&mut flight, &mut f.ledger, &marker).unwrap();
    assert_eq!(
        *marker.calls.lock().unwrap(),
        ["installation", "read", "remove"]
    );
    assert_eq!(f.marker.read(k).unwrap(), None);
    assert!(!f
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&k.stream));
}

#[test]
fn tally_maintenance_async_between_effects_retains_lease_and_rejects_another_opening() {
    let mut f = NoticeFixture::new();
    let id = f.offer.header.id().unwrap();
    let k = key(&f);
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut flight = retire(&mut f)
        .dispatch(&mut f.ledger, &f.marker, lane)
        .unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(flight.poll(&mut f.ledger, Some(&f.marker)).is_pending());
        if f.ledger
            .tally_supply()
            .is_ok_and(|s| s.windows[&id].retired)
        {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(flight.ready(), "next marker phase needs no journal result");
    assert_eq!(f.marker.read(k).unwrap(), Some(0));
    let spare = Ledger::open(&StoreLayout::beside(&f.root.0, "spare"), &mut OsEntropy).unwrap();
    drop(std::mem::replace(&mut f.ledger, spare));
    assert!(matches!(
        Ledger::open(&f.root.layout(), &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    assert_eq!(
        flight.poll(&mut f.ledger, Some(&f.marker)),
        Poll::Ready(Err(Error::Storage(LedgerError::ContextMismatch)))
    );
    assert_eq!(f.marker.read(k).unwrap(), Some(0));
    drop(flight);
    f.ledger = Ledger::open(&f.root.layout(), &mut OsEntropy).unwrap();
    f.owner = Owner::new(&mut SequenceEntropy(90)).unwrap();
    f.owner.retire(&mut f.ledger, &f.marker, id).unwrap();
    assert_eq!(f.marker.read(k).unwrap(), None);
    assert!(!f
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&k.stream));
}

#[path = "tally_orphan_cleanup_tests.rs"]
mod orphan;
