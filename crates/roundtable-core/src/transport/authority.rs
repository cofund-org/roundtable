//! Shared live admission and completion ownership; no clocks, I/O or signing.
//! Hosts still enforce exact scope, deadlines and native storage leases. A
//! completion duty records admission before revoke, never durable completion.
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

const REVOKED: u64 = 1 << 63;
const MAX_ACTIVE: u64 = REVOKED - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    Revoked,
    Exhausted,
}

/// Clones share one revocation/admission linearization point. There is no
/// un-revoke operation and no deserialization into current authority.
#[derive(Clone)]
pub struct AdmissionGate(Arc<AtomicU64>);
impl Default for AdmissionGate {
    fn default() -> Self {
        Self::new()
    }
}
impl AdmissionGate {
    pub fn new() -> Self {
        Self(Arc::new(AtomicU64::new(0)))
    }
    pub fn is_current(&self) -> bool {
        self.0.load(Ordering::Acquire) & REVOKED == 0
    }
    pub fn in_flight(&self) -> u64 {
        self.0.load(Ordering::Acquire) & MAX_ACTIVE
    }

    /// True only for the first revoke, so the native host can run interruption
    /// callbacks once, outside all metadata/stream locks.
    pub fn revoke(&self) -> bool {
        self.0.fetch_or(REVOKED, Ordering::AcqRel) & REVOKED == 0
    }

    /// A host checks root/scope/current time both before and after admission,
    /// then crosses its actual invocation boundary without an intervening wait.
    pub fn admit(&self) -> Result<CompletionDuty, AdmissionError> {
        let mut state = self.0.load(Ordering::Acquire);
        loop {
            if state & REVOKED != 0 {
                return Err(AdmissionError::Revoked);
            }
            if state == MAX_ACTIVE {
                return Err(AdmissionError::Exhausted);
            }
            match self.0.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(CompletionDuty(self.clone())),
                Err(actual) => state = actual,
            }
        }
    }
}

/// Not Clone and not a signing permit. The owning adapter retains this value
/// until its actual invocation/completion obligation is finished. Dropping it
/// only releases the count; it cannot assert fsync, retract a write or un-revoke.
pub struct CompletionDuty(AdmissionGate);
impl Drop for CompletionDuty {
    fn drop(&mut self) {
        self.0 .0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Nonreusing volatile numeric IDs. Zero means permanently exhausted and is
/// never issued. A host must not persist these IDs as live authority or create
/// a replacement allocator within the same ID namespace.
pub struct GenerationCounter(AtomicU64);
impl Default for GenerationCounter {
    fn default() -> Self {
        Self::new()
    }
}
impl GenerationCounter {
    pub const fn new() -> Self {
        Self(AtomicU64::new(1))
    }
    pub fn allocate(&self) -> Option<u64> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n != 0).then(|| n.checked_add(1).unwrap_or(0))
            })
            .ok()
    }
}

/// One live root, with non-reusable incarnations. Distinct roots cannot accept
/// each other's captures even when their numeric incarnations happen to match.
pub struct RevocationRoot(Arc<AtomicU64>);
impl Default for RevocationRoot {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct RootEpoch {
    root: Arc<AtomicU64>,
    incarnation: u64,
}
impl RevocationRoot {
    pub fn new() -> Self {
        Self(Arc::new(AtomicU64::new(1)))
    }
    pub fn capture(&self) -> Option<RootEpoch> {
        let incarnation = self.0.load(Ordering::Acquire);
        (incarnation != 0).then(|| RootEpoch {
            root: Arc::clone(&self.0),
            incarnation,
        })
    }
    pub fn is_current(&self, epoch: &RootEpoch) -> bool {
        Arc::ptr_eq(&self.0, &epoch.root) && epoch.incarnation == self.0.load(Ordering::Acquire)
    }
    pub fn retire(&self) {
        // Saturation is a terminal tombstone, not an incarnation that may issue
        // new authority. Every previously captured nonzero epoch then refuses.
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n != 0).then(|| n.checked_add(1).unwrap_or(0))
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoke_keeps_admitted_duties_and_cannot_be_undone_by_completion() {
        let gate = AdmissionGate::new();
        let first = gate.admit().unwrap();
        let second = gate.admit().unwrap();
        assert_eq!(gate.in_flight(), 2);
        assert!(gate.revoke());
        assert!(!gate.revoke());
        assert!(matches!(gate.admit(), Err(AdmissionError::Revoked)));
        drop(first);
        assert_eq!(gate.in_flight(), 1);
        assert!(!gate.is_current());
        drop(second);
        assert_eq!(gate.in_flight(), 0);
        assert!(!gate.is_current());
        assert!(matches!(gate.admit(), Err(AdmissionError::Revoked)));
    }

    #[test]
    fn raced_begin_and_revoke_share_one_order_and_keep_the_winning_duty() {
        for _ in 0..64 {
            let gate = AdmissionGate::new();
            let barrier = Arc::new(std::sync::Barrier::new(3));
            let a = gate.clone();
            let b = gate.clone();
            let ab = Arc::clone(&barrier);
            let bb = Arc::clone(&barrier);
            let duty = std::thread::scope(|scope| {
                let enter = scope.spawn(move || {
                    ab.wait();
                    let result = a.admit();
                    ab.wait();
                    result
                });
                let revoke = scope.spawn(move || {
                    bb.wait();
                    b.revoke();
                    bb.wait();
                });
                barrier.wait();
                barrier.wait();
                assert!(!gate.is_current());
                assert!(matches!(gate.admit(), Err(AdmissionError::Revoked)));
                revoke.join().unwrap();
                enter.join().unwrap().ok()
            });
            assert_eq!(gate.in_flight(), u64::from(duty.is_some()));
            drop(duty);
            assert_eq!(gate.in_flight(), 0);
            assert!(!gate.is_current());
        }
    }

    #[test]
    fn active_count_exhaustion_never_overwrites_revocation_or_wraps() {
        let gate = AdmissionGate::new();
        gate.0.store(MAX_ACTIVE, Ordering::Release);
        assert!(matches!(gate.admit(), Err(AdmissionError::Exhausted)));
        assert_eq!(gate.in_flight(), MAX_ACTIVE);
        assert!(gate.is_current());
        gate.revoke();
        assert!(matches!(gate.admit(), Err(AdmissionError::Revoked)));
        assert_eq!(gate.in_flight(), MAX_ACTIVE);
    }

    #[test]
    fn generation_exhaustion_is_permanent_and_concurrent_allocations_are_unique() {
        let end = GenerationCounter(AtomicU64::new(u64::MAX));
        assert_eq!(end.allocate(), Some(u64::MAX));
        assert_eq!(end.allocate(), None);
        assert_eq!(end.allocate(), None);
        let counter = GenerationCounter::new();
        let batches = std::thread::scope(|scope| {
            let handles = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        (0..256)
                            .map(|_| counter.allocate().unwrap())
                            .collect::<Vec<_>>()
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        let unique = batches
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), 2048);
        assert_eq!(unique.first(), Some(&1));
        assert_eq!(unique.last(), Some(&2048));
    }

    #[test]
    fn root_retirement_rejects_old_and_foreign_epochs_without_reusing_exhaustion() {
        let root = RevocationRoot::new();
        let old = root.capture().unwrap();
        assert!(!RevocationRoot::new().is_current(&old));
        root.retire();
        assert!(!root.is_current(&old));
        assert!(root.is_current(&root.capture().unwrap()));
        root.0.store(u64::MAX, Ordering::Release);
        let last = root.capture().unwrap();
        root.retire();
        root.retire();
        assert!(!root.is_current(&last));
        assert!(root.capture().is_none());
    }
}
