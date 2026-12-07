//! Retained payload credit. The allocation's last owner returns credit, not
//! an EOSE, queue dequeue or callback that may leave copies alive elsewhere.

use super::policy;
use crate::clock::Instant;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Used {
    total: usize,
    pages: usize,
}

#[derive(Clone, Default)]
pub(crate) struct Memory(Arc<Mutex<Used>>);
pub(crate) struct Reservation {
    memory: Memory,
    bytes: AtomicUsize,
    page: bool,
    tracking: Mutex<PageTracking>,
}
impl Reservation {
    /// Whether this is a prepaid history page rather than one message's credit.
    pub(crate) fn is_page(&self) -> bool {
        self.page
    }
}
static NEXT_PAGE: AtomicU64 = AtomicU64::new(1);
#[derive(Default)]
struct PageTracking {
    id: u64,
    generation: u64,
    issued: usize,
    committed: usize,
    claimed: usize,
    ready: Option<Instant>,
    retired: bool,
}
/// State of a credited finite response, independent of its wire subscription.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageState {
    /// Waiting for the relay's stored prefix.
    Receiving,
    /// A complete stored prefix awaits an owner claim.
    Ready,
    /// A consumer retains part of this response.
    Claimed,
    /// Every retained result was processed and acknowledged after its commit.
    Committed,
    /// Some response was discarded; it cannot establish coverage.
    RetiredIncomplete,
}
impl Reservation {
    pub(crate) fn bind_page(&self, generation: u64) {
        if self.page {
            if let Ok(mut t) = self.tracking.lock() {
                t.generation = generation;
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn ready(&self, now: Instant) {
        if self.page {
            if let Ok(mut t) = self.tracking.lock() {
                t.ready.get_or_insert(now);
            }
        }
    }
    /// Called only after routing the terminal EOSE and closing this prefix to
    /// further deliveries. Return capacity for slots that never arrived; each
    /// issued envelope, including EOSE, keeps a worst-case message slot. Clones,
    /// commit receipts and semantic completeness do not release that remainder.
    pub(crate) fn finish_prefix(&self, now: Instant) {
        if !self.page {
            return;
        }
        let issued = match self.tracking.lock() {
            Ok(mut tracking) => {
                tracking.ready.get_or_insert(now);
                tracking.issued
            }
            Err(_) => return,
        };
        let Some(retained) = policy::page_bytes(issued) else {
            // A full page plus EOSE exceeds PAGE_EVENTS; keep its original
            // reservation, whose metadata allowance already covers EOSE.
            return;
        };
        let Ok(mut used) = self.memory.0.lock() else {
            return;
        };
        let old = self.bytes.load(Ordering::Relaxed);
        if retained < old {
            self.bytes.store(retained, Ordering::Relaxed);
            used.total -= old - retained;
            used.pages -= old - retained;
        }
    }

    pub(crate) fn retire(&self) {
        if self.page {
            if let Ok(mut t) = self.tracking.lock() {
                t.retired = true;
            }
        }
    }
    pub(crate) fn ready_expired(&self, now: Instant) -> bool {
        self.page
            && self
                .tracking
                .lock()
                .map(|t| {
                    !t.retired
                        && t.claimed == 0
                        && t.issued > t.committed
                        && t.ready.is_some_and(|at| {
                            now.saturating_duration_since(at) >= policy::PAGE_READY_RETENTION
                        })
                })
                .unwrap_or(false)
    }
    fn state(&self) -> Option<PageState> {
        if !self.page {
            return None;
        }
        self.tracking.lock().ok().map(|t| {
            if t.retired {
                PageState::RetiredIncomplete
            } else if t.ready.is_some() && t.committed == t.issued {
                PageState::Committed
            } else if t.claimed > 0 {
                PageState::Claimed
            } else if t.ready.is_some() {
                PageState::Ready
            } else {
                PageState::Receiving
            }
        })
    }
}
struct Delivery {
    reservation: Arc<Reservation>,
    claimed: AtomicBool,
    committed: AtomicBool,
}
impl Delivery {
    fn new(reservation: Arc<Reservation>) -> Arc<Self> {
        if reservation.page {
            if let Ok(mut t) = reservation.tracking.lock() {
                t.issued += 1;
            }
        }
        Arc::new(Self {
            reservation,
            claimed: AtomicBool::new(false),
            committed: AtomicBool::new(false),
        })
    }
    fn claim(&self) {
        if self.reservation.page && !self.claimed.swap(true, Ordering::AcqRel) {
            if let Ok(mut t) = self.reservation.tracking.lock() {
                t.claimed += 1;
            }
        }
    }
    fn commit(&self, id: u64, generation: u64) -> bool {
        let Ok(mut t) = self.reservation.tracking.lock() else {
            return false;
        };
        if t.id != id || t.generation != generation {
            return false;
        }
        if !self.committed.swap(true, Ordering::AcqRel) {
            t.committed += 1;
        }
        !t.retired
    }
}
impl Drop for Delivery {
    fn drop(&mut self) {
        if self.reservation.page {
            if let Ok(mut t) = self.reservation.tracking.lock() {
                if self.claimed.load(Ordering::Acquire) {
                    t.claimed = t.claimed.saturating_sub(1);
                }
                if !self.committed.load(Ordering::Acquire) {
                    t.retired = true;
                }
            }
        }
    }
}

impl Memory {
    pub fn reserve(&self, bytes: usize, page: bool) -> Option<Arc<Reservation>> {
        let mut used = self.0.lock().ok()?;
        let total = used.total.checked_add(bytes)?;
        let pages = used.pages.checked_add(if page { bytes } else { 0 })?;
        if total > policy::PROCESS_BYTES || pages > policy::PAGE_POOL_BYTES {
            return None;
        }
        used.total = total;
        used.pages = pages;
        Some(Arc::new(Reservation {
            memory: self.clone(),
            bytes: AtomicUsize::new(bytes),
            page,
            tracking: Mutex::new(PageTracking {
                id: NEXT_PAGE.fetch_add(1, Ordering::AcqRel),
                ..Default::default()
            }),
        }))
    }
    pub fn used(&self) -> (usize, usize) {
        self.0
            .lock()
            .map(|used| (used.total, used.pages))
            .unwrap_or((policy::PROCESS_BYTES, policy::PAGE_POOL_BYTES))
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut used) = self.memory.0.lock() {
            used.total -= *self.bytes.get_mut();
            if self.page {
                used.pages -= *self.bytes.get_mut();
            }
        }
    }
}

/// Immutable payload with the allocation's credit attached. Consumers may
/// borrow or clone it; neither operation prematurely releases memory credit.
#[derive(Clone)]
pub struct Envelope {
    bytes: Arc<[u8]>,
    delivery: Arc<Delivery>,
}
/// Retained credit transferred from raw protocol bytes into an admitted batch.
/// Dropping this token is safe only after that batch is committed or discarded.
#[derive(Clone)]
pub struct MemoryCredit(Arc<Delivery>);
impl MemoryCredit {
    /// Acknowledge only after durable ingestion, or explicit ordered ephemeral
    /// observer validation. This is idempotent and cannot free retained copies.
    pub fn committed(&self) {
        if let Some((id, generation)) = self.page_identity() {
            self.page_committed(id, generation);
        }
    }
    /// Drop completion authority when any retained result was not processed.
    /// Its actual memory remains reserved until all consumers release it.
    pub fn retire_incomplete(&self) {
        self.0.reservation.retire();
    }
    /// The exact credited page and owner incarnation carried by this result.
    pub fn page_identity(&self) -> Option<(u64, u64)> {
        if !self.0.reservation.page {
            return None;
        }
        self.0
            .reservation
            .tracking
            .lock()
            .ok()
            .map(|t| (t.id, t.generation))
    }
    /// Reject stale acknowledgement identifiers without advancing the page.
    pub fn page_committed(&self, id: u64, owner_generation: u64) -> bool {
        self.0.commit(id, owner_generation)
    }
    /// Current page state; ordinary live/control messages have no page state.
    pub fn page_state(&self) -> Option<PageState> {
        self.0.reservation.state()
    }
}
impl std::fmt::Debug for MemoryCredit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryCredit")
    }
}
impl Envelope {
    #[cfg(test)]
    pub(crate) fn test_page(messages: &[Vec<u8>]) -> Vec<Self> {
        let page = Memory::default()
            .reserve(messages.iter().map(Vec::len).sum(), true)
            .unwrap();
        page.bind_page(1);
        let envelopes = messages
            .iter()
            .map(|bytes| Self::new(bytes, page.clone()))
            .collect();
        page.ready(Instant::now());
        envelopes
    }

    pub(crate) fn new(bytes: &[u8], reservation: Arc<Reservation>) -> Self {
        Self {
            bytes: Arc::from(bytes),
            delivery: Delivery::new(reservation),
        }
    }
    /// Borrow the original bytes while their retained-memory credit is held.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn into_credit(self) -> MemoryCredit {
        self.delivery.claim();
        MemoryCredit(self.delivery)
    }
    pub(crate) fn claim(&self) {
        self.delivery.claim();
    }
    pub(crate) fn belongs_to(&self, page: &Arc<Reservation>) -> bool {
        Arc::ptr_eq(&self.delivery.reservation, page)
    }
    /// Whether this message was admitted on a prepaid history page.
    pub(crate) fn is_page(&self) -> bool {
        self.delivery.reservation.page
    }
}
impl std::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Envelope")
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_prefix_keeps_all_received_allocations_until_the_last_credit_drops() {
        let memory = Memory::default();
        let maximum = policy::page_bytes(policy::PAGE_EVENTS).unwrap();
        let first = memory.reserve(maximum, true).unwrap();
        let second = memory.reserve(maximum, true).unwrap();
        first.bind_page(7);
        let event = Envelope::new(
            &vec![1; super::super::super::grammar::MAX_EVENT_BYTES],
            first.clone(),
        );
        let credit = event.clone().into_credit();
        credit.committed();
        assert!(
            memory.reserve(maximum, true).is_none(),
            "commit freed an unfinished prefix"
        );
        let end = Envelope::new(b"eose", first.clone());
        let now = Instant::now();
        first.finish_prefix(now);
        let retained = policy::page_bytes(2).unwrap();
        assert_eq!(memory.used(), (maximum + retained, maximum + retained));
        first.finish_prefix(now + policy::PAGE_READY_RETENTION);
        assert_eq!(memory.used(), (maximum + retained, maximum + retained));
        let third = memory.reserve(maximum, true).unwrap();
        let end_credit = end.into_credit();
        end_credit.committed();
        assert_eq!(credit.page_state(), Some(PageState::Committed));
        drop(first);
        drop(event);
        drop(end_credit);
        assert_eq!(
            memory.used(),
            (2 * maximum + retained, 2 * maximum + retained)
        );
        drop(credit);
        assert_eq!(memory.used(), (2 * maximum, 2 * maximum));
        drop(second);
        drop(third);
        assert_eq!(memory.used(), (0, 0));
    }

    #[test]
    fn full_prefix_never_discounts_retained_events_or_end_marker() {
        let memory = Memory::default();
        let maximum = policy::page_bytes(policy::PAGE_EVENTS).unwrap();
        let page = memory.reserve(maximum, true).unwrap();
        let held = (0..=policy::PAGE_EVENTS)
            .map(|_| Envelope::new(b"retained", page.clone()))
            .collect::<Vec<_>>();
        page.finish_prefix(Instant::now());
        assert_eq!(memory.used(), (maximum, maximum));
        drop(page);
        assert_eq!(memory.used(), (maximum, maximum));
        drop(held);
        assert_eq!(memory.used(), (0, 0));
    }

    #[test]
    fn page_commit_is_fenced_idempotent_and_keeps_actual_retained_bytes() {
        let memory = Memory::default();
        let bytes = policy::page_bytes(2).unwrap();
        let page = memory.reserve(bytes, true).unwrap();
        page.bind_page(7);
        let first = Envelope::new(b"event", page.clone()).into_credit();
        first.committed();
        let end = Envelope::new(b"eose", page.clone());
        page.ready(Instant::now());
        let end = end.into_credit();
        let (id, generation) = end.page_identity().unwrap();
        assert!(!end.page_committed(id, generation + 1));
        assert_eq!(end.page_state(), Some(PageState::Claimed));
        assert!(end.page_committed(id, generation));
        assert!(end.page_committed(id, generation));
        assert_eq!(end.page_state(), Some(PageState::Committed));
        drop(page);
        drop(first);
        assert_eq!(memory.used(), (bytes, bytes));
        drop(end);
        assert_eq!(memory.used(), (0, 0));
    }
    #[test]
    fn ready_timeout_never_frees_claimed_data_and_drop_leaves_incomplete() {
        let memory = Memory::default();
        let page = memory
            .reserve(policy::page_bytes(2).unwrap(), true)
            .unwrap();
        let end = Envelope::new(b"eose", page.clone());
        let now = Instant::now();
        page.ready(now);
        assert!(page.ready_expired(now + policy::PAGE_READY_RETENTION));
        let claimed = end.into_credit();
        assert!(!page.ready_expired(now + policy::PAGE_READY_RETENTION));
        drop(claimed);
        assert_eq!(page.state(), Some(PageState::RetiredIncomplete));
    }
    #[test]
    fn two_largest_legal_pages_fit_and_credit_survives_dequeue() {
        let memory = Memory::default();
        let bytes = policy::page_bytes(256).unwrap();
        let first = memory.reserve(bytes, true).unwrap();
        let second = memory.reserve(bytes, true).unwrap();
        assert!(memory.reserve(bytes, true).is_none());
        let payload = Envelope::new(b"retained", first.clone());
        drop(first);
        drop(second);
        assert_eq!(memory.used(), (bytes, bytes));
        drop(payload);
        assert_eq!(memory.used(), (0, 0));
    }
}
