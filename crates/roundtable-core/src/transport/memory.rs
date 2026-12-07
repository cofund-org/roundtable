//! Caller-owned retained-memory reservations, shared through the final consumer.
//! Charges are conservative and remain held until the last clone is dropped.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Debug)]
pub struct MemoryBudget {
    used: AtomicUsize,
    limit: usize,
}
impl MemoryBudget {
    pub const fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
        }
    }
    pub fn limit(&self) -> usize {
        self.limit
    }
    pub fn retained_bytes(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug)]
pub struct MemoryGuard(Arc<Reservation>);
#[derive(Debug)]
struct Reservation {
    budget: &'static MemoryBudget,
    bytes: AtomicUsize,
}
impl MemoryGuard {
    /// Total conservative charge owned by this reservation and its clones.
    pub fn charged_bytes(&self) -> usize {
        self.0.bytes.load(Ordering::Acquire)
    }
    /// A separately owned reservation against `budget`.
    pub fn new_in(budget: &'static MemoryBudget) -> Self {
        Self(Arc::new(Reservation {
            budget,
            bytes: AtomicUsize::new(0),
        }))
    }
    pub fn budget(&self) -> &'static MemoryBudget {
        self.0.budget
    }
    pub fn charge(&self, bytes: usize) -> bool {
        let budget = &self.0.budget.used;
        let mut used = budget.load(Ordering::Acquire);
        loop {
            let Some(next) = used
                .checked_add(bytes)
                .filter(|next| *next <= self.0.budget.limit)
            else {
                return false;
            };
            match budget.compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.0.bytes.fetch_add(bytes, Ordering::AcqRel);
                    return true;
                }
                Err(actual) => used = actual,
            }
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget
            .used
            .fetch_sub(self.bytes.load(Ordering::Acquire), Ordering::AcqRel);
    }
}
