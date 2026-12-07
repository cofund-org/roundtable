//! Counting what a ceremony actually cost.
//!
//! The phase gate is stated in wraps: at most three distinct wrap identifiers
//! per 2-of-3 spend, two on the happy path, and 2N−1 for a formation. Those
//! numbers are only meaningful counted one way.
//!
//! **Distinct minted identifiers, never relay writes.** A wrap republished
//! byte-identically hands back the exact stored bytes and adds no ciphertext to
//! the world; only a re-mint produces a new identifier. A meter that counted
//! writes would fail a correct implementation that merely retried a publish
//! against a slow relay, and would pass an incorrect one that re-minted twice
//! against a fast one.

use std::collections::BTreeSet;

/// Which plane a wrap belonged to.
///
/// Counted separately because the gates differ: formation is measured against
/// 2N−1 for the whole ceremony, a spend against a small constant.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Plane {
    /// The session-keyed stream that carries JOIN, ROSTER and APPROVE.
    Formation,
    /// The table-keyed stream that carries PSBTs.
    Table,
}

/// Every wrap this device has minted, by plane.
#[derive(Clone, Debug, Default)]
pub struct WrapMeter {
    formation: BTreeSet<[u8; 32]>,
    table: BTreeSet<[u8; 32]>,
}

impl WrapMeter {
    /// Record one minted wrap.
    ///
    /// Idempotent by identifier, so a caller that reports the same mint twice —
    /// or a republish that reuses the stored bytes — cannot inflate the count.
    pub fn minted(&mut self, plane: Plane, event_id: [u8; 32]) {
        match plane {
            Plane::Formation => self.formation.insert(event_id),
            Plane::Table => self.table.insert(event_id),
        };
    }

    /// Distinct wraps minted on one plane.
    #[must_use]
    pub fn count(&self, plane: Plane) -> usize {
        match plane {
            Plane::Formation => self.formation.len(),
            Plane::Table => self.table.len(),
        }
    }

    /// Distinct wraps minted anywhere.
    #[must_use]
    pub fn total(&self) -> usize {
        self.formation.len() + self.table.len()
    }

    /// Forget the table plane, to measure one spend rather than a lifetime.
    ///
    /// Formation is deliberately not reset: it happens once, and a meter that
    /// could forget it would let a re-formation go uncounted.
    pub fn start_spend(&mut self) {
        self.table.clear();
    }
}
