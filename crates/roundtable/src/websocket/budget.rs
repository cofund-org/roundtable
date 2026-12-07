//! Absolute transaction deadlines and raw WebSocket accounting.

use crate::elapsed::{Deadline as NativeDeadline, Instant};
use std::time::Duration;

pub use roundtable_core::transport::limits::*;

/// One sleep-aware elapsed bound shared by every stage of a relay transaction.
///
/// A connector creates this value before resolution and passes the same value
/// through connect, TLS, HTTP upgrade, writes, and reads. The wire layer never
/// converts it into a fresh relative timeout.
#[derive(Clone, Copy, Debug)]
pub struct WireDeadline {
    bound: NativeDeadline,
}

impl WireDeadline {
    /// Create a deadline relative to now.
    ///
    /// An unrepresentably large duration fails closed as an already-expired
    /// deadline rather than panicking.
    #[must_use]
    pub fn after(duration: Duration) -> Self {
        Self {
            bound: NativeDeadline::after(duration).unwrap_or_else(|_| NativeDeadline::expired()),
        }
    }

    /// Carry an already-selected native bound unchanged, including queue time.
    #[must_use]
    pub const fn from_bound(bound: NativeDeadline) -> Self {
        Self { bound }
    }

    /// Original native bound; this never constructs a fresh allowance.
    #[must_use]
    pub const fn bound(self) -> NativeDeadline {
        self.bound
    }

    /// Shorten this bound for one scheduling slice without renewing its start.
    #[must_use]
    pub fn capped(self, duration: Duration) -> Self {
        let bound = Instant::now().and_then(|now| self.bound.capped_at(now, duration));
        Self::from_bound(bound.unwrap_or_else(|_| NativeDeadline::expired()))
    }

    /// Remaining time, or `None` once the single transaction deadline elapsed.
    #[must_use]
    pub fn remaining(self) -> Option<Duration> {
        self.bound.remaining().ok()
    }

    /// Whether the absolute deadline has elapsed.
    #[must_use]
    pub fn is_expired(self) -> bool {
        self.remaining().is_none()
    }
}
