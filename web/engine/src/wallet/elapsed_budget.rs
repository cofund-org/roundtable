//! Original host elapsed budgets, independent of network or command authority.
use roundtable::elapsed::{Deadline, Error, Observation};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

/// One boot-local elapsed budget for a host request, including system sleep.
/// Capture before queueing; repeated checks cannot restart it. This object
/// supplies no execution, custody, network or signing authority. Hosts retain
/// their own owner checks and completion duties for already-invoked effects.

pub struct BrowserElapsedBudget {
    observation: Option<Observation>,
    lifetime: Duration,
    expired: AtomicBool,
    clock_valid: Arc<AtomicBool>,
}

impl BrowserElapsedBudget {
    /// Capture a bounded host request of at most sixty seconds. Zero, larger
    /// durations and unavailable clocks produce a permanently refused budget.

    pub fn new(timeout_ms: u64) -> Arc<Self> {
        Self::capture(timeout_ms, Observation::now)
    }

    /// Refuse at the original exclusive bound, or permanently after clock
    /// failure or regression. No wall-clock or uptime fallback is available.
    pub fn is_expired(&self) -> bool {
        self.expired_with(Observation::elapsed)
    }

    /// Whole milliseconds left in the original interval. Zero refuses further
    /// work; this is scheduling advice, not permission to capture a new bound.
    pub fn remaining_millis(&self) -> u64 {
        self.remaining_with(Observation::elapsed)
            .map_or(0, |left| left.as_millis() as u64)
    }

    /// Allocate one share of the remaining interval without changing its clock
    /// origin. Every child retains the same clock-failure observation; a child
    /// can only shorten the parent's bound. Zero shares always refuses.
    pub fn share_remaining(&self, shares: u32) -> Arc<Self> {
        self.share_with(shares, Observation::elapsed)
    }
}

impl BrowserElapsedBudget {
    fn capture(timeout_ms: u64, acquire: impl FnOnce() -> Result<Observation, Error>) -> Arc<Self> {
        let observation = (1..=60_000)
            .contains(&timeout_ms)
            .then(|| acquire().ok())
            .flatten();
        let expired = AtomicBool::new(observation.is_none());
        let clock_valid = Arc::new(AtomicBool::new(observation.is_some()));
        Arc::new(Self {
            observation,
            lifetime: Duration::from_millis(timeout_ms.min(60_000)),
            expired,
            clock_valid,
        })
    }

    fn expired_with(&self, elapsed: impl FnOnce(&Observation) -> Result<Duration, Error>) -> bool {
        self.remaining_with(elapsed).is_none()
    }

    fn sample_with(
        &self,
        elapsed: impl FnOnce(&Observation) -> Result<Duration, Error>,
    ) -> Result<Duration, Error> {
        if !self.clock_valid.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        let result = self
            .observation
            .as_ref()
            .ok_or(Error::Unavailable)
            .and_then(elapsed);
        if result.is_err() {
            self.clock_valid.store(false, Ordering::Release);
        }
        // Clock failure belongs to the whole observation, including siblings;
        // ordinary elapsed expiry belongs only to this particular allocation.
        if !self.clock_valid.load(Ordering::Acquire) {
            Err(Error::Unavailable)
        } else {
            result
        }
    }

    /// Completed public delivery may outlive optional work, but never loss of
    /// the original clock. This check deliberately does not authorize new work.
    pub(crate) fn check_clock(&self) -> Result<(), Error> {
        self.sample_with(Observation::elapsed).map(|_| ())
    }

    fn remaining_with(
        &self,
        elapsed: impl FnOnce(&Observation) -> Result<Duration, Error>,
    ) -> Option<Duration> {
        if self.expired.load(Ordering::Acquire) {
            return None;
        }
        let remaining = self
            .sample_with(elapsed)
            .ok()
            .and_then(|age| self.lifetime.checked_sub(age))
            .filter(|left| !left.is_zero());
        if remaining.is_none() {
            self.expired.store(true, Ordering::Release);
        }
        // An earlier sample finishing late cannot revive another clone's
        // already-observed expiry or clock failure.
        if self.expired.load(Ordering::Acquire) || !self.clock_valid.load(Ordering::Acquire) {
            None
        } else {
            remaining
        }
    }

    fn share_with(
        &self,
        shares: u32,
        elapsed: impl FnOnce(&Observation) -> Result<Duration, Error>,
    ) -> Arc<Self> {
        let remaining = (shares != 0)
            .then(|| self.remaining_with(elapsed))
            .flatten();
        match remaining {
            Some(left) => {
                let allocation = left / shares;
                Arc::new(Self {
                    observation: self.observation.clone(),
                    lifetime: self.lifetime - left + allocation,
                    expired: AtomicBool::new(allocation.is_zero()),
                    clock_valid: self.clock_valid.clone(),
                })
            }
            None => Self::capture(0, || unreachable!("refused shares cannot read the clock")),
        }
    }

    /// Native consumers retain this absolute bound AND the observation's sticky
    /// refusal. A returned duration must never become a replacement deadline.
    pub(crate) fn deadline(&self) -> Result<Deadline, Error> {
        if self.is_expired() {
            return Err(Error::Expired);
        }
        Deadline::from_start(
            self.observation
                .as_ref()
                .ok_or(Error::Expired)?
                .started_at(),
            self.lifetime,
        )
    }
}
