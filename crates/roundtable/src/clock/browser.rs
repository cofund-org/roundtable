//! The browser clock behind the standard library's interface.

use std::ops::{Add, AddAssign, Sub, SubAssign};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTimeError};

/// Every browser instant sits this far above `performance.now()`'s origin.
///
/// The origin is when the page or worker started, so without an offset an
/// instant in the first minutes could not move back a minute. A native clock
/// starts at boot, long before the process, and code relies on that headroom
/// (`now - window`). 2^32 seconds is about 136 years, and leaves far more than
/// that above.
const ORIGIN_OFFSET: Duration = Duration::from_secs(1 << 32);

static LAST_NANOS: AtomicU64 = AtomicU64::new(0);

/// Nanoseconds since this page or worker started, never going backwards, or
/// `None` if this browser scope has no usable `performance.now()`.
pub fn try_monotonic_nanos() -> Option<u64> {
    let global = js_sys::global();
    let performance = js_sys::Reflect::get(&global, &"performance".into()).ok()?;
    let now = js_sys::Reflect::get(&performance, &"now".into()).ok()?;
    if !now.is_function() {
        return None;
    }
    let millis = js_sys::Function::from(now)
        .call0(&performance)
        .ok()?
        .as_f64()?;
    if !millis.is_finite() || !(0.0..=1.0e15).contains(&millis) {
        return None;
    }
    let sample = (millis * 1_000_000.0) as u64;
    // performance.now() is specified to be monotonic; keep the standard
    // library's promise even if a browser ever disagrees.
    Some(sample.max(LAST_NANOS.fetch_max(sample, Ordering::Relaxed)))
}

/// A monotonic instant, as `std::time::Instant`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(Duration);

impl Instant {
    /// The current instant.
    ///
    /// # Panics
    ///
    /// If the browser scope has no usable `performance.now()`, as
    /// `std::time::Instant::now` panics where there is no clock.
    pub fn now() -> Self {
        let nanos =
            try_monotonic_nanos().expect("this browser scope has no usable performance.now()");
        Self(ORIGIN_OFFSET + Duration::from_nanos(nanos))
    }
    /// Time from `earlier` to `self`, zero if `earlier` is later.
    pub fn duration_since(&self, earlier: Self) -> Duration {
        self.saturating_duration_since(earlier)
    }
    /// Time from `earlier` to `self`, or `None` if `earlier` is later.
    pub fn checked_duration_since(&self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0)
    }
    /// Time from `earlier` to `self`, zero if `earlier` is later.
    pub fn saturating_duration_since(&self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
    /// Time since this instant.
    pub fn elapsed(&self) -> Duration {
        Self::now().saturating_duration_since(*self)
    }
    /// This instant moved forward, or `None` on overflow.
    pub fn checked_add(&self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }
    /// This instant moved back, or `None` before the clock's range.
    pub fn checked_sub(&self, duration: Duration) -> Option<Self> {
        self.0.checked_sub(duration).map(Self)
    }
}

impl Add<Duration> for Instant {
    type Output = Self;
    fn add(self, duration: Duration) -> Self {
        self.checked_add(duration)
            .expect("overflow when adding duration to instant")
    }
}
impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, duration: Duration) {
        *self = *self + duration;
    }
}
impl Sub<Duration> for Instant {
    type Output = Self;
    fn sub(self, duration: Duration) -> Self {
        self.checked_sub(duration)
            .expect("overflow when subtracting duration from instant")
    }
}
impl SubAssign<Duration> for Instant {
    fn sub_assign(&mut self, duration: Duration) {
        *self = *self - duration;
    }
}
impl Sub<Instant> for Instant {
    type Output = Duration;
    fn sub(self, earlier: Instant) -> Duration {
        self.saturating_duration_since(earlier)
    }
}

/// Wall-clock time, as `std::time::SystemTime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemTime(std::time::SystemTime);

/// 1970-01-01 00:00:00 UTC, as `std::time::UNIX_EPOCH`.
pub const UNIX_EPOCH: SystemTime = SystemTime(std::time::UNIX_EPOCH);

impl SystemTime {
    /// 1970-01-01 00:00:00 UTC.
    pub const UNIX_EPOCH: SystemTime = UNIX_EPOCH;

    /// The current wall-clock time, from `Date.now()`.
    pub fn now() -> Self {
        let millis = js_sys::Date::now();
        assert!(
            millis.is_finite() && millis >= 0.0,
            "Date.now() returned {millis}"
        );
        Self(std::time::UNIX_EPOCH + Duration::from_millis(millis as u64))
    }
    /// Time from `earlier` to `self`.
    ///
    /// # Errors
    ///
    /// If `earlier` is later than `self`.
    pub fn duration_since(&self, earlier: Self) -> Result<Duration, SystemTimeError> {
        self.0.duration_since(earlier.0)
    }
    /// Time since this moment.
    ///
    /// # Errors
    ///
    /// If this moment is in the future.
    pub fn elapsed(&self) -> Result<Duration, SystemTimeError> {
        Self::now().duration_since(*self)
    }
    /// This moment moved forward, or `None` on overflow.
    pub fn checked_add(&self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }
    /// This moment moved back, or `None` on overflow.
    pub fn checked_sub(&self, duration: Duration) -> Option<Self> {
        self.0.checked_sub(duration).map(Self)
    }
}

impl Add<Duration> for SystemTime {
    type Output = Self;
    fn add(self, duration: Duration) -> Self {
        Self(self.0 + duration)
    }
}
impl AddAssign<Duration> for SystemTime {
    fn add_assign(&mut self, duration: Duration) {
        self.0 += duration;
    }
}
impl Sub<Duration> for SystemTime {
    type Output = Self;
    fn sub(self, duration: Duration) -> Self {
        Self(self.0 - duration)
    }
}
impl SubAssign<Duration> for SystemTime {
    fn sub_assign(&mut self, duration: Duration) {
        self.0 -= duration;
    }
}
