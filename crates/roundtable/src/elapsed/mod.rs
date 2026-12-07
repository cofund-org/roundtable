//! Native elapsed time that includes system sleep.
//!
//! Capture the original bound before queueing and check it again at invocation
//! and result acceptance. OS wait timers only schedule wakeups. These values are
//! boot-local, not serializable, and deliberately cannot convert from
//! `std::time::Instant`. Clock failure must refuse the operation; an owner with
//! retained observations must also retire its source epoch. Explicit lifecycle
//! and ownership invalidation remain separate requirements.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A native sample or original elapsed-time bound cannot authorize progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The kernel clock could not be read.
    Unavailable,
    /// The kernel returned an invalid seconds/nanoseconds representation.
    InvalidSample,
    /// This target has no selected sleep-aware clock implementation.
    Unsupported,
    /// The supplied sample precedes the original start or prior observation.
    Backwards,
    /// Checked time arithmetic overflowed.
    Overflow,
    /// The original exclusive deadline has elapsed.
    Expired,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "native elapsed clock unavailable",
            Self::InvalidSample => "invalid native elapsed sample",
            Self::Unsupported => "sleep-aware clock unsupported",
            Self::Backwards => "native elapsed time moved backwards",
            Self::Overflow => "native time arithmetic overflow",
            Self::Expired => "native deadline expired",
        })
    }
}
impl std::error::Error for Error {}

/// Opaque elapsed time within this boot, including time asleep.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Instant(Duration);
impl Instant {
    /// Read the selected kernel clock without a wall/uptime/cached fallback.
    pub fn now() -> Result<Self, Error> {
        #[cfg(target_vendor = "apple")]
        {
            // Apple's RAW clock uses mach_continuous_time: it includes sleep
            // without wall-clock/frequency adjustments. UPTIME_RAW omits sleep;
            // plain MONOTONIC is derived from gettimeofday and boot time.
            // nix supplies the fallible safe wrapper; its named RAW constant
            // excludes Apple, so use Apple's libc constant through from_raw.
            sample_with(|| {
                nix::time::clock_gettime(nix::time::ClockId::from_raw(
                    nix::libc::CLOCK_MONOTONIC_RAW,
                ))
                .map(|sample| (sample.tv_sec(), sample.tv_nsec()))
            })
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            sample_with(|| {
                rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Known(
                    rustix::time::ClockId::Boottime,
                ))
                .map(|sample| (sample.tv_sec, sample.tv_nsec))
            })
        }
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        {
            // The browser's monotonic clock. Unlike the native clocks above,
            // whether it keeps counting while the computer sleeps differs
            // between browsers (browser trial report, section 4).
            crate::clock::try_monotonic_nanos()
                .map(|nanos| Instant(Duration::from_nanos(nanos)))
                .ok_or(Error::Unavailable)
        }
        #[cfg(not(any(
            target_vendor = "apple",
            target_os = "linux",
            target_os = "android",
            all(target_arch = "wasm32", target_os = "unknown")
        )))]
        {
            Err(Error::Unsupported)
        }
    }
    /// Elapsed duration in this domain, refusing a backwards sample.
    pub fn checked_duration_since(self, earlier: Self) -> Result<Duration, Error> {
        self.0.checked_sub(earlier.0).ok_or(Error::Backwards)
    }
    /// Sample the kernel now and measure elapsed time from this instant.
    pub fn elapsed(self) -> Result<Duration, Error> {
        Self::now()?.checked_duration_since(self)
    }
    /// Move within the same domain, with checked arithmetic.
    pub fn checked_add(self, duration: Duration) -> Result<Self, Error> {
        self.0
            .checked_add(duration)
            .map(Self)
            .ok_or(Error::Overflow)
    }
    /// Move backwards within the same domain, refusing underflow.
    pub fn checked_sub(self, duration: Duration) -> Result<Self, Error> {
        self.0
            .checked_sub(duration)
            .map(Self)
            .ok_or(Error::Backwards)
    }
}
#[cfg(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    test
))]
fn sample_with<E, N: Into<i64>>(
    read: impl FnOnce() -> Result<(i64, N), E>,
) -> Result<Instant, Error> {
    let (seconds, nanos) = read().map_err(|_| Error::Unavailable)?;
    let seconds = u64::try_from(seconds).map_err(|_| Error::InvalidSample)?;
    let nanos = nanos.into();
    if !(0..1_000_000_000).contains(&nanos) {
        return Err(Error::InvalidSample);
    }
    Ok(Instant(Duration::new(seconds, nanos as u32)))
}

/// Age of retained evidence, with clock failure shared by every clone.
/// A failed or backwards sample permanently retires this observation. Only a
/// new observation can recover; copying cached evidence cannot renew its age.
#[derive(Clone, Debug)]
pub struct Observation {
    start: Instant,
    latest: Arc<Mutex<Option<Instant>>>,
}
impl Observation {
    /// Capture the original observation time from the native clock.
    pub fn now() -> Result<Self, Error> {
        Ok(Self::from_start(Instant::now()?))
    }
    /// Retain an already captured time without starting its age again.
    pub fn from_start(start: Instant) -> Self {
        Self {
            start,
            latest: Arc::new(Mutex::new(Some(start))),
        }
    }
    /// Original timestamp for eviction ordering, never a freshness decision.
    pub const fn started_at(&self) -> Instant {
        self.start
    }
    /// Read elapsed time, permanently refusing after any clock failure.
    pub fn elapsed(&self) -> Result<Duration, Error> {
        self.elapsed_with(Instant::now)
    }
    fn elapsed_with(
        &self,
        read: impl FnOnce() -> Result<Instant, Error>,
    ) -> Result<Duration, Error> {
        let mut latest = self.latest.lock().map_err(|_| Error::Unavailable)?;
        let before = latest.take().ok_or(Error::Unavailable)?;
        let now = read()?;
        now.checked_duration_since(before)?;
        let elapsed = now.checked_duration_since(self.start)?;
        *latest = Some(now);
        Ok(elapsed)
    }
}

/// One original start and exclusive end, preserved across every queue and wait.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deadline {
    start: Instant,
    end: Instant,
}
impl Deadline {
    /// An explicitly refused bound for an infallible host constructor.
    /// This is not a clock sample or a fallback time; it never grants progress.
    pub const fn expired() -> Self {
        Self {
            start: Instant(Duration::ZERO),
            end: Instant(Duration::ZERO),
        }
    }
    /// Capture a fresh start now. Construction failure must not become unbounded.
    pub fn after(lifetime: Duration) -> Result<Self, Error> {
        Self::from_start(Instant::now()?, lifetime)
    }
    /// Use an already captured native start without granting a fresh lifetime.
    pub fn from_start(start: Instant, lifetime: Duration) -> Result<Self, Error> {
        Ok(Self {
            start,
            end: start.checked_add(lifetime)?,
        })
    }
    /// Actual exclusive end, in the same domain as write/flush timestamps.
    pub const fn expires_at(self) -> Instant {
        self.end
    }
    /// Check the original bound using a freshly acquired in-domain sample.
    pub fn remaining_at(self, now: Instant) -> Result<Duration, Error> {
        now.checked_duration_since(self.start)?;
        self.end
            .0
            .checked_sub(now.0)
            .filter(|left| !left.is_zero())
            .ok_or(Error::Expired)
    }
    /// Acquire a fresh sample and check the original bound.
    pub fn remaining(self) -> Result<Duration, Error> {
        self.remaining_at(Instant::now()?)
    }
    /// Retain both bounds; even an empty intersection cannot grant permission.
    pub fn intersect(self, other: Self) -> Self {
        Self {
            start: self.start.max(other.start),
            end: self.end.min(other.end),
        }
    }
    /// Shorten an existing live bound without resetting its original start.
    pub fn capped_at(self, now: Instant, lifetime: Duration) -> Result<Self, Error> {
        self.remaining_at(now)?;
        Ok(Self {
            start: self.start,
            end: self.end.min(now.checked_add(lifetime)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(ms: u64) -> Instant {
        Instant(Duration::from_millis(ms))
    }

    #[test]
    fn exact_expiry_and_backwards_samples_refuse() {
        let bound = Deadline::from_start(at(1000), Duration::from_secs(3)).unwrap();
        assert_eq!(
            bound.remaining_at(Instant(Duration::from_nanos(3_999_999_999))),
            Ok(Duration::from_nanos(1))
        );
        assert_eq!(bound.remaining_at(at(4000)), Err(Error::Expired));
        assert_eq!(bound.remaining_at(at(999)), Err(Error::Backwards));
    }
    #[test]
    fn sleep_elapsed_is_spent_without_a_lifecycle_hint() {
        let bound = Deadline::from_start(at(0), Duration::from_secs(3)).unwrap();
        // Controlled samples in this domain; not evidence of physical sleep.
        assert_eq!(bound.remaining_at(at(4250)), Err(Error::Expired));
        assert_eq!(bound.remaining_at(at(250)), Ok(Duration::from_millis(2750)));
    }
    #[test]
    fn child_limit_and_intersection_cannot_renew_or_rebase() {
        let parent = Deadline::from_start(at(1000), Duration::from_secs(3)).unwrap();
        assert_eq!(
            parent.capped_at(at(2000), Duration::from_secs(20)).unwrap(),
            parent
        );
        let child = parent
            .capped_at(at(2000), Duration::from_millis(500))
            .unwrap();
        assert_eq!(child.start, parent.start);
        assert_eq!(child.remaining_at(at(2500)), Err(Error::Expired));
        assert_eq!(
            child.capped_at(at(2500), Duration::from_secs(30)),
            Err(Error::Expired)
        );
        let later = Deadline::from_start(at(3000), Duration::from_secs(30)).unwrap();
        let both = parent.intersect(later);
        assert_eq!(both.remaining_at(at(2999)), Err(Error::Backwards));
        assert_eq!(both.remaining_at(at(4000)), Err(Error::Expired));
        assert_eq!(later.intersect(parent), both);
        for sample in [at(1000), at(2499), at(2500), at(3000), at(4000)] {
            assert!(child.intersect(later).remaining_at(sample).is_err());
        }
    }
    #[test]
    fn failed_or_invalid_reads_have_no_fallback() {
        assert_eq!(
            sample_with(|| Err::<(i64, i64), _>(())),
            Err(Error::Unavailable)
        );
        for value in [(-1, 0), (1, -1), (1, 1_000_000_000)] {
            assert_eq!(
                sample_with(|| Ok::<_, ()>(value)),
                Err(Error::InvalidSample)
            );
        }
        assert_eq!(sample_with(|| Ok::<_, ()>((0, 0))), Ok(at(0)));
    }
    #[test]
    fn native_nanoseconds_accept_32_and_64_bit_fields() {
        let expected = Instant(Duration::new(3, 42));
        assert_eq!(sample_with(|| Ok::<(i64, i32), ()>((3, 42))), Ok(expected));
        assert_eq!(sample_with(|| Ok::<(i64, i64), ()>((3, 42))), Ok(expected));
        assert_eq!(
            sample_with(|| Ok::<(i64, i32), ()>((3, -1))),
            Err(Error::InvalidSample)
        );
    }
    #[test]
    fn overflow_and_zero_budget_cannot_grant_time() {
        assert_eq!(
            Deadline::from_start(Instant(Duration::MAX), Duration::from_nanos(1)),
            Err(Error::Overflow)
        );
        assert_eq!(
            Deadline::from_start(at(0), Duration::ZERO)
                .unwrap()
                .remaining_at(at(0)),
            Err(Error::Expired)
        );
        for sample in [at(0), at(1), Instant(Duration::MAX)] {
            assert_eq!(
                Deadline::expired().remaining_at(sample),
                Err(Error::Expired)
            );
        }
    }
    #[test]
    fn actual_native_backend_returns_ordered_samples() {
        let before = Instant::now().unwrap();
        let after = Instant::now().unwrap();
        assert!(after.checked_duration_since(before).is_ok());
        assert!(Deadline::after(Duration::from_secs(1))
            .unwrap()
            .remaining()
            .is_ok());
    }
    #[cfg(target_vendor = "apple")]
    #[test]
    fn apple_backend_is_in_the_unadjusted_continuous_clock_domain() {
        // A backend that silently selects plain MONOTONIC, wall time or
        // UPTIME_RAW must not pass as the specified continuous RAW domain.
        // This is an awake backend check, not a physical sleep qualification.
        let read_raw = || {
            let sample = nix::time::clock_gettime(nix::time::ClockId::from_raw(
                nix::libc::CLOCK_MONOTONIC_RAW,
            ))
            .unwrap();
            Duration::new(
                sample.tv_sec().try_into().unwrap(),
                sample.tv_nsec().try_into().unwrap(),
            )
        };
        for _ in 0..1000 {
            let before = read_raw();
            let actual = Instant::now().unwrap().0;
            let after = read_raw();
            assert!(
                before <= actual && actual <= after,
                "native clock left the continuous RAW domain"
            );
        }
    }
    #[test]
    fn cached_observations_count_sleep_and_cannot_recover_from_clock_failure() {
        let observation = Observation::from_start(at(1000));
        let copy = observation.clone();
        assert_eq!(
            observation.elapsed_with(|| Ok(at(1500))),
            Ok(Duration::from_millis(500))
        );
        assert_eq!(
            copy.elapsed_with(|| Ok(at(5500))),
            Ok(Duration::from_millis(4500))
        );
        assert_eq!(
            copy.elapsed_with(|| Err(Error::Unavailable)),
            Err(Error::Unavailable)
        );
        assert_eq!(
            observation.elapsed_with(|| panic!("retired observation must not read again")),
            Err(Error::Unavailable)
        );
        let fresh = Observation::from_start(at(6000));
        assert_eq!(
            fresh.elapsed_with(|| Ok(at(6001))),
            Ok(Duration::from_millis(1))
        );
    }
    #[test]
    fn a_backward_sample_after_the_origin_retires_every_observation_clone() {
        let observation = Observation::from_start(at(1000));
        let copy = observation.clone();
        assert_eq!(
            observation.elapsed_with(|| Ok(at(2000))),
            Ok(Duration::from_secs(1))
        );
        assert_eq!(copy.elapsed_with(|| Ok(at(1999))), Err(Error::Backwards));
        assert_eq!(
            observation.elapsed_with(|| Ok(at(3000))),
            Err(Error::Unavailable)
        );
    }
}
