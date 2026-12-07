//! Host-supplied time with explicit continuity and immutable deadlines.
//!
//! These values perform no clock I/O and confer no protocol authority. Hosts
//! must sample current time at admission, invalidate continuity on resume or
//! source replacement, and never reuse a source identity. Captured samples
//! cannot substitute for a current host sample after an asynchronous wait.
use core::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct UnixTime(u64);
impl UnixTime {
    pub const fn from_seconds(seconds: u64) -> Self {
        Self(seconds)
    }
    pub const fn seconds(self) -> u64 {
        self.0
    }
}

/// Bitcoin eligibility is independent of wall time or execution deadlines.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct BlockHeight(u32);
impl BlockHeight {
    pub const fn new(height: u32) -> Self {
        Self(height)
    }
    pub const fn value(self) -> u32 {
        self.0
    }
    /// Expiry is exclusive; a block at the named expiry is already ineligible.
    pub const fn before(self, expiry: Self) -> bool {
        self.0 < expiry.0
    }
}

/// Live identity only. Never persist or restore it as current continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockEpoch {
    source: [u8; 16],
    generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Moment {
    epoch: ClockEpoch,
    ticks: Duration,
}
impl Moment {
    pub fn elapsed_since(self, earlier: Self) -> Result<Duration, TimeError> {
        if self.epoch != earlier.epoch {
            return Err(TimeError::Discontinuous);
        }
        self.ticks
            .checked_sub(earlier.ticks)
            .ok_or(TimeError::Backwards)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    pub unix: UnixTime,
    pub monotonic: Moment,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeError {
    InvalidIdentity,
    Backwards,
    Discontinuous,
    Expired,
    Exhausted,
}

/// One owning host adapter feeds a monotonic counter from a stable origin.
/// Independent adapters use different nonzero secure identities. This object
/// is deliberately neither Clone nor serializable.
pub struct ClockSource {
    epoch: ClockEpoch,
    last: Option<Duration>,
    broken: bool,
    exhausted: bool,
}
impl ClockSource {
    pub fn new(source: [u8; 16]) -> Result<Self, TimeError> {
        if source == [0; 16] {
            return Err(TimeError::InvalidIdentity);
        }
        Ok(Self {
            epoch: ClockEpoch {
                source,
                generation: 1,
            },
            last: None,
            broken: false,
            exhausted: false,
        })
    }

    /// Wall-clock changes do not lengthen or shorten monotonic deadlines.
    /// Unix event admission applies its separate timestamp/rollback policy.
    pub fn sample(&mut self, unix: UnixTime, ticks: Duration) -> Result<Sample, TimeError> {
        if self.exhausted {
            return Err(TimeError::Exhausted);
        }
        if self.broken {
            return Err(TimeError::Discontinuous);
        }
        if self.last.is_some_and(|last| ticks < last) {
            self.broken = true;
            return Err(TimeError::Backwards);
        }
        self.last = Some(ticks);
        Ok(Sample {
            unix,
            monotonic: Moment {
                epoch: self.epoch,
                ticks,
            },
        })
    }

    /// Resume/path/source discontinuity invalidates all prior samples. It
    /// cannot rebase an old deadline onto the new epoch or reset its retries.
    pub fn invalidate(&mut self) -> Result<(), TimeError> {
        if self.exhausted {
            return Err(TimeError::Exhausted);
        }
        let Some(next) = self.epoch.generation.checked_add(1) else {
            self.exhausted = true;
            return Err(TimeError::Exhausted);
        };
        self.epoch.generation = next;
        self.last = None;
        self.broken = false;
        Ok(())
    }

    /// Refuses an older queued sample even within this epoch. The host still
    /// must obtain a current sample at each actual authority decision.
    pub fn check_sample(&self, sample: Sample) -> Result<(), TimeError> {
        if self.exhausted {
            return Err(TimeError::Exhausted);
        }
        if self.broken
            || sample.monotonic.epoch != self.epoch
            || self.last != Some(sample.monotonic.ticks)
        {
            return Err(TimeError::Discontinuous);
        }
        Ok(())
    }
}

/// Original start and bound travel together through every yield. There is no
/// renew/rebase method. Copying it preserves its exact original expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deadline {
    start: Moment,
    end: Duration,
}
impl Deadline {
    pub fn after(start: Moment, lifetime: Duration) -> Result<Self, TimeError> {
        let end = start
            .ticks
            .checked_add(lifetime)
            .ok_or(TimeError::Exhausted)?;
        Ok(Self { start, end })
    }

    pub fn remaining(self, now: Moment) -> Result<Duration, TimeError> {
        now.elapsed_since(self.start)?;
        let remaining = self.end.checked_sub(now.ticks).ok_or(TimeError::Expired)?;
        if remaining.is_zero() {
            return Err(TimeError::Expired);
        }
        Ok(remaining)
    }

    /// Freshness and operation timeout are independent bounds: callers check
    /// both deadlines and use whichever fails first, never replace one.
    pub fn check(self, now: Moment) -> Result<(), TimeError> {
        self.remaining(now).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(clock: &mut ClockSource, wall: u64, ms: u64) -> Sample {
        clock
            .sample(UnixTime::from_seconds(wall), Duration::from_millis(ms))
            .unwrap()
    }

    #[test]
    fn deadline_is_exclusive_at_exact_boundary_without_rounding() {
        let mut clock = ClockSource::new([1; 16]).unwrap();
        let start = sample(&mut clock, 100, 1000);
        let deadline = Deadline::after(start.monotonic, Duration::from_secs(3)).unwrap();
        let before = clock
            .sample(start.unix, Duration::from_nanos(3_999_999_999))
            .unwrap();
        assert_eq!(
            deadline.remaining(before.monotonic),
            Ok(Duration::from_nanos(1))
        );
        assert_eq!(
            deadline.check(sample(&mut clock, 103, 4000).monotonic),
            Err(TimeError::Expired)
        );
        assert_eq!(
            Deadline::after(start.monotonic, Duration::ZERO)
                .unwrap()
                .check(start.monotonic),
            Err(TimeError::Expired)
        );
    }

    #[test]
    fn wall_jumps_and_frozen_wall_do_not_renew_a_yielded_deadline() {
        let mut clock = ClockSource::new([2; 16]).unwrap();
        let start = sample(&mut clock, 1000, 0);
        let original = Deadline::after(start.monotonic, Duration::from_secs(30)).unwrap();
        for (wall, ms) in [(1, 1000), (u64::MAX, 2000), (1, 29_999)] {
            let resumed = original;
            assert_eq!(
                resumed.remaining(sample(&mut clock, wall, ms).monotonic),
                Ok(Duration::from_millis(30_000 - ms))
            );
        }
        assert_eq!(
            original.check(sample(&mut clock, 1, 30_000).monotonic),
            Err(TimeError::Expired)
        );
    }

    #[test]
    fn same_network_resume_and_source_replacement_reject_old_observations() {
        let mut clock = ClockSource::new([3; 16]).unwrap();
        let old = sample(&mut clock, 100, 5000);
        let freshness = Deadline::after(old.monotonic, Duration::from_secs(3)).unwrap();
        clock.invalidate().unwrap();
        let resumed = sample(&mut clock, 100, 0);
        assert_eq!(clock.check_sample(old), Err(TimeError::Discontinuous));
        assert_eq!(
            freshness.check(resumed.monotonic),
            Err(TimeError::Discontinuous)
        );
        let mut other = ClockSource::new([4; 16]).unwrap();
        assert_eq!(
            freshness.check(sample(&mut other, 100, 5000).monotonic),
            Err(TimeError::Discontinuous)
        );
        assert_eq!(clock.check_sample(resumed), Ok(()));
    }

    #[test]
    fn backwards_monotonic_counter_stays_broken_until_explicit_invalidation() {
        let mut clock = ClockSource::new([5; 16]).unwrap();
        let old = sample(&mut clock, 100, 10);
        assert_eq!(
            clock.sample(old.unix, Duration::from_millis(9)),
            Err(TimeError::Backwards)
        );
        assert_eq!(
            clock.sample(old.unix, Duration::from_millis(11)),
            Err(TimeError::Discontinuous)
        );
        assert_eq!(clock.check_sample(old), Err(TimeError::Discontinuous));
        clock.invalidate().unwrap();
        assert!(clock.sample(old.unix, Duration::ZERO).is_ok());
    }

    #[test]
    fn stale_queued_sample_cannot_replace_the_latest_host_sample() {
        let mut clock = ClockSource::new([6; 16]).unwrap();
        let old = sample(&mut clock, 100, 0);
        let current = sample(&mut clock, 100, 1);
        assert_eq!(clock.check_sample(old), Err(TimeError::Discontinuous));
        assert_eq!(clock.check_sample(current), Ok(()));
        assert_eq!(
            old.monotonic.elapsed_since(current.monotonic),
            Err(TimeError::Backwards)
        );
    }

    #[test]
    fn integer_exhaustion_refuses_without_wrapping_or_saturation() {
        assert!(matches!(
            ClockSource::new([0; 16]),
            Err(TimeError::InvalidIdentity)
        ));
        let mut clock = ClockSource::new([7; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(0), Duration::MAX)
            .unwrap();
        assert_eq!(
            Deadline::after(now.monotonic, Duration::from_nanos(1)),
            Err(TimeError::Exhausted)
        );
        clock.epoch.generation = u64::MAX;
        assert_eq!(clock.invalidate(), Err(TimeError::Exhausted));
        assert_eq!(clock.invalidate(), Err(TimeError::Exhausted));
        assert_eq!(
            clock.sample(now.unix, Duration::ZERO),
            Err(TimeError::Exhausted)
        );
        assert_eq!(clock.check_sample(now), Err(TimeError::Exhausted));
    }

    #[test]
    fn block_expiry_is_independent_of_both_clock_domains() {
        assert!(BlockHeight::new(675).before(BlockHeight::new(676)));
        assert!(!BlockHeight::new(676).before(BlockHeight::new(676)));
        assert!(!BlockHeight::new(u32::MAX).before(BlockHeight::new(676)));
    }
}
