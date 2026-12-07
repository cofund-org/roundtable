//! Native adapters for shared execution primitives and original sleep-aware bounds.
use crate::clock::{SystemTime, UNIX_EPOCH};
pub use crate::elapsed as native_time;
pub use roundtable_core::runtime::{
    authority, effects, identity, installation, lane, opening, payment_chain, preflight, reads,
    records, recovery, stages, time, turn,
};
use native_time::{Deadline as NativeDeadline, Error as NativeError, Instant};

/// Failure to establish current host time/continuity. No cached-time fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockError {
    /// Native clock acquisition or validation refused; no fallback.
    NativeTime(NativeError),
    /// The platform did not provide a fresh unpredictable source identity.
    Entropy,
    /// The host wall clock cannot be represented as Unix seconds.
    WallTime,
    /// Shared continuity/deadline arithmetic refused the sample.
    Continuity(time::TimeError),
}

/// One owned native clock feeding the same values as the future browser host.
/// Hosts must call `invalidate` on known resume/source discontinuity even if
/// the network name stays the same. Actual OS hint integration is separate.
pub struct NativeClock {
    source: time::ClockSource,
    origin: Instant,
    #[cfg(test)]
    frozen_tick: Option<std::time::Duration>,
}

/// A shared native sampler. Connection retirement invalidates every cloned
/// chain observation without changing its original acquisition deadline.
#[derive(Clone)]
pub struct SharedClock(std::sync::Arc<std::sync::Mutex<NativeClock>>);
impl SharedClock {
    /// Allocate a source using the existing fallible native entropy adapter.
    pub fn new() -> Result<Self, ClockError> {
        Ok(Self(std::sync::Arc::new(std::sync::Mutex::new(
            NativeClock::new()?,
        ))))
    }
    /// Read current host time; this short lock performs no network or storage I/O.
    pub fn sample(&self) -> Result<time::Sample, ClockError> {
        self.0
            .lock()
            .map_err(|_| ClockError::Continuity(time::TimeError::Discontinuous))?
            .sample()
    }
    /// Revoke continuity for every holder of this source.
    pub fn invalidate(&self) -> Result<(), ClockError> {
        self.0
            .lock()
            .map_err(|_| ClockError::Continuity(time::TimeError::Discontinuous))?
            .invalidate()
    }
    #[cfg(test)]
    pub(crate) fn advance_for_test(&self, duration: std::time::Duration) {
        let mut clock = self.0.lock().unwrap();
        clock.origin = clock.origin.checked_sub(duration).unwrap();
        if let Some(tick) = &mut clock.frozen_tick {
            *tick += duration;
        }
    }
    #[cfg(test)]
    pub(crate) fn freeze_for_test(&self) {
        let mut clock = self.0.lock().unwrap();
        clock.frozen_tick = Some(clock.origin.elapsed().unwrap());
    }
}
impl NativeClock {
    /// Obtain a new source identity through the shared fallible entropy adapter.
    pub fn new() -> Result<Self, ClockError> {
        Self::with_entropy(crate::entropy::fill)
    }

    fn with_entropy<E>(fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<Self, ClockError> {
        let mut id = [0; 16];
        fill(&mut id).map_err(|_| ClockError::Entropy)?;
        let source = time::ClockSource::new(id).map_err(ClockError::Continuity)?;
        Ok(Self {
            source,
            origin: Instant::now().map_err(ClockError::NativeTime)?,
            #[cfg(test)]
            frozen_tick: None,
        })
    }

    /// Sample at the actual admission/processing boundary, not at queue time.
    pub fn sample(&mut self) -> Result<time::Sample, ClockError> {
        self.sample_native_at(Instant::now(), SystemTime::now())
    }

    /// Translate an already captured native deadline into this clock's epoch.
    /// Sampling latency cannot extend it: both ticks and remaining duration use
    /// the same native instant. Never use this to renew a queued operation.
    pub fn deadline_at(&mut self, deadline: NativeDeadline) -> Result<time::Deadline, ClockError> {
        self.translate_native_at(deadline, Instant::now(), SystemTime::now())
    }

    fn translate_native_at(
        &mut self,
        deadline: NativeDeadline,
        now: Result<Instant, NativeError>,
        wall: SystemTime,
    ) -> Result<time::Deadline, ClockError> {
        let sample = self.sample_native_at(now, wall)?;
        let remaining = deadline
            .remaining_at(now.map_err(ClockError::NativeTime)?)
            .map_err(|error| match error {
                NativeError::Expired => ClockError::Continuity(time::TimeError::Expired),
                NativeError::Backwards => ClockError::Continuity(time::TimeError::Backwards),
                other => ClockError::NativeTime(other),
            })?;
        time::Deadline::after(sample.monotonic, remaining).map_err(ClockError::Continuity)
    }

    fn sample_native_at(
        &mut self,
        now: Result<Instant, NativeError>,
        wall: SystemTime,
    ) -> Result<time::Sample, ClockError> {
        match now {
            Ok(now) => self.sample_with_wall_at(now, wall),
            Err(error) => {
                self.source.invalidate().map_err(ClockError::Continuity)?;
                Err(ClockError::NativeTime(error))
            }
        }
    }

    #[cfg(test)]
    fn sample_at(&mut self, now: Instant) -> Result<time::Sample, ClockError> {
        self.sample_with_wall_at(now, SystemTime::now())
    }

    // Keep conversion and invalidation in the production adapter so tests can
    // exercise wall jumps without changing the machine's clock or host policy.
    fn sample_with_wall_at(
        &mut self,
        now: Instant,
        wall: SystemTime,
    ) -> Result<time::Sample, ClockError> {
        let Ok(elapsed) = now.checked_duration_since(self.origin) else {
            self.invalidate()?;
            return Err(ClockError::Continuity(time::TimeError::Backwards));
        };
        #[cfg(test)]
        let elapsed = self.frozen_tick.unwrap_or(elapsed);
        let unix = match wall.duration_since(UNIX_EPOCH) {
            Ok(value) => time::UnixTime::from_seconds(value.as_secs()),
            Err(_) => {
                self.invalidate()?;
                return Err(ClockError::WallTime);
            }
        };
        self.source
            .sample(unix, elapsed)
            .map_err(ClockError::Continuity)
    }

    /// Retire cached live observations; never extend an existing deadline.
    pub fn invalidate(&mut self) -> Result<(), ClockError> {
        self.source.invalidate().map_err(ClockError::Continuity)?;
        self.origin = Instant::now().map_err(ClockError::NativeTime)?;
        #[cfg(test)]
        {
            self.frozen_tick = None;
        }
        Ok(())
    }

    /// Reject stale epoch/queued samples; sampling fresh is still required at
    /// admission because this cannot detect time passing without a host read.
    pub fn check_sample(&self, sample: time::Sample) -> Result<(), ClockError> {
        self.source
            .check_sample(sample)
            .map_err(ClockError::Continuity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn scripted() -> NativeClock {
        let mut clock = NativeClock::new().unwrap();
        clock.origin = Instant::now()
            .unwrap()
            .checked_add(Duration::from_secs(10))
            .unwrap();
        clock
    }
    fn plus(at: Instant, ms: u64) -> Instant {
        at.checked_add(Duration::from_millis(ms)).unwrap()
    }
    fn wall(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }
    fn bound(start: Instant, seconds: u64) -> NativeDeadline {
        NativeDeadline::from_start(start, Duration::from_secs(seconds)).unwrap()
    }
    #[test]
    fn original_bound_translates_exactly_and_keeps_its_epoch() {
        let mut clock = scripted();
        let start = clock.origin;
        let native = bound(start, 3);
        let translated = clock
            .translate_native_at(native, Ok(plus(start, 1000)), wall(100))
            .unwrap();
        let end = plus(start, 3000);
        let before = clock
            .sample_at(end.checked_sub(Duration::from_nanos(1)).unwrap())
            .unwrap();
        assert_eq!(
            translated.remaining(before.monotonic),
            Ok(Duration::from_nanos(1))
        );
        assert_eq!(
            translated.check(clock.sample_at(end).unwrap().monotonic),
            Err(time::TimeError::Expired)
        );
        clock.invalidate().unwrap();
        assert_eq!(
            translated.check(clock.sample().unwrap().monotonic),
            Err(time::TimeError::Discontinuous)
        );
    }
    #[test]
    fn missed_resume_spends_elapsed_time_without_a_lifecycle_hint() {
        let mut clock = scripted();
        let start = clock.origin;
        let translated = clock
            .translate_native_at(bound(start, 3), Ok(start), wall(1000))
            .unwrap();
        let now = clock
            .sample_with_wall_at(plus(start, 4250), wall(1004))
            .unwrap();
        assert_eq!(
            translated.check(now.monotonic),
            Err(time::TimeError::Expired)
        );
    }
    #[test]
    fn starting_a_new_adapter_after_sleep_cannot_renew_a_queued_native_bound() {
        let original = Instant::now()
            .unwrap()
            .checked_add(Duration::from_secs(10))
            .unwrap();
        let mut later = scripted();
        later.origin = plus(original, 4000);
        assert_eq!(
            later.translate_native_at(bound(original, 3), Ok(plus(original, 4250)), wall(1004)),
            Err(ClockError::Continuity(time::TimeError::Expired))
        );
        let live = later
            .translate_native_at(bound(original, 20), Ok(plus(original, 4250)), wall(1004))
            .unwrap();
        let sample = later
            .sample_with_wall_at(plus(original, 4250), wall(1004))
            .unwrap();
        assert_eq!(
            live.remaining(sample.monotonic),
            Ok(Duration::from_millis(15_750))
        );
    }
    #[test]
    fn failed_native_sample_retires_prior_observations_without_fallback() {
        for error in [NativeError::Unavailable, NativeError::InvalidSample] {
            let mut clock = NativeClock::new().unwrap();
            let first = clock.sample().unwrap();
            let original = time::Deadline::after(first.monotonic, Duration::from_secs(30)).unwrap();
            assert_eq!(
                clock.sample_native_at(Err(error), wall(101)),
                Err(ClockError::NativeTime(error))
            );
            assert_eq!(
                clock.check_sample(first),
                Err(ClockError::Continuity(time::TimeError::Discontinuous))
            );
            let recovered = clock.sample().unwrap();
            assert_eq!(
                original.check(recovered.monotonic),
                Err(time::TimeError::Discontinuous)
            );
        }
    }
    #[test]
    fn wall_jumps_cannot_change_the_original_elapsed_bound() {
        let mut clock = scripted();
        let start = clock.origin;
        let translated = clock
            .translate_native_at(bound(start, 3), Ok(start), wall(100))
            .unwrap();
        for (ms, unix) in [(1000, 1), (2000, 10_000_000_000), (2999, 1)] {
            let sample = clock
                .sample_with_wall_at(plus(start, ms), wall(unix))
                .unwrap();
            assert_eq!(
                translated.remaining(sample.monotonic),
                Ok(Duration::from_millis(3000 - ms))
            );
        }
        assert_eq!(
            clock.sample_with_wall_at(plus(start, 3000), UNIX_EPOCH - Duration::from_secs(1)),
            Err(ClockError::WallTime)
        );
        assert_eq!(
            translated.check(clock.sample().unwrap().monotonic),
            Err(time::TimeError::Discontinuous)
        );
    }
    #[test]
    fn backward_native_samples_cannot_revalidate_a_bound() {
        for before_origin in [false, true] {
            let mut clock = scripted();
            let start = clock.origin;
            let first = clock
                .sample_with_wall_at(plus(start, 2000), wall(100))
                .unwrap();
            let original = time::Deadline::after(first.monotonic, Duration::from_secs(30)).unwrap();
            let back = if before_origin {
                start.checked_sub(Duration::from_secs(1)).unwrap()
            } else {
                plus(start, 1000)
            };
            assert_eq!(
                clock.sample_with_wall_at(back, wall(100)),
                Err(ClockError::Continuity(time::TimeError::Backwards))
            );
            assert!(clock.check_sample(first).is_err());
            if !before_origin {
                assert_eq!(
                    clock.sample_with_wall_at(plus(start, 3000), wall(100)),
                    Err(ClockError::Continuity(time::TimeError::Discontinuous))
                );
                clock.invalidate().unwrap();
            }
            assert_eq!(
                original.check(clock.sample().unwrap().monotonic),
                Err(time::TimeError::Discontinuous)
            );
        }
    }
    #[test]
    fn failed_entropy_and_zero_identity_never_create_a_source() {
        let mut calls = 0;
        let result = NativeClock::with_entropy(|bytes| {
            calls += 1;
            bytes[..8].fill(1);
            Err(())
        });
        assert!(matches!(result, Err(ClockError::Entropy)));
        assert_eq!(calls, 1);
        assert!(matches!(
            NativeClock::with_entropy(|_| Ok::<_, ()>(())),
            Err(ClockError::Continuity(time::TimeError::InvalidIdentity))
        ));
    }
    #[test]
    fn explicit_resume_and_source_replacement_revoke_old_deadlines() {
        let mut clock = NativeClock::new().unwrap();
        let native = NativeDeadline::after(Duration::from_secs(30)).unwrap();
        let original = clock.deadline_at(native).unwrap();
        let first = clock.sample().unwrap();
        assert_eq!(clock.check_sample(first), Ok(()));
        clock.invalidate().unwrap();
        assert!(clock.check_sample(first).is_err());
        assert_eq!(
            original.check(clock.sample().unwrap().monotonic),
            Err(time::TimeError::Discontinuous)
        );
        assert_eq!(
            original.check(NativeClock::new().unwrap().sample().unwrap().monotonic),
            Err(time::TimeError::Discontinuous)
        );
    }
    #[test]
    fn existing_shared_clock_fixture_controls_keep_exact_progress_and_revocation() {
        let clock = SharedClock::new().unwrap();
        clock.freeze_for_test();
        let first = clock.sample().unwrap();
        clock.advance_for_test(Duration::from_millis(13));
        let next = clock.sample().unwrap();
        assert_eq!(
            next.monotonic.elapsed_since(first.monotonic),
            Ok(Duration::from_millis(13))
        );
        clock.invalidate().unwrap();
        assert_eq!(
            clock
                .sample()
                .unwrap()
                .monotonic
                .elapsed_since(first.monotonic),
            Err(time::TimeError::Discontinuous)
        );
    }
}
