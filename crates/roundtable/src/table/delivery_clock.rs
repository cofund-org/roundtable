//! Original delivery time advances through sleep even when the caller's Unix
//! timestamp is unchanged. A failed native sample cannot revive this owner.
use crate::elapsed::{Error, Instant};
use std::sync::Mutex;

/// Sleep-aware delivery time with explicit detection of raw wall-clock rollback.
#[derive(Default)]
pub struct DeliveryClock {
    state: Mutex<State>,
    #[cfg(test)]
    supplied_time_only: bool,
}

#[derive(Default)]
struct State {
    anchor: Option<(u64, Instant)>,
    raw_high_water: u64,
    latest: Option<Instant>,
    failed: Option<Error>,
    #[cfg(any(test, feature = "test-support"))]
    elapsed_for_test: std::time::Duration,
}

impl State {
    fn read(
        &mut self,
        now: u64,
        advance: bool,
        sample: impl FnOnce() -> Result<Instant, Error>,
    ) -> Result<u64, Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = self.read_current(now, advance, sample);
        if let Err(error) = result {
            self.failed = Some(error);
        }
        result
    }

    fn read_current(
        &mut self,
        now: u64,
        advance: bool,
        sample: impl FnOnce() -> Result<Instant, Error>,
    ) -> Result<u64, Error> {
        let instant = sample()?;
        #[cfg(any(test, feature = "test-support"))]
        let instant = instant.checked_add(self.elapsed_for_test)?;
        if let Some(latest) = self.latest {
            instant.checked_duration_since(latest)?;
        }
        self.latest = Some(instant);
        // The durable lifecycle must see a real raw rollback. Do not hide it
        // behind the elapsed lower bound or move the high-water mark backwards.
        if now < self.raw_high_water {
            return Ok(now);
        }
        let elapsed = match self.anchor {
            Some((anchor, start)) => anchor
                .checked_add(instant.checked_duration_since(start)?.as_secs())
                .ok_or(Error::Overflow)?,
            None => now,
        };
        if advance {
            self.raw_high_water = now;
            if self.anchor.is_none() || now > elapsed {
                self.anchor = Some((now, instant));
            }
        }
        Ok(now.max(elapsed))
    }
}

impl DeliveryClock {
    /// Advance the selected elapsed clock without sleeping the host. Available
    /// only to explicitly enabled test fixtures; never changes raw Unix time.
    #[cfg(any(test, feature = "test-support"))]
    pub fn advance_for_test(&mut self, elapsed: std::time::Duration) {
        let state = self.state.get_mut().unwrap();
        state.elapsed_for_test = state.elapsed_for_test.checked_add(elapsed).unwrap();
    }

    /// Inject an unavailable clock in an explicitly enabled test fixture.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fail_for_test(&mut self) {
        self.state.get_mut().unwrap().failed = Some(Error::Unavailable);
    }

    /// Protocol fixtures using virtual Unix time must not age while unrelated
    /// fixture work runs. This override does not exist in production builds.
    #[cfg(test)]
    pub(crate) fn supplied_for_test() -> Self {
        Self {
            supplied_time_only: true,
            ..Self::default()
        }
    }

    fn read(&self, now: u64, advance: bool) -> Result<u64, Error> {
        #[cfg(test)]
        if self.supplied_time_only {
            return Ok(now);
        }
        self.state
            .lock()
            .map_err(|_| Error::Unavailable)?
            .read(now, advance, Instant::now)
    }

    /// Read effective time without changing the raw wall observation or anchor.
    /// Sampling still detects and permanently refuses a failed/backwards clock.
    pub fn project_unix(&self, now: u64) -> Result<u64, Error> {
        self.read(now, false)
    }

    /// Advance through sleep or a frozen caller timestamp; pass raw rollback
    /// through to the durable lifecycle. Failure requires reopening this owner.
    pub fn effective_unix(&mut self, now: u64) -> Result<u64, Error> {
        self.read(now, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn elapsed_time_expires_delivery_with_a_frozen_wall_timestamp() {
        let start = Instant::now().unwrap();
        let after_sleep = start.checked_add(Duration::from_secs(901)).unwrap();
        let mut state = State::default();
        assert_eq!(state.read(1000, true, || Ok(start)), Ok(1000));
        assert_eq!(state.read(1000, false, || Ok(after_sleep)), Ok(1901));
        assert_eq!(state.read(1000, true, || Ok(after_sleep)), Ok(1901));
        assert_eq!(state.read(999, true, || Ok(after_sleep)), Ok(999));
        assert_eq!(state.read(1000, true, || Ok(after_sleep)), Ok(1901));
    }

    #[test]
    fn forward_wall_jump_reanchors_but_projection_does_not() {
        let start = Instant::now().unwrap();
        let next = start.checked_add(Duration::from_secs(10)).unwrap();
        let later = next.checked_add(Duration::from_secs(10)).unwrap();
        let mut state = State::default();
        assert_eq!(state.read(1000, true, || Ok(start)), Ok(1000));
        assert_eq!(state.read(2000, false, || Ok(next)), Ok(2000));
        assert_eq!(state.read(1000, true, || Ok(next)), Ok(1010));
        assert_eq!(state.read(2000, true, || Ok(next)), Ok(2000));
        assert_eq!(state.read(2000, false, || Ok(later)), Ok(2010));
        assert_eq!(state.read(1999, false, || Ok(later)), Ok(1999));
    }

    #[test]
    fn failed_or_backwards_projection_permanently_refuses_owner() {
        let start = Instant::now().unwrap();
        let later = start.checked_add(Duration::from_secs(10)).unwrap();
        for advance in [false, true] {
            for error in [Error::Unavailable, Error::InvalidSample, Error::Unsupported] {
                let mut state = State::default();
                assert_eq!(state.read(1000, true, || Ok(start)), Ok(1000));
                assert_eq!(state.read(1000, advance, || Err(error)), Err(error));
                assert_eq!(state.read(1001, true, || Ok(later)), Err(error));
            }
            let mut state = State::default();
            assert_eq!(state.read(1000, true, || Ok(later)), Ok(1000));
            assert_eq!(
                state.read(1000, advance, || Ok(start)),
                Err(Error::Backwards)
            );
            assert_eq!(state.read(1001, true, || Ok(later)), Err(Error::Backwards));
        }
    }

    #[test]
    fn first_sample_failure_and_overflow_never_create_a_clock() {
        let start = Instant::now().unwrap();
        let later = start.checked_add(Duration::from_secs(10)).unwrap();
        let mut failed = State::default();
        assert_eq!(
            failed.read(1000, false, || Err(Error::Unavailable)),
            Err(Error::Unavailable)
        );
        assert_eq!(
            failed.read(1000, true, || Ok(start)),
            Err(Error::Unavailable)
        );
        let mut overflow = State::default();
        assert_eq!(
            overflow.read(u64::MAX - 1, true, || Ok(start)),
            Ok(u64::MAX - 1)
        );
        assert_eq!(
            overflow.read(u64::MAX - 1, false, || Ok(later)),
            Err(Error::Overflow)
        );
        assert_eq!(overflow.read(0, true, || Ok(later)), Err(Error::Overflow));
    }
}
