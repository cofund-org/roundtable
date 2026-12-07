//! Cadence and a shared request allowance for finite relay reads.
//!
//! Driving a socket is not permission to start another history query. Neither
//! publication nor standing delivery consumes this recovery-only allowance.

const BURST: u64 = 6;
const FORMATION_SHARED_BURST: u64 = BURST * 2;

#[derive(Debug)]
pub(crate) struct RecoverySchedule {
    now: u64,
    credits: u64,
    capacity: u64,
}

impl RecoverySchedule {
    pub fn new(now: u64) -> Self {
        Self {
            now,
            credits: BURST,
            capacity: BURST,
        }
    }

    /// One table-level formation planner replaces two independent lane
    /// schedules. It keeps the old combined burst, but can spend each credit
    /// on whichever setup/control lane is actually ready.
    pub fn new_formation(now: u64) -> Self {
        Self {
            now,
            credits: FORMATION_SHARED_BURST,
            capacity: FORMATION_SHARED_BURST,
        }
    }

    /// One credit per elapsed second, capped even after a large clock jump.
    pub fn observe(&mut self, now: u64) -> u64 {
        self.credits = self
            .credits
            .saturating_add(now.saturating_sub(self.now))
            .min(self.capacity);
        self.now = self.now.max(now);
        self.now
    }

    pub fn available(&self) -> bool {
        self.credits > 0
    }

    /// Charge immediately before the REQ attempt, including failed writes.
    pub fn charge(&mut self) {
        assert!(self.available());
        self.credits -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_allowance_survives_repeated_wakes_and_clock_jumps() {
        let mut schedule = RecoverySchedule::new(1000);
        for _ in 0..BURST {
            schedule.charge();
        }
        for _ in 0..100 {
            schedule.observe(1000);
            assert!(!schedule.available());
        }
        schedule.observe(999);
        assert!(!schedule.available());
        schedule.observe(1001);
        schedule.charge();
        assert!(!schedule.available());
        schedule.observe(10000);
        for _ in 0..BURST {
            schedule.charge();
        }
        assert!(!schedule.available());
    }

    #[test]
    fn shared_formation_burst_matches_the_two_lane_budget_without_multiplying_it() {
        let mut schedule = RecoverySchedule::new_formation(1000);
        for _ in 0..(BURST * 2) {
            assert!(schedule.available());
            schedule.charge();
        }
        assert!(!schedule.available());
        schedule.observe(1000);
        assert!(!schedule.available());
        schedule.observe(1001);
        assert!(schedule.available());
    }
}
