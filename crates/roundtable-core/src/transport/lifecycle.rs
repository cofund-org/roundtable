//! Recovery hints are bounded scheduling opportunities, never reachability or
//! execution authority. Hosts retain failure history and original deadlines.

/// At most one early retry between normally scheduled retry admissions.
///
/// Duplicate hints coalesce. A failed early retry does not replenish the credit:
/// retain this state with the endpoint's failure history. Only admission after
/// the original scheduled wait has elapsed resets it. A genuinely healthy
/// connection may separately retire the endpoint's failure history.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RecoveryWake {
    pending: bool,
    used: bool,
}
impl RecoveryWake {
    /// Record a local resume/path hint without changing a timer or fault count.
    pub fn hint(&mut self) {
        if !self.used {
            self.pending = true;
        }
    }

    /// Inspect eligibility without consuming the one shared endpoint credit.
    pub fn eligible(&self, scheduled_ready: bool) -> bool {
        scheduled_ready || self.pending
    }

    /// Consume at actual dial admission, after owner/deadline/capacity checks.
    /// `scheduled_ready` must use the retained monotonic retry deadline, never
    /// a wall clock or a deadline rebased by the hint itself.
    pub fn admit(&mut self, scheduled_ready: bool) -> bool {
        if scheduled_ready {
            self.pending = false;
            self.used = false;
            true
        } else if self.pending {
            self.pending = false;
            self.used = true;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_hints_cannot_turn_one_recovery_into_a_retry_loop() {
        let mut wake = RecoveryWake::default();
        assert!(!wake.admit(false));
        for _ in 0..100 {
            wake.hint();
            assert!(wake.eligible(false));
        }
        assert!(wake.admit(false));
        // The caller preserves this state when the early attempt also fails.
        for _ in 0..100 {
            wake.hint();
            assert!(!wake.eligible(false));
            assert!(!wake.admit(false));
        }
        assert!(wake.admit(true));
        assert!(!wake.admit(false));
        wake.hint();
        assert!(wake.admit(false));
        assert!(!wake.admit(false));
    }

    #[test]
    fn polling_and_ordinary_wakes_do_not_create_or_consume_recovery() {
        let mut wake = RecoveryWake::default();
        for _ in 0..100 {
            assert!(!wake.eligible(false));
        }
        wake.hint();
        for _ in 0..100 {
            assert!(wake.eligible(false));
        }
        assert!(wake.admit(false));
        assert!(
            !wake.admit(false),
            "a second consumer shared the spent credit"
        );
    }

    #[test]
    fn elapsed_scheduled_retry_discards_queued_hint_instead_of_banking_it() {
        let mut wake = RecoveryWake::default();
        wake.hint();
        assert!(wake.admit(true));
        assert!(!wake.admit(false));
    }
}
