//! Maximum application messages admitted by a table stream in one courier turn.
pub const MAX_MESSAGES: usize = 8;

#[cfg(test)]
mod tests {
    use super::MAX_MESSAGES;
    use crate::runtime::time::{ClockSource, UnixTime};
    use crate::runtime::time::{Deadline, Moment, TimeError};
    use core::time::Duration;

    const MAX_MESSAGE_BYTES: usize = 512 * 1024;
    const MAX_TURN: Duration = Duration::from_millis(4);

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum YieldReason {
        Time(TimeError),
        Messages,
        Bytes,
        PrivateComponent,
    }

    /// The host consumes cancellation/revocation before constructing a new turn.
    /// Each indivisible unit can overrun; check again immediately after it and
    /// retain the operation's original deadline separately across all turns.
    struct TurnBudget {
        deadline: Deadline,
        messages: usize,
        bytes: usize,
        private_entered: bool,
    }
    impl TurnBudget {
        fn new(start: Moment) -> Result<Self, TimeError> {
            Ok(Self {
                deadline: Deadline::after(start, MAX_TURN)?,
                messages: 0,
                bytes: 0,
                private_entered: false,
            })
        }
        fn check(&self, now: Moment) -> Result<(), YieldReason> {
            self.deadline.check(now).map_err(YieldReason::Time)
        }
        /// Call before accepting a complete application message. Decoding/retained
        /// allocations still require their existing, potentially stricter budgets.
        fn admit_message(&mut self, bytes: usize, now: Moment) -> Result<(), YieldReason> {
            self.check(now)?;
            if self.messages >= MAX_MESSAGES {
                return Err(YieldReason::Messages);
            }
            if bytes > MAX_MESSAGE_BYTES - self.bytes {
                return Err(YieldReason::Bytes);
            }
            self.messages += 1;
            self.bytes += bytes;
            Ok(())
        }
        /// Accounting only. Never a ComponentPermit or authorization to sign.
        fn admit_private_component(&mut self, now: Moment) -> Result<(), YieldReason> {
            self.check(now)?;
            if self.private_entered {
                return Err(YieldReason::PrivateComponent);
            }
            self.private_entered = true;
            Ok(())
        }
    }

    #[test]
    fn burst_and_byte_limits_refuse_before_charge_and_keep_stricter_time_bound() {
        let mut clock = ClockSource::new([1; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(0), Duration::ZERO)
            .unwrap()
            .monotonic;
        let mut turn = TurnBudget::new(now).unwrap();
        for _ in 0..8 {
            turn.admit_message(1, now).unwrap();
        }
        assert_eq!(turn.admit_message(1, now), Err(YieldReason::Messages));
        let mut turn = TurnBudget::new(now).unwrap();
        assert_eq!(turn.admit_message(usize::MAX, now), Err(YieldReason::Bytes));
        turn.admit_message(MAX_MESSAGE_BYTES, now).unwrap();
        assert_eq!(turn.admit_message(1, now), Err(YieldReason::Bytes));
        turn.admit_private_component(now).unwrap();
        assert_eq!(
            turn.admit_private_component(now),
            Err(YieldReason::PrivateComponent)
        );
        let at = clock
            .sample(UnixTime::from_seconds(0), MAX_TURN)
            .unwrap()
            .monotonic;
        assert_eq!(turn.check(at), Err(YieldReason::Time(TimeError::Expired)));
    }
}
