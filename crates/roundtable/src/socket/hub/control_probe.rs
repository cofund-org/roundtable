//! Native control-frame liveness only. A Pong is never application/read evidence.
use super::{policy, HubError};
use crate::elapsed::Instant;

pub(super) struct ControlProbe {
    challenge: [u8; 16],
    started: Instant,
    flushed: Option<Instant>,
    early_reply: bool,
}
impl ControlProbe {
    pub fn new(now: Instant) -> Result<Self, HubError> {
        Self::with_entropy(now, crate::entropy::fill)
    }

    fn with_entropy(
        now: Instant,
        fill: impl FnOnce(&mut [u8]) -> Result<(), crate::entropy::EntropyUnavailable>,
    ) -> Result<Self, HubError> {
        let mut challenge = [0; 16];
        fill(&mut challenge).map_err(|_| HubError::Io)?;
        Ok(Self {
            challenge,
            started: now,
            flushed: None,
            early_reply: false,
        })
    }

    pub fn payload(&self) -> &[u8; 16] {
        &self.challenge
    }

    pub fn expired(&self, now: Instant) -> bool {
        let (start, duration) = self
            .flushed
            .map_or((self.started, policy::CONTROL_FLUSH), |sent| {
                (sent, policy::HEARTBEAT_REPLY)
            });
        now.checked_duration_since(start)
            .map_or(true, |elapsed| elapsed >= duration)
    }

    /// Hold one matching early reply until actual native flush. Unsolicited or
    /// old-cycle traffic cannot change either deadline or complete this probe.
    pub fn receive(&mut self, payload: &[u8], now: Instant) -> Result<bool, HubError> {
        if self.expired(now) {
            return Err(HubError::Timeout);
        }
        if payload != self.challenge {
            return Ok(false);
        }
        if self.flushed.is_some() {
            return Ok(true);
        }
        self.early_reply = true;
        Ok(false)
    }

    pub fn flushed(&mut self, now: Instant) -> Result<bool, HubError> {
        if self.expired(now) {
            return Err(HubError::Timeout);
        }
        if self.flushed.is_some() {
            return Err(HubError::Protocol);
        }
        self.flushed = Some(now);
        Ok(self.early_reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn probe(now: Instant, value: u8) -> ControlProbe {
        ControlProbe::with_entropy(now, |out| {
            out.fill(value);
            Ok(())
        })
        .unwrap()
    }

    #[test]
    fn old_cycle_and_wrong_replies_never_renew_the_original_deadline() {
        let now = Instant::now().unwrap();
        let mut first = probe(now, 1);
        assert!(!first.flushed(now).unwrap());
        assert!(first.receive(&[1; 16], now).unwrap());
        let mut second = probe(now, 2);
        assert!(!second.flushed(now).unwrap());
        for elapsed in 1..15 {
            assert!(!second
                .receive(
                    first.payload(),
                    now.checked_add(Duration::from_secs(elapsed)).unwrap()
                )
                .unwrap());
        }
        assert_eq!(
            second.receive(&[2; 16], now.checked_add(policy::HEARTBEAT_REPLY).unwrap()),
            Err(HubError::Timeout)
        );
    }

    #[test]
    fn early_match_needs_flush_and_no_flush_still_expires() {
        let now = Instant::now().unwrap();
        let mut pending = probe(now, 3);
        assert!(!pending.receive(&[3; 16], now).unwrap());
        assert!(!pending.receive(&[3; 16], now).unwrap());
        assert!(pending
            .flushed(now.checked_add(Duration::from_millis(1)).unwrap())
            .unwrap());
        let mut stalled = probe(now, 3);
        assert!(!stalled.receive(&[3; 16], now).unwrap());
        assert_eq!(
            stalled.flushed(now.checked_add(policy::CONTROL_FLUSH).unwrap()),
            Err(HubError::Timeout)
        );
    }

    #[test]
    fn duplicate_flush_and_backwards_time_cannot_rebase_the_probe() {
        let now = Instant::now().unwrap();
        let mut pending = probe(now, 4);
        assert!(!pending.flushed(now).unwrap());
        assert_eq!(pending.flushed(now), Err(HubError::Protocol));
        assert_eq!(
            pending.receive(&[4; 16], now.checked_sub(Duration::from_millis(1)).unwrap()),
            Err(HubError::Timeout)
        );
    }

    #[test]
    fn entropy_failure_never_creates_a_probe_or_retries() {
        let mut calls = 0;
        let result = ControlProbe::with_entropy(Instant::now().unwrap(), |out| {
            calls += 1;
            out[..4].fill(1);
            Err(crate::entropy::EntropyUnavailable)
        });
        assert!(matches!(result, Err(HubError::Io)));
        assert_eq!(calls, 1);
    }
}
