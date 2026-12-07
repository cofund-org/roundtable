//! Configured limits and conservative observed working concurrency are distinct.
use super::policy;
use crate::clock::Instant;
use std::time::Duration;
#[derive(Default)]
pub(crate) struct SubscriptionAdmission {
    advertised: Option<usize>,
    working: Option<usize>,
    serial_trial: bool,
    last_probe: Option<Instant>,
    probing: bool,
}
impl SubscriptionAdmission {
    pub fn advertised(&mut self, limit: Option<usize>) {
        self.advertised = limit;
    }
    pub fn cap(&self) -> usize {
        let ceiling = self
            .advertised
            .unwrap_or(policy::SUBSCRIPTIONS)
            .min(policy::SUBSCRIPTIONS);
        let working = if self.serial_trial {
            1
        } else {
            self.working.unwrap_or(ceiling)
        };
        (working + usize::from(self.probing)).min(ceiling)
    }
    pub fn refused(&mut self, concurrent: usize, now: Instant) {
        self.last_probe = Some(now);
        if self.probing {
            self.probing = false;
            return;
        }
        // A refusal amid concurrency asks for an isolated trial. It does not
        // claim a numeric relay limit or turn a refusal into zero capacity.
        if concurrent > 1 {
            self.serial_trial = true;
        }
    }
    pub fn served(&mut self, concurrent: usize) {
        if self.serial_trial && concurrent == 1 {
            self.working = Some(1);
            self.serial_trial = false;
        }
        if self.probing && concurrent > self.working.unwrap_or(0) {
            self.working = Some(concurrent);
            self.probing = false;
        }
    }
    pub fn maybe_probe(&mut self, now: Instant, older_waits: bool) {
        if older_waits || self.serial_trial || self.probing || self.working.is_none() {
            return;
        }
        if self
            .last_probe
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(300))
        {
            return;
        }
        self.last_probe = Some(now);
        self.probing = true;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_zero_is_unavailable_but_refusal_is_not_a_numeric_limit() {
        let mut limits = SubscriptionAdmission::default();
        let now = Instant::now();
        limits.refused(1, now);
        assert_eq!(limits.cap(), 16);
        limits.refused(4, now);
        assert_eq!(limits.cap(), 1);
        limits.served(1);
        assert_eq!(limits.working, Some(1));
        limits.maybe_probe(now + Duration::from_secs(301), true);
        assert_eq!(limits.cap(), 1);
        limits.maybe_probe(now + Duration::from_secs(301), false);
        assert_eq!(limits.cap(), 2);
        limits.refused(2, now + Duration::from_secs(302));
        assert_eq!(limits.cap(), 1);
        limits.advertised(Some(0));
        assert_eq!(limits.cap(), 0);
    }
}
