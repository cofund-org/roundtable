//! Application responsiveness only. No history or signing evidence is emitted.
//! Hosts correlate the subscription, account wire bytes/slots, and retain the
//! slot until CLOSE completes or the connection generation retires.
use super::{Error as SendError, SendEvidence};
use crate::transport::time::{Deadline, Moment};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    Event,
    End,
    Refused,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Pending,
    Matched,
    Refused,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Deadline,
    Evidence,
    Limit,
}

pub struct ApplicationProbe {
    evidence: SendEvidence,
    deadline: Deadline,
    outcome: Outcome,
    events: u8,
}
impl ApplicationProbe {
    pub fn new(evidence: SendEvidence, deadline: Deadline) -> Self {
        Self {
            evidence,
            deadline,
            outcome: Outcome::Pending,
            events: 0,
        }
    }
    fn admitted(&self, now: Moment) -> Result<bool, Error> {
        self.deadline.remaining(now).map_err(|_| Error::Deadline)?;
        match self.evidence.response(self.evidence.key()) {
            Ok(_) => Ok(true),
            Err(SendError::AwaitingFlush) => Ok(false),
            _ => Err(Error::Evidence),
        }
    }
    /// Invoke only for an exactly matched subscription from this generation.
    /// AUTH/NOTICE/unrelated replies are not completions and do not renew time.
    pub fn receive(&mut self, reply: Reply, now: Moment) -> Result<Outcome, Error> {
        self.admitted(now)?;
        match reply {
            Reply::Event => {
                if self.events != 0 || self.outcome != Outcome::Pending {
                    return Err(Error::Limit);
                }
                self.events += 1;
            }
            Reply::End => {
                if self.outcome == Outcome::Pending {
                    self.outcome = Outcome::Matched;
                }
            }
            Reply::Refused => self.outcome = Outcome::Refused,
        }
        self.progress(now)
    }
    pub fn progress(&self, now: Moment) -> Result<Outcome, Error> {
        if self.admitted(now)? {
            Ok(self.outcome)
        } else {
            Ok(Outcome::Pending)
        }
    }
    /// Queued before codec handoff still has the same fixed timeout.
    pub fn check_deadline(&self, now: Moment) -> Result<(), Error> {
        self.deadline
            .remaining(now)
            .map(|_| ())
            .map_err(|_| Error::Deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::nostr::{
        ConnectionToken, EvidenceClass, OwnerToken, Purpose, RequestId, RequestKey, SendTicket,
    };
    use crate::transport::time::{ClockSource, UnixTime};
    use std::time::Duration;
    fn now(clock: &mut ClockSource, ms: u64) -> Moment {
        clock
            .sample(UnixTime::from_seconds(1), Duration::from_millis(ms))
            .unwrap()
            .monotonic
    }
    fn fixture(
        class: EvidenceClass,
    ) -> (ApplicationProbe, SendTicket, ClockSource, ConnectionToken) {
        let mut clock = ClockSource::new([1; 16]).unwrap();
        let first = now(&mut clock, 0);
        let connection = ConnectionToken::new();
        let key = RequestKey::new(
            connection.clone(),
            OwnerToken::new(),
            RequestId::Subscription([1; 36]),
            [2; 32],
            Purpose::Keepalive,
        );
        let (evidence, ticket) = SendEvidence::new(key, class);
        (
            ApplicationProbe::new(
                evidence,
                Deadline::after(first, Duration::from_secs(15)).unwrap(),
            ),
            ticket,
            clock,
            connection,
        )
    }
    #[test]
    fn application_probe_admission_early_eose_flush_and_refusal() {
        let (mut probe, ticket, mut clock, _) = fixture(EvidenceClass::LocalFlushed);
        assert_eq!(
            probe.receive(Reply::End, now(&mut clock, 0)),
            Err(Error::Evidence)
        );
        ticket.start().unwrap();
        assert_eq!(
            probe.receive(Reply::Event, now(&mut clock, 1)),
            Ok(Outcome::Pending)
        );
        assert_eq!(
            probe.receive(Reply::End, now(&mut clock, 2)),
            Ok(Outcome::Pending)
        );
        ticket.local_flushed().unwrap();
        assert_eq!(probe.progress(now(&mut clock, 3)), Ok(Outcome::Matched));
        assert_eq!(
            probe.receive(Reply::Refused, now(&mut clock, 4)),
            Ok(Outcome::Refused)
        );
        assert_eq!(
            probe.receive(Reply::End, now(&mut clock, 5)),
            Ok(Outcome::Refused)
        );
    }
    #[test]
    fn application_probe_correlated_mode_never_mints_flush_or_extends_deadline() {
        let (mut probe, ticket, mut clock, connection) = fixture(EvidenceClass::CorrelatedResponse);
        ticket.start().unwrap();
        assert_eq!(ticket.local_flushed(), Err(SendError::Unsupported));
        for tick in 0..15 {
            assert_eq!(
                probe.progress(now(&mut clock, tick * 1000)),
                Ok(Outcome::Pending)
            );
        }
        assert_eq!(
            probe.receive(Reply::End, now(&mut clock, 15_000)),
            Err(Error::Deadline)
        );
        connection.revoke();
        assert_eq!(
            probe.progress(now(&mut clock, 15_001)),
            Err(Error::Deadline)
        );
    }
    #[test]
    fn application_probe_old_owner_or_second_event_cannot_complete() {
        let (mut probe, ticket, mut clock, connection) = fixture(EvidenceClass::LocalFlushed);
        ticket.start().unwrap();
        ticket.local_flushed().unwrap();
        probe.receive(Reply::Event, now(&mut clock, 0)).unwrap();
        assert_eq!(
            probe.receive(Reply::Event, now(&mut clock, 1)),
            Err(Error::Limit)
        );
        connection.revoke();
        assert_eq!(
            probe.receive(Reply::End, now(&mut clock, 2)),
            Err(Error::Evidence)
        );
    }
}
