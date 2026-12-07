//! Completion accounting for one exact durable effect.
//!
//! Only the owning adapter dispatcher may feed outcomes here. This reducer
//! cannot verify fsync/SQL itself, mint private authority, or arbitrate a host
//! lease. Native adapters must retain the original lease through unresolved
//! invocation and serialize revoke against the actual invocation boundary.
use super::{
    identity::{EffectKey, OwnerGeneration},
    time::{Deadline, Moment, TimeError},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedCommit {
    key: EffectKey,
    resulting_revision: u64,
    records: [u8; 32],
}
impl ExpectedCommit {
    pub fn key(self) -> EffectKey {
        self.key
    }
    /// `records` is the domain's canonical record/object digest; the target
    /// revision/position is determined before invocation under its native CAS.
    pub fn new(key: EffectKey, resulting_revision: u64, records: [u8; 32]) -> Result<Self, Error> {
        if resulting_revision <= key.expected_revision() || records == [0; 32] {
            return Err(Error::Binding);
        }
        Ok(Self {
            key,
            resulting_revision,
            records,
        })
    }

    /// The native wallet may commit metadata with no staged BDK changes. Its
    /// existing graph revision then stays unchanged. Keep this explicit and
    /// wallet-only; protocol journal positions still advance through `new`.
    ///
    /// A revision match alone can never reconcile this commit. The adapter
    /// must establish the exact operation/metadata association and digest, or
    /// leave its outcome indeterminate without promoting the candidate.
    pub fn wallet_metadata(key: EffectKey, records: [u8; 32]) -> Result<Self, Error> {
        if key.store() != super::identity::StoreKind::Wallet || records == [0; 32] {
            return Err(Error::Binding);
        }
        Ok(Self {
            key,
            resulting_revision: key.expected_revision(),
            records,
        })
    }
}

/// Adapter evidence, not a UI input. Public construction is for host adapters;
/// it does not assert that a transaction actually reached durability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitReceipt {
    pub key: EffectKey,
    pub resulting_revision: u64,
    pub records: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Offered,
    Invoked,
    Committed,
    NotStarted,
    Indeterminate,
    /// The adapter positively completed rollback after invocation. This is a
    /// stopped attempt, not permission to replay a private operation.
    Aborted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Binding,
    WrongState,
    Revoked,
    Time(TimeError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiptDisposition {
    /// Recorded once; any dependent step still needs its own live admission.
    Recorded,
    /// Original completion duty was resolved; no dependent private work.
    RecordedAfterStop,
    Duplicate,
}

/// Nonserializable live accounting. Dropping it never proves NotStarted;
/// the owning lane must retain it (and the lease) while duty is outstanding.
pub struct PendingCommit {
    expected: ExpectedCommit,
    deadline: Option<Deadline>,
    state: State,
    stopped: bool,
}
impl PendingCommit {
    pub fn offered(expected: ExpectedCommit, deadline: Deadline) -> Self {
        Self {
            expected,
            deadline: Some(deadline),
            state: State::Offered,
            stopped: false,
        }
    }
    /// Accounting for immutable wallet evidence only. The adapter must restrict
    /// the payload and actual write to retention; this never grants continuation.
    pub fn retaining(expected: ExpectedCommit) -> Result<Self, Error> {
        if expected.key.store() != super::identity::StoreKind::Wallet
            || expected.resulting_revision != expected.key.expected_revision()
        {
            return Err(Error::Binding);
        }
        Ok(Self {
            expected,
            deadline: None,
            state: State::Offered,
            stopped: true,
        })
    }
    /// Original adapter label, not live authority. No clock is renewed to save
    /// already accepted immutable bytes after cancellation. Ordinary offered
    /// mutations cannot use this boundary.
    pub fn invoke_retention(&mut self, owner: OwnerGeneration) -> Result<(), Error> {
        if self.deadline.is_some() || self.state != State::Offered {
            return Err(Error::WrongState);
        }
        if owner != self.expected.key.operation().owner() {
            self.stop();
            return Err(Error::Revoked);
        }
        self.state = State::Invoked;
        Ok(())
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn key(&self) -> EffectKey {
        self.expected.key
    }
    pub fn needs_completion(&self) -> bool {
        matches!(self.state, State::Invoked | State::Indeterminate)
    }
    pub fn can_continue(&self, owner: OwnerGeneration, now: Moment) -> bool {
        self.state == State::Committed
            && !self.stopped
            && owner == self.expected.key.operation().owner()
            && self
                .deadline
                .is_some_and(|deadline| deadline.check(now).is_ok())
    }

    /// Called under the host's admission/revoke guard immediately before the
    /// adapter may mutate. No await may separate this from actual invocation.
    pub fn invoke(&mut self, owner: OwnerGeneration, now: Moment) -> Result<(), Error> {
        let deadline = self.deadline.ok_or(Error::WrongState)?;
        if self.state != State::Offered {
            return Err(Error::WrongState);
        }
        if self.stopped || owner != self.expected.key.operation().owner() {
            self.stop();
            return Err(Error::Revoked);
        }
        if let Err(error) = deadline.check(now) {
            self.stop();
            return Err(Error::Time(error));
        }
        self.state = State::Invoked;
        Ok(())
    }

    /// Cancellation/timeout/continuity loss cannot retract invoked storage.
    pub fn stop(&mut self) {
        self.stopped = true;
        if self.state == State::Offered {
            self.state = State::NotStarted;
        }
    }

    /// A lost/uncertain reply retains the original completion duty. There is no
    /// reset or retry API. Exact native reconciliation may still supply receipt.
    pub fn indeterminate(&mut self) -> Result<(), Error> {
        if !self.needs_completion() {
            return Err(Error::WrongState);
        }
        self.stopped = true;
        self.state = State::Indeterminate;
        Ok(())
    }

    /// Only a native adapter with positive atomic rollback evidence may call
    /// this. An error return, timeout or dropped reply is insufficient.
    pub fn aborted(&mut self) -> Result<(), Error> {
        if self.state != State::Invoked {
            return Err(Error::WrongState);
        }
        self.stopped = true;
        self.state = State::Aborted;
        Ok(())
    }

    fn poison(&mut self) {
        self.stopped = true;
        // A contradictory adapter completion cannot certify that no mutation
        // occurred, even if our dispatch record still says Offered/NotStarted.
        if matches!(
            self.state,
            State::Offered | State::NotStarted | State::Aborted
        ) {
            self.state = State::Indeterminate;
        }
    }

    pub fn committed(&mut self, receipt: CommitReceipt) -> Result<ReceiptDisposition, Error> {
        let expected = self.expected;
        if receipt.key != expected.key
            || receipt.resulting_revision != expected.resulting_revision
            || receipt.records != expected.records
        {
            // Do not abandon the original writer's completion obligation.
            self.poison();
            return Err(Error::Binding);
        }
        if self.state == State::Committed {
            return Ok(ReceiptDisposition::Duplicate);
        }
        if !self.needs_completion() {
            self.poison();
            return Err(Error::WrongState);
        }
        self.state = State::Committed;
        Ok(if self.stopped {
            ReceiptDisposition::RecordedAfterStop
        } else {
            ReceiptDisposition::Recorded
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        runtime::{
            identity::{OperationId, OperationKey, Phase, Scope, StoreKind},
            time::{ClockSource, UnixTime},
        },
        Network,
    };
    use core::time::Duration;
    fn setup() -> (
        ClockSource,
        Moment,
        OwnerGeneration,
        ExpectedCommit,
        CommitReceipt,
    ) {
        let mut clock = ClockSource::new([1; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(10), Duration::ZERO)
            .unwrap()
            .monotonic;
        let owner = OwnerGeneration::from_fresh_id([2; 32]).unwrap();
        let operation = OperationKey::new(
            Scope::new(Network::Mutinynet, [3; 32], [4; 32], [5; 32]).unwrap(),
            owner,
            OperationId::from_id([6; 32]).unwrap(),
        );
        let key = EffectKey::new(
            operation,
            StoreKind::Protocol,
            Phase::FIRST,
            10,
            b"canonical Entering",
        );
        let expected = ExpectedCommit::new(key, 11, [7; 32]).unwrap();
        let receipt = CommitReceipt {
            key,
            resulting_revision: 11,
            records: [7; 32],
        };
        (clock, now, owner, expected, receipt)
    }
    fn pending(expected: ExpectedCommit, now: Moment) -> PendingCommit {
        PendingCommit::offered(
            expected,
            Deadline::after(now, Duration::from_secs(30)).unwrap(),
        )
    }
    #[test]
    fn positive_abort_stops_the_attempt_and_contradictory_receipt_retains_duty() {
        let (_, now, owner, expected, receipt) = setup();
        let mut work = pending(expected, now);
        assert_eq!(work.aborted(), Err(Error::WrongState));
        work.invoke(owner, now).unwrap();
        work.aborted().unwrap();
        assert_eq!(work.state(), State::Aborted);
        assert!(!work.can_continue(owner, now));
        assert_eq!(work.invoke(owner, now), Err(Error::WrongState));
        assert_eq!(work.committed(receipt), Err(Error::WrongState));
        assert_eq!(work.state(), State::Indeterminate);
        assert!(work.needs_completion());
    }
    #[test]
    fn admission_is_not_invocation_or_commit_and_duplicate_receipt_is_idempotent() {
        let (_, now, owner, expected, receipt) = setup();
        let mut work = pending(expected, now);
        assert!(!work.can_continue(owner, now));
        assert_eq!(work.committed(receipt), Err(Error::WrongState));
        assert_eq!(work.state(), State::Indeterminate);
        assert!(work.needs_completion());
        assert_eq!(work.invoke(owner, now), Err(Error::WrongState));
        let mut work = pending(expected, now);
        work.invoke(owner, now).unwrap();
        assert_eq!(work.invoke(owner, now), Err(Error::WrongState));
        assert!(!work.can_continue(owner, now));
        assert_eq!(work.committed(receipt), Ok(ReceiptDisposition::Recorded));
        assert!(work.can_continue(owner, now));
        assert_eq!(work.committed(receipt), Ok(ReceiptDisposition::Duplicate));
        assert!(!work.needs_completion());
    }
    #[test]
    fn cancellation_before_entry_refuses_but_after_entry_keeps_completion_duty() {
        let (_, now, owner, expected, receipt) = setup();
        let mut before = pending(expected, now);
        before.stop();
        assert_eq!(before.state(), State::NotStarted);
        assert_eq!(before.invoke(owner, now), Err(Error::WrongState));
        let mut after = pending(expected, now);
        after.invoke(owner, now).unwrap();
        after.stop();
        assert!(after.needs_completion());
        assert_eq!(after.state(), State::Invoked);
        assert_eq!(
            after.committed(receipt),
            Ok(ReceiptDisposition::RecordedAfterStop)
        );
        assert!(!after.can_continue(owner, now));
    }
    #[test]
    fn timeout_and_lost_receipt_never_make_invocation_retryable() {
        let (mut clock, now, owner, expected, receipt) = setup();
        let mut work = pending(expected, now);
        work.invoke(owner, now).unwrap();
        let late = clock
            .sample(UnixTime::from_seconds(10), Duration::from_secs(30))
            .unwrap()
            .monotonic;
        work.indeterminate().unwrap();
        assert!(work.needs_completion());
        assert_eq!(work.invoke(owner, late), Err(Error::WrongState));
        assert_eq!(
            work.committed(receipt),
            Ok(ReceiptDisposition::RecordedAfterStop)
        );
        assert!(!work.can_continue(owner, late));
        // Even a response delivered without a timer callback cannot extend the bound.
        let mut other = pending(expected, now);
        other.invoke(owner, now).unwrap();
        other.committed(receipt).unwrap();
        assert!(!other.can_continue(owner, late));
        let mut queued = pending(expected, now);
        assert_eq!(
            queued.invoke(owner, late),
            Err(Error::Time(TimeError::Expired))
        );
        assert_eq!(queued.state(), State::NotStarted);
    }
    #[test]
    fn wrong_receipt_poisoning_retains_original_duty_and_never_advances() {
        let (_, now, owner, expected, receipt) = setup();
        let mut wrong_key = receipt;
        wrong_key.key = EffectKey::new(
            receipt.key.operation(),
            StoreKind::Protocol,
            Phase::FIRST.next().unwrap(),
            10,
            b"canonical Entering",
        );
        let mut wrong_revision = receipt;
        wrong_revision.resulting_revision = 12;
        let mut wrong_bytes = receipt;
        wrong_bytes.records = [8; 32];
        for wrong in [wrong_key, wrong_revision, wrong_bytes] {
            let mut work = pending(expected, now);
            work.invoke(owner, now).unwrap();
            assert_eq!(work.committed(wrong), Err(Error::Binding));
            assert!(work.needs_completion());
            assert!(!work.can_continue(owner, now));
            assert_eq!(
                work.committed(receipt),
                Ok(ReceiptDisposition::RecordedAfterStop)
            );
            assert!(!work.can_continue(owner, now));
        }
    }
    #[test]
    fn old_owner_completion_and_new_epoch_cannot_advance_replacement_owner() {
        let (mut clock, now, owner, expected, receipt) = setup();
        let replacement = OwnerGeneration::from_fresh_id([99; 32]).unwrap();
        let mut work = pending(expected, now);
        work.invoke(owner, now).unwrap();
        work.stop();
        work.committed(receipt).unwrap();
        assert!(!work.can_continue(replacement, now));
        clock.invalidate().unwrap();
        let resumed = clock
            .sample(UnixTime::from_seconds(10), Duration::ZERO)
            .unwrap()
            .monotonic;
        let mut unrevoked = pending(expected, now);
        unrevoked.invoke(owner, now).unwrap();
        unrevoked.committed(receipt).unwrap();
        assert!(!unrevoked.can_continue(owner, resumed));
    }
}
