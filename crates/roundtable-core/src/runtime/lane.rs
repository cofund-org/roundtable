//! A bounded owning dispatcher slot for one protocol history or wallet store.
//! There is no worker, task spawning or private-signing command here. The host
//! creates exactly one lane under the corresponding native lease, and cannot
//! transfer that lease while `ready_to_release` is false.
use super::{
    effects::{CommitReceipt, ExpectedCommit, PendingCommit, ReceiptDisposition, State},
    identity::{EffectKey, OwnerGeneration, Scope, StoreKind},
    time::{Deadline, Moment},
};

/// Opaque dispatch handle, minted only by admission to the owning lane.
/// A queued handle is not evidence of invocation, durability or permission.
pub struct EffectHandle {
    key: EffectKey,
    dispatch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneError {
    Busy,
    Exhausted,
    Binding,
    AlreadyHandled,
    StaleHandle,
    CompletionPending,
    Effect(super::effects::Error),
}

pub struct CommitLane {
    scope: Scope,
    owner: OwnerGeneration,
    store: StoreKind,
    revision: u64,
    active: Option<(u64, PendingCommit)>,
    next_dispatch: u64,
    last: Option<EffectKey>,
}
impl CommitLane {
    /// `revision` comes from the protected loaded store, never a UI projection.
    /// This volatile dispatcher does not replace the durable operation index.
    pub fn new(scope: Scope, owner: OwnerGeneration, store: StoreKind, revision: u64) -> Self {
        Self {
            scope,
            owner,
            store,
            revision,
            active: None,
            last: None,
            next_dispatch: 1,
        }
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn ready_to_release(&self) -> bool {
        self.active.is_none()
    }
    pub fn offer(
        &mut self,
        expected: ExpectedCommit,
        deadline: Deadline,
    ) -> Result<EffectHandle, LaneError> {
        self.insert(PendingCommit::offered(expected, deadline))
    }
    /// Immutable wallet retention has completion duty but no live continuation.
    /// The host must keep it on the original store owner and bound payload.
    pub fn offer_retention(&mut self, expected: ExpectedCommit) -> Result<EffectHandle, LaneError> {
        self.insert(PendingCommit::retaining(expected).map_err(LaneError::Effect)?)
    }
    fn insert(&mut self, pending: PendingCommit) -> Result<EffectHandle, LaneError> {
        let key = pending.key();
        if self.active.is_some() {
            return Err(LaneError::Busy);
        }
        if self.last == Some(key) {
            return Err(LaneError::AlreadyHandled);
        }
        if key.operation().scope() != self.scope
            || key.operation().owner() != self.owner
            || key.store() != self.store
            || key.expected_revision() != self.revision
        {
            return Err(LaneError::Binding);
        }
        let dispatch = self.next_dispatch;
        self.next_dispatch = self
            .next_dispatch
            .checked_add(1)
            .ok_or(LaneError::Exhausted)?;
        self.active = Some((dispatch, pending));
        Ok(EffectHandle { key, dispatch })
    }
    fn active(&mut self, handle: &EffectHandle) -> Result<&mut PendingCommit, LaneError> {
        self.active
            .as_mut()
            .filter(|(dispatch, p)| *dispatch == handle.dispatch && p.key() == handle.key)
            .map(|(_, p)| p)
            .ok_or(LaneError::StaleHandle)
    }
    pub fn invoke(
        &mut self,
        handle: &EffectHandle,
        owner: OwnerGeneration,
        now: Moment,
    ) -> Result<(), LaneError> {
        self.active(handle)?
            .invoke(owner, now)
            .map_err(LaneError::Effect)
    }
    pub fn invoke_retention(
        &mut self,
        handle: &EffectHandle,
        owner: OwnerGeneration,
    ) -> Result<(), LaneError> {
        self.active(handle)?
            .invoke_retention(owner)
            .map_err(LaneError::Effect)
    }
    pub fn stop(&mut self, handle: &EffectHandle) -> Result<(), LaneError> {
        self.active(handle)?.stop();
        Ok(())
    }
    pub fn indeterminate(&mut self, handle: &EffectHandle) -> Result<(), LaneError> {
        self.active(handle)?
            .indeterminate()
            .map_err(LaneError::Effect)
    }
    pub fn committed(
        &mut self,
        handle: &EffectHandle,
        receipt: CommitReceipt,
    ) -> Result<ReceiptDisposition, LaneError> {
        let result = self
            .active(handle)?
            .committed(receipt)
            .map_err(LaneError::Effect)?;
        self.revision = receipt.resulting_revision;
        Ok(result)
    }
    /// Positive adapter rollback evidence; never inferred from a failed reply.
    pub fn aborted(&mut self, handle: &EffectHandle) -> Result<(), LaneError> {
        self.active(handle)?.aborted().map_err(LaneError::Effect)
    }
    pub fn can_continue(
        &mut self,
        handle: &EffectHandle,
        owner: OwnerGeneration,
        now: Moment,
    ) -> Result<bool, LaneError> {
        Ok(self.active(handle)?.can_continue(owner, now))
    }
    /// Consume terminal accounting only after the adapter result has reached
    /// the original operation. Indeterminate/invoked work retains its slot.
    pub fn finish(&mut self, handle: &EffectHandle) -> Result<(), LaneError> {
        if !matches!(
            self.active(handle)?.state(),
            State::Committed | State::NotStarted | State::Aborted
        ) {
            return Err(LaneError::CompletionPending);
        }
        self.last = Some(handle.key);
        self.active = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        runtime::{
            identity::{OperationId, OperationKey, Phase},
            time::{ClockSource, UnixTime},
        },
        Network,
    };
    use core::time::Duration;
    #[test]
    fn delayed_adapter_keeps_one_slot_and_old_completion_duty_until_known() {
        let scope = Scope::new(Network::Mutinynet, [1; 32], [2; 32], [3; 32]).unwrap();
        let owner = OwnerGeneration::from_fresh_id([4; 32]).unwrap();
        let op = OperationKey::new(scope, owner, OperationId::from_id([5; 32]).unwrap());
        let key = EffectKey::new(op, StoreKind::Protocol, Phase::FIRST, 7, b"commit-a");
        let expected = ExpectedCommit::new(key, 8, [6; 32]).unwrap();
        let mut clock = ClockSource::new([1; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(100), Duration::ZERO)
            .unwrap()
            .monotonic;
        let deadline = Deadline::after(now, Duration::from_secs(30)).unwrap();
        let mut lane = CommitLane::new(scope, owner, StoreKind::Protocol, 7);
        let handle = lane.offer(expected, deadline).unwrap();
        assert!(matches!(
            lane.offer(expected, deadline),
            Err(LaneError::Busy)
        ));
        lane.invoke(&handle, owner, now).unwrap();
        lane.stop(&handle).unwrap();
        lane.indeterminate(&handle).unwrap();
        assert!(!lane.ready_to_release());
        assert_eq!(lane.revision(), 7);
        assert_eq!(lane.finish(&handle), Err(LaneError::CompletionPending));
        assert!(!lane.ready_to_release());
        assert!(matches!(
            lane.offer(expected, deadline),
            Err(LaneError::Busy)
        ));
        // The delayed adapter then reconciles the exact surviving record.
        let receipt = CommitReceipt {
            key,
            resulting_revision: 8,
            records: [6; 32],
        };
        assert_eq!(
            lane.committed(&handle, receipt),
            Ok(ReceiptDisposition::RecordedAfterStop)
        );
        assert_eq!(
            lane.committed(&handle, receipt),
            Ok(ReceiptDisposition::Duplicate)
        );
        assert_eq!(lane.revision(), 8);
        assert!(!lane.can_continue(&handle, owner, now).unwrap());
        lane.finish(&handle).unwrap();
        assert!(lane.ready_to_release());
        assert!(matches!(
            lane.offer(expected, deadline),
            Err(LaneError::AlreadyHandled)
        ));
        let next = EffectKey::new(
            op,
            StoreKind::Protocol,
            Phase::FIRST.next().unwrap(),
            8,
            b"commit-b",
        );
        let next_handle = lane
            .offer(ExpectedCommit::new(next, 9, [7; 32]).unwrap(), deadline)
            .unwrap();
        assert_eq!(
            lane.committed(&handle, receipt),
            Err(LaneError::StaleHandle)
        );
        lane.stop(&next_handle).unwrap();
        lane.finish(&next_handle).unwrap();
        assert_eq!(
            lane.revision(),
            8,
            "pre-invocation cancellation is not a write"
        );
    }
    #[test]
    fn cross_history_role_and_stale_revision_cannot_enter_the_owned_lane() {
        let scope = Scope::new(Network::Mutinynet, [1; 32], [2; 32], [3; 32]).unwrap();
        let owner = OwnerGeneration::from_fresh_id([4; 32]).unwrap();
        let mut clock = ClockSource::new([2; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(0), Duration::ZERO)
            .unwrap()
            .monotonic;
        let deadline = Deadline::after(now, Duration::from_secs(30)).unwrap();
        let mut lane = CommitLane::new(scope, owner, StoreKind::Protocol, 10);
        for (s, store, revision) in [
            (
                Scope::new(Network::Mutinynet, [1; 32], [2; 32], [9; 32]).unwrap(),
                StoreKind::Protocol,
                10,
            ),
            (scope, StoreKind::Wallet, 10),
            (scope, StoreKind::Protocol, 9),
        ] {
            let op = OperationKey::new(s, owner, OperationId::from_id([5; 32]).unwrap());
            let key = EffectKey::new(op, store, Phase::FIRST, revision, b"x");
            assert!(matches!(
                lane.offer(
                    ExpectedCommit::new(key, revision + 1, [6; 32]).unwrap(),
                    deadline
                ),
                Err(LaneError::Binding)
            ));
        }
        assert!(lane.ready_to_release());
        lane.next_dispatch = u64::MAX;
        let op = OperationKey::new(scope, owner, OperationId::from_id([5; 32]).unwrap());
        let key = EffectKey::new(op, StoreKind::Protocol, Phase::FIRST, 10, b"x");
        let expected = ExpectedCommit::new(key, 11, [6; 32]).unwrap();
        assert!(matches!(
            lane.offer(expected, deadline),
            Err(LaneError::Exhausted)
        ));
        assert!(matches!(
            lane.offer(expected, deadline),
            Err(LaneError::Exhausted)
        ));
        assert!(lane.ready_to_release());
    }

    #[test]
    fn wallet_metadata_keeps_revision_but_still_needs_the_exact_dispatched_commit() {
        let scope = Scope::new(Network::Mutinynet, [1; 32], [2; 32], [3; 32]).unwrap();
        let owner = OwnerGeneration::from_fresh_id([4; 32]).unwrap();
        let op = OperationKey::new(scope, owner, OperationId::from_id([5; 32]).unwrap());
        let key = EffectKey::new(op, StoreKind::Wallet, Phase::FIRST, 7, b"metadata-a");
        let protocol = EffectKey::new(op, StoreKind::Protocol, Phase::FIRST, 7, b"record");
        assert!(ExpectedCommit::new(key, 7, [6; 32]).is_err());
        assert!(ExpectedCommit::wallet_metadata(protocol, [6; 32]).is_err());
        assert!(ExpectedCommit::wallet_metadata(key, [0; 32]).is_err());
        let expected = ExpectedCommit::wallet_metadata(key, [6; 32]).unwrap();
        let mut clock = ClockSource::new([3; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(0), Duration::ZERO)
            .unwrap()
            .monotonic;
        let deadline = Deadline::after(now, Duration::from_secs(30)).unwrap();
        let mut lane = CommitLane::new(scope, owner, StoreKind::Wallet, 7);
        let handle = lane.offer(expected, deadline).unwrap();
        lane.invoke(&handle, owner, now).unwrap();
        assert!(!lane.can_continue(&handle, owner, now).unwrap());
        let receipt = CommitReceipt {
            key,
            resulting_revision: 7,
            records: [6; 32],
        };
        assert_eq!(
            lane.committed(&handle, receipt),
            Ok(ReceiptDisposition::Recorded)
        );
        assert_eq!(lane.revision(), 7);
        assert!(lane.can_continue(&handle, owner, now).unwrap());
        lane.finish(&handle).unwrap();

        let next = EffectKey::new(
            op,
            StoreKind::Wallet,
            Phase::FIRST.next().unwrap(),
            7,
            b"metadata-b",
        );
        let next_handle = lane
            .offer(
                ExpectedCommit::wallet_metadata(next, [7; 32]).unwrap(),
                deadline,
            )
            .unwrap();
        lane.invoke(&next_handle, owner, now).unwrap();
        assert_eq!(
            lane.committed(&handle, receipt),
            Err(LaneError::StaleHandle)
        );
        // The revision is unchanged for both transactions; that fact, or the
        // previous metadata's digest, cannot certify the second operation.
        let wrong = CommitReceipt {
            key: next,
            ..receipt
        };
        assert_eq!(
            lane.committed(&next_handle, wrong),
            Err(LaneError::Effect(super::super::effects::Error::Binding))
        );
        assert!(!lane.ready_to_release());
        let exact = CommitReceipt {
            records: [7; 32],
            ..wrong
        };
        assert_eq!(
            lane.committed(&next_handle, exact),
            Ok(ReceiptDisposition::RecordedAfterStop)
        );
        assert!(!lane.can_continue(&next_handle, owner, now).unwrap());
        lane.finish(&next_handle).unwrap();
        assert_eq!(lane.revision(), 7);
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    use crate::{
        runtime::{
            identity::{OperationId, OperationKey, Phase},
            time::{ClockSource, UnixTime},
        },
        Network,
    };
    use core::time::Duration;
    #[test]
    fn immutable_retention_has_no_continuation_and_cannot_bypass_an_ordinary_deadline() {
        let scope = Scope::new(Network::Regtest, [1; 32], [2; 32], [3; 32]).unwrap();
        let owner = OwnerGeneration::from_fresh_id([4; 32]).unwrap();
        let operation = OperationKey::new(scope, owner, OperationId::from_id([5; 32]).unwrap());
        let key = EffectKey::new(operation, StoreKind::Wallet, Phase::FIRST, 7, b"held");
        let expected = ExpectedCommit::wallet_metadata(key, [6; 32]).unwrap();
        let mut clock = ClockSource::new([7; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(0), Duration::ZERO)
            .unwrap()
            .monotonic;
        let deadline = Deadline::after(now, Duration::from_secs(1)).unwrap();
        let later = clock
            .sample(UnixTime::from_seconds(2), Duration::from_secs(2))
            .unwrap()
            .monotonic;
        let mut live = CommitLane::new(scope, owner, StoreKind::Wallet, 7);
        let ordinary = live.offer(expected, deadline).unwrap();
        assert!(live.invoke_retention(&ordinary, owner).is_err());
        assert!(live.invoke(&ordinary, owner, later).is_err());
        live.finish(&ordinary).unwrap();
        let mut lane = CommitLane::new(scope, owner, StoreKind::Wallet, 7);
        assert!(lane
            .offer_retention(ExpectedCommit::new(key, 8, [6; 32]).unwrap())
            .is_err());
        let handle = lane.offer_retention(expected).unwrap();
        assert!(lane.invoke(&handle, owner, now).is_err());
        lane.invoke_retention(&handle, owner).unwrap();
        lane.stop(&handle).unwrap();
        lane.indeterminate(&handle).unwrap();
        assert!(!lane.ready_to_release());
        assert!(lane.offer_retention(expected).is_err());
        assert!(lane.finish(&handle).is_err());
        let receipt = CommitReceipt {
            key,
            resulting_revision: 7,
            records: [6; 32],
        };
        assert_eq!(
            lane.committed(&handle, receipt),
            Ok(ReceiptDisposition::RecordedAfterStop)
        );
        assert!(!lane.can_continue(&handle, owner, now).unwrap());
        assert!(!lane.can_continue(&handle, owner, later).unwrap());
        lane.finish(&handle).unwrap();
        assert!(lane.ready_to_release());
        assert!(lane.offer_retention(expected).is_err());
    }
}
