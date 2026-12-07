//! One original, nonserializable read attempt. Adapter observations carry no
//! mutation receipt or signing permission. A host must enforce read-only I/O,
//! coherent revision sampling and its original store incarnation independently.
use super::effects::Error;
use super::{
    identity::{OwnerGeneration, ReadKey},
    time::{Deadline, Moment},
};

/// Trusted adapter result, paired with owned facts by that adapter. This is an
/// observation at `revision`, not proof the store is still at that revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadReceipt {
    pub key: ReadKey,
    pub revision: u64,
}

enum State {
    Offered,
    Invoked,
    // The exact key was checked before entering this state and remains owned
    // by PendingRead; retain only the observed revision here.
    Observed(u64),
    Stopped,
}

/// A consumed/failed read cannot be retried or completed with a different key.
pub struct PendingRead {
    key: ReadKey,
    deadline: Deadline,
    state: State,
}
impl PendingRead {
    pub fn offered(key: ReadKey, deadline: Deadline) -> Self {
        Self {
            key,
            deadline,
            state: State::Offered,
        }
    }
    pub fn key(&self) -> ReadKey {
        self.key
    }
    fn current(&self, owner: OwnerGeneration, now: Moment) -> Result<(), Error> {
        if owner != self.key.operation().owner() {
            return Err(Error::Revoked);
        }
        self.deadline.check(now).map_err(Error::Time)
    }
    pub fn invoke(&mut self, owner: OwnerGeneration, now: Moment) -> Result<(), Error> {
        if !matches!(
            core::mem::replace(&mut self.state, State::Stopped),
            State::Offered
        ) {
            return Err(Error::WrongState);
        }
        self.current(owner, now)?;
        self.state = State::Invoked;
        Ok(())
    }
    pub fn observed(&mut self, receipt: ReadReceipt) -> Result<(), Error> {
        if !matches!(
            core::mem::replace(&mut self.state, State::Stopped),
            State::Invoked
        ) {
            return Err(Error::WrongState);
        }
        if receipt.key != self.key
            || self
                .key
                .expected_revision()
                .is_some_and(|expected| expected != receipt.revision)
        {
            return Err(Error::Binding);
        }
        self.state = State::Observed(receipt.revision);
        Ok(())
    }
    /// Validate again when the original controller receives the observation.
    /// Later effects still require fresh revision and live authority gates.
    pub fn accept(self, owner: OwnerGeneration, now: Moment) -> Result<ReadReceipt, Error> {
        self.current(owner, now)?;
        match self.state {
            State::Observed(revision) => Ok(ReadReceipt {
                key: self.key,
                revision,
            }),
            _ => Err(Error::WrongState),
        }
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
    fn setup() -> (ClockSource, Moment, OwnerGeneration, ReadKey) {
        let mut clock = ClockSource::new([1; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(10), Duration::ZERO)
            .unwrap()
            .monotonic;
        let owner = OwnerGeneration::from_fresh_id([2; 32]).unwrap();
        let op = OperationKey::new(
            Scope::new(Network::Regtest, [3; 32], [4; 32], [5; 32]).unwrap(),
            owner,
            OperationId::from_id([6; 32]).unwrap(),
        );
        (
            clock,
            now,
            owner,
            ReadKey::new(op, StoreKind::Wallet, Phase::FIRST, Some(7), b"query"),
        )
    }
    fn pending(key: ReadKey, now: Moment) -> PendingRead {
        PendingRead::offered(key, Deadline::after(now, Duration::from_secs(3)).unwrap())
    }
    #[test]
    fn observations_bind_every_request_and_do_not_conflate_latest_with_revision_zero() {
        let (_, now, owner, key) = setup();
        let alternatives = [
            ReadKey::new(
                key.operation(),
                StoreKind::Wallet,
                Phase::FIRST,
                None,
                b"query",
            ),
            ReadKey::new(
                key.operation(),
                StoreKind::Wallet,
                Phase::FIRST,
                Some(0),
                b"query",
            ),
            ReadKey::new(
                key.operation(),
                StoreKind::Wallet,
                Phase::FIRST.next().unwrap(),
                Some(7),
                b"query",
            ),
            ReadKey::new(
                key.operation(),
                StoreKind::Protocol,
                Phase::FIRST,
                Some(7),
                b"query",
            ),
            ReadKey::new(
                key.operation(),
                StoreKind::Wallet,
                Phase::FIRST,
                Some(7),
                b"different",
            ),
        ];
        assert_ne!(alternatives[0].digest(), alternatives[1].digest());
        for different in alternatives {
            assert_ne!(key.digest(), different.digest());
            let mut read = pending(key, now);
            read.invoke(owner, now).unwrap();
            assert_eq!(
                read.observed(ReadReceipt {
                    key: different,
                    revision: 7
                }),
                Err(Error::Binding)
            );
            assert_eq!(
                read.observed(ReadReceipt { key, revision: 7 }),
                Err(Error::WrongState)
            );
            assert_eq!(read.accept(owner, now), Err(Error::WrongState));
        }
    }
    #[test]
    fn completion_cannot_bypass_invocation_revision_owner_or_original_time() {
        let (mut clock, now, owner, key) = setup();
        let receipt = ReadReceipt { key, revision: 7 };
        let mut early = pending(key, now);
        assert_eq!(early.observed(receipt), Err(Error::WrongState));
        assert_eq!(early.invoke(owner, now), Err(Error::WrongState));
        let mut wrong_revision = pending(key, now);
        wrong_revision.invoke(owner, now).unwrap();
        assert_eq!(
            wrong_revision.observed(ReadReceipt {
                revision: 8,
                ..receipt
            }),
            Err(Error::Binding)
        );
        for mode in 0..4 {
            let mut read = pending(key, now);
            read.invoke(owner, now).unwrap();
            read.observed(receipt).unwrap();
            let result = match mode {
                0 => read.accept(owner, now),
                1 => read.accept(OwnerGeneration::from_fresh_id([9; 32]).unwrap(), now),
                2 => read.accept(
                    owner,
                    clock
                        .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
                        .unwrap()
                        .monotonic,
                ),
                _ => {
                    clock.invalidate().unwrap();
                    read.accept(
                        owner,
                        clock
                            .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
                            .unwrap()
                            .monotonic,
                    )
                }
            };
            if mode == 0 {
                assert_eq!(result, Ok(receipt));
            } else {
                assert!(result.is_err());
            }
        }
    }
}
