//! Store opening may complete several existing initialization transactions.
//! Success pairs the original request with one owned store handle. Failure is
//! not evidence of rollback, and never authorizes replay of an older command.
use super::{
    effects::Error,
    identity::{OpenKey, OwnerGeneration},
    time::{Deadline, Moment},
};

/// Trusted adapter observation paired with its exact opened handle. This is not
/// a mutation receipt or proof that the observed revision is still current.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenReceipt {
    pub key: OpenKey,
    pub revision: u64,
}

enum State {
    Offered,
    Invoked,
    Completed(u64),
    Stopped,
}

/// A single, nonserializable opening attempt. Once invoked, the host owns its
/// completion/cleanup independently of the caller's continuing authority.
pub struct PendingOpen {
    key: OpenKey,
    deadline: Deadline,
    state: State,
}
impl PendingOpen {
    pub fn offered(key: OpenKey, deadline: Deadline) -> Self {
        Self {
            key,
            deadline,
            state: State::Offered,
        }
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
    /// Account for successful opening even when authority has since expired.
    /// The host must retain/drop the paired handle; this alone cannot adopt it.
    pub fn completed(&mut self, receipt: OpenReceipt) -> Result<(), Error> {
        if !matches!(
            core::mem::replace(&mut self.state, State::Stopped),
            State::Invoked
        ) {
            return Err(Error::WrongState);
        }
        if receipt.key != self.key {
            return Err(Error::Binding);
        }
        self.state = State::Completed(receipt.revision);
        Ok(())
    }
    pub fn accept(self, owner: OwnerGeneration, now: Moment) -> Result<OpenReceipt, Error> {
        self.current(owner, now)?;
        match self.state {
            State::Completed(revision) => Ok(OpenReceipt {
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
            identity::{OperationId, OperationKey, Phase, ReadKey, Scope, StoreKind},
            time::{ClockSource, UnixTime},
        },
        Network,
    };
    use core::time::Duration;

    #[test]
    fn opening_is_a_distinct_exact_attempt_and_cannot_use_an_early_or_other_receipt() {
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
        let key = OpenKey::new(op, StoreKind::Wallet, Phase::FIRST, b"open");
        let deadline = Deadline::after(now, Duration::from_secs(3)).unwrap();
        assert_ne!(
            key.digest(),
            ReadKey::new(op, StoreKind::Wallet, Phase::FIRST, None, b"open").digest()
        );
        for other in [
            OpenKey::new(op, StoreKind::Protocol, Phase::FIRST, b"open"),
            OpenKey::new(op, StoreKind::Command, Phase::FIRST, b"open"),
            OpenKey::new(op, StoreKind::Wallet, Phase::FIRST.next().unwrap(), b"open"),
            OpenKey::new(op, StoreKind::Wallet, Phase::FIRST, b"other"),
        ] {
            assert_ne!(key.digest(), other.digest());
            let mut pending = PendingOpen::offered(key, deadline);
            pending.invoke(owner, now).unwrap();
            assert_eq!(
                pending.completed(OpenReceipt {
                    key: other,
                    revision: 4
                }),
                Err(Error::Binding)
            );
            assert_eq!(
                pending.completed(OpenReceipt { key, revision: 4 }),
                Err(Error::WrongState)
            );
            assert_eq!(pending.accept(owner, now), Err(Error::WrongState));
        }
        let mut early = PendingOpen::offered(key, deadline);
        assert_eq!(
            early.completed(OpenReceipt { key, revision: 4 }),
            Err(Error::WrongState)
        );
        assert_eq!(early.invoke(owner, now), Err(Error::WrongState));
        for mode in 0..4 {
            let mut pending = PendingOpen::offered(key, deadline);
            pending.invoke(owner, now).unwrap();
            pending.completed(OpenReceipt { key, revision: 4 }).unwrap();
            let result = match mode {
                0 => pending.accept(owner, now),
                1 => pending.accept(OwnerGeneration::from_fresh_id([9; 32]).unwrap(), now),
                2 => pending.accept(
                    owner,
                    clock
                        .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
                        .unwrap()
                        .monotonic,
                ),
                _ => {
                    clock.invalidate().unwrap();
                    pending.accept(
                        owner,
                        clock
                            .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
                            .unwrap()
                            .monotonic,
                    )
                }
            };
            if mode == 0 {
                assert_eq!(result, Ok(OpenReceipt { key, revision: 4 }));
            } else {
                assert!(result.is_err());
            }
        }
    }
}
