//! One exact payload read. Absence is an adapter observation, never permission
//! to recreate a command, and an I/O error cannot be reported as absence.
use super::*;
use crate::runtime::identity::RecordReadKey;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordReadReceipt {
    pub key: RecordReadKey,
    pub payload: Option<[u8; 32]>,
}
enum ReadState {
    Offered,
    Invoked,
    Observed(Option<[u8; 32]>),
    Stopped,
}
pub struct PendingRecordRead {
    key: RecordReadKey,
    deadline: Deadline,
    state: ReadState,
}
impl PendingRecordRead {
    pub fn offered(key: RecordReadKey, deadline: Deadline) -> Self {
        Self {
            key,
            deadline,
            state: ReadState::Offered,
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
            core::mem::replace(&mut self.state, ReadState::Stopped),
            ReadState::Offered
        ) {
            return Err(Error::WrongState);
        }
        self.current(owner, now)?;
        self.state = ReadState::Invoked;
        Ok(())
    }
    pub fn observed(&mut self, receipt: RecordReadReceipt) -> Result<(), Error> {
        if !matches!(
            core::mem::replace(&mut self.state, ReadState::Stopped),
            ReadState::Invoked
        ) {
            return Err(Error::WrongState);
        }
        if receipt.key != self.key {
            return Err(Error::Binding);
        }
        self.state = ReadState::Observed(receipt.payload);
        Ok(())
    }
    pub fn accept(self, owner: OwnerGeneration, now: Moment) -> Result<RecordReadReceipt, Error> {
        self.current(owner, now)?;
        match self.state {
            ReadState::Observed(payload) => Ok(RecordReadReceipt {
                key: self.key,
                payload,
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
            identity::{OperationId, OperationKey, Phase, Scope},
            time::{ClockSource, UnixTime},
        },
        Network,
    };
    use core::time::Duration;
    fn setup() -> (ClockSource, Moment, RecordReadKey, PendingRecordRead) {
        let mut clock = ClockSource::new([1; 16]).unwrap();
        let now = clock
            .sample(UnixTime::from_seconds(10), Duration::ZERO)
            .unwrap()
            .monotonic;
        let op = OperationKey::new(
            Scope::new(Network::Mutinynet, [1; 32], [2; 32], [3; 32]).unwrap(),
            OwnerGeneration::from_fresh_id([4; 32]).unwrap(),
            OperationId::from_id([5; 32]).unwrap(),
        );
        let key = RecordReadKey::new(op, Phase::FIRST, b"command");
        (
            clock,
            now,
            key,
            PendingRecordRead::offered(key, Deadline::after(now, Duration::from_secs(2)).unwrap()),
        )
    }
    #[test]
    fn command_read_accepts_exact_absence_or_payload_only_after_invocation() {
        for payload in [None, Some([0; 32]), Some([9; 32])] {
            let (_, now, key, mut read) = setup();
            read.invoke(key.operation().owner(), now).unwrap();
            let receipt = RecordReadReceipt { key, payload };
            read.observed(receipt).unwrap();
            assert_eq!(read.accept(key.operation().owner(), now).unwrap(), receipt);
            let (_, now, key, read) = setup();
            assert_eq!(
                read.accept(key.operation().owner(), now),
                Err(Error::WrongState)
            );
        }
    }
    #[test]
    fn command_read_rejects_foreign_scope_owner_operation_phase_or_name() {
        let (_, _, key, _) = setup();
        let op = key.operation();
        let variants = [
            RecordReadKey::new(
                OperationKey::new(
                    Scope::new(Network::Regtest, [1; 32], [2; 32], [3; 32]).unwrap(),
                    op.owner(),
                    OperationId::from_id([5; 32]).unwrap(),
                ),
                Phase::FIRST,
                b"command",
            ),
            RecordReadKey::new(
                OperationKey::new(
                    Scope::new(Network::Mutinynet, [9; 32], [2; 32], [3; 32]).unwrap(),
                    op.owner(),
                    OperationId::from_id([5; 32]).unwrap(),
                ),
                Phase::FIRST,
                b"command",
            ),
            RecordReadKey::new(
                OperationKey::new(
                    Scope::new(Network::Mutinynet, [1; 32], [9; 32], [3; 32]).unwrap(),
                    op.owner(),
                    OperationId::from_id([5; 32]).unwrap(),
                ),
                Phase::FIRST,
                b"command",
            ),
            RecordReadKey::new(
                OperationKey::new(
                    Scope::new(Network::Mutinynet, [1; 32], [2; 32], [9; 32]).unwrap(),
                    op.owner(),
                    OperationId::from_id([5; 32]).unwrap(),
                ),
                Phase::FIRST,
                b"command",
            ),
            RecordReadKey::new(
                OperationKey::new(
                    op.scope(),
                    OwnerGeneration::from_fresh_id([9; 32]).unwrap(),
                    OperationId::from_id([5; 32]).unwrap(),
                ),
                Phase::FIRST,
                b"command",
            ),
            RecordReadKey::new(
                OperationKey::new(
                    op.scope(),
                    op.owner(),
                    OperationId::from_id([9; 32]).unwrap(),
                ),
                Phase::FIRST,
                b"command",
            ),
            RecordReadKey::new(op, Phase::FIRST.next().unwrap(), b"command"),
            RecordReadKey::new(op, Phase::FIRST, b"other"),
        ];
        for wrong in variants {
            let (_, now, key, mut read) = setup();
            assert_ne!(key.digest(), wrong.digest());
            read.invoke(op.owner(), now).unwrap();
            assert_eq!(
                read.observed(RecordReadReceipt {
                    key: wrong,
                    payload: None
                }),
                Err(Error::Binding)
            );
            assert_eq!(
                read.observed(RecordReadReceipt { key, payload: None }),
                Err(Error::WrongState)
            );
            assert_eq!(read.accept(op.owner(), now), Err(Error::WrongState));
        }
    }
    #[test]
    fn command_read_duplicate_or_uninvoked_receipt_cannot_be_accepted() {
        for mode in 0..3 {
            let (_, now, key, mut read) = setup();
            let receipt = RecordReadReceipt {
                key,
                payload: Some([9; 32]),
            };
            if mode != 0 {
                read.invoke(key.operation().owner(), now).unwrap();
            }
            if mode == 1 {
                read.observed(receipt).unwrap();
            }
            if mode == 2 {
                assert_eq!(
                    read.invoke(key.operation().owner(), now),
                    Err(Error::WrongState)
                );
            }
            assert_eq!(read.observed(receipt), Err(Error::WrongState));
            assert_eq!(
                read.accept(key.operation().owner(), now),
                Err(Error::WrongState)
            );
        }
    }
    #[test]
    fn command_read_expiry_revocation_or_discontinuous_clock_never_renews_authority() {
        for at_accept in [false, true] {
            for mode in 0..3 {
                let (mut clock, now, key, mut read) = setup();
                if at_accept {
                    read.invoke(key.operation().owner(), now).unwrap();
                    read.observed(RecordReadReceipt { key, payload: None })
                        .unwrap();
                }
                let mut owner = key.operation().owner();
                let changed = match mode {
                    0 => {
                        owner = OwnerGeneration::from_fresh_id([9; 32]).unwrap();
                        now
                    }
                    1 => {
                        clock
                            .sample(UnixTime::from_seconds(12), Duration::from_secs(2))
                            .unwrap()
                            .monotonic
                    }
                    _ => {
                        clock.invalidate().unwrap();
                        clock
                            .sample(UnixTime::from_seconds(10), Duration::ZERO)
                            .unwrap()
                            .monotonic
                    }
                };
                if at_accept {
                    assert!(read.accept(owner, changed).is_err());
                } else {
                    assert!(read.invoke(owner, changed).is_err());
                    assert_eq!(
                        read.invoke(key.operation().owner(), now),
                        Err(Error::WrongState)
                    );
                }
            }
        }
    }
}
