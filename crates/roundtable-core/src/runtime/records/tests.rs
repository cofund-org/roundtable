use super::*;
use crate::{
    runtime::{
        identity::{command_record_digest, OperationId, OperationKey, Phase, Scope},
        time::{ClockSource, UnixTime},
    },
    Network,
};
use core::time::Duration;

fn operation() -> OperationKey {
    OperationKey::new(
        Scope::new(Network::Mutinynet, [1; 32], [2; 32], [3; 32]).unwrap(),
        OwnerGeneration::from_fresh_id([4; 32]).unwrap(),
        OperationId::from_id([5; 32]).unwrap(),
    )
}
fn key(op: OperationKey) -> RecordKey {
    RecordKey::new(
        op,
        Phase::FIRST,
        b"command",
        Some(command_record_digest(b"before")),
        b"after",
    )
}
fn setup() -> (ClockSource, Moment, RecordKey, PendingRecord) {
    let mut clock = ClockSource::new([1; 16]).unwrap();
    let now = clock
        .sample(UnixTime::from_seconds(10), Duration::ZERO)
        .unwrap()
        .monotonic;
    let key = key(operation());
    let pending =
        PendingRecord::offered(key, Deadline::after(now, Duration::from_secs(2)).unwrap());
    (clock, now, key, pending)
}
fn receipt(key: RecordKey) -> RecordReceipt {
    RecordReceipt {
        key,
        payload: key.result(),
    }
}

#[test]
fn command_record_identity_binds_scope_owner_operation_phase_name_prior_and_exact_bytes() {
    let op = operation();
    let original = key(op);
    let variants = [
        key(OperationKey::new(
            Scope::new(Network::Regtest, [1; 32], [2; 32], [3; 32]).unwrap(),
            op.owner(),
            OperationId::from_id([5; 32]).unwrap(),
        )),
        key(OperationKey::new(
            Scope::new(Network::Mutinynet, [9; 32], [2; 32], [3; 32]).unwrap(),
            op.owner(),
            OperationId::from_id([5; 32]).unwrap(),
        )),
        key(OperationKey::new(
            Scope::new(Network::Mutinynet, [1; 32], [9; 32], [3; 32]).unwrap(),
            op.owner(),
            OperationId::from_id([5; 32]).unwrap(),
        )),
        key(OperationKey::new(
            Scope::new(Network::Mutinynet, [1; 32], [2; 32], [9; 32]).unwrap(),
            op.owner(),
            OperationId::from_id([5; 32]).unwrap(),
        )),
        key(OperationKey::new(
            op.scope(),
            OwnerGeneration::from_fresh_id([9; 32]).unwrap(),
            OperationId::from_id([5; 32]).unwrap(),
        )),
        key(OperationKey::new(
            op.scope(),
            op.owner(),
            OperationId::from_id([9; 32]).unwrap(),
        )),
        RecordKey::new(
            op,
            Phase::FIRST.next().unwrap(),
            b"command",
            original.expected(),
            b"after",
        ),
        RecordKey::new(op, Phase::FIRST, b"other", original.expected(), b"after"),
        RecordKey::new(op, Phase::FIRST, b"command", None, b"after"),
        RecordKey::new(op, Phase::FIRST, b"command", Some([0; 32]), b"after"),
        RecordKey::new(
            op,
            Phase::FIRST,
            b"command",
            Some(command_record_digest(b"before ")),
            b"after",
        ),
        RecordKey::new(op, Phase::FIRST, b"command", original.expected(), b"after "),
    ];
    for (i, different) in variants.iter().enumerate() {
        assert_ne!(original.digest(), different.digest());
        for next in &variants[i + 1..] {
            assert_ne!(different.digest(), next.digest());
        }
    }
    assert_ne!(
        command_record_digest(br#"{"a":1}"#),
        command_record_digest(br#"{ "a":1 }"#)
    );
}

#[test]
fn command_receipt_is_exact_once_and_cannot_resurrect_after_stop_or_loss() {
    for stop in 0..3 {
        let (_, now, key, mut pending) = setup();
        let owner = key.operation().owner();
        pending.invoke(owner, now).unwrap();
        if stop == 1 {
            pending.stop();
        }
        if stop == 2 {
            pending.indeterminate().unwrap();
        }
        assert!(pending.needs_completion());
        assert_eq!(
            pending.committed(receipt(key)).unwrap(),
            if stop == 0 {
                ReceiptDisposition::Recorded
            } else {
                ReceiptDisposition::RecordedAfterStop
            }
        );
        assert!(!pending.needs_completion());
        assert_eq!(pending.can_continue(owner, now), stop == 0);
        assert_eq!(
            pending.committed(receipt(key)).unwrap(),
            ReceiptDisposition::Duplicate
        );
        assert!(pending.invoke(owner, now).is_err());
    }
}

#[test]
fn wrong_or_uninvoked_command_receipt_poisoning_cannot_unlock_continuation() {
    for invoked in [false, true] {
        for wrong_key in [false, true] {
            let (_, now, key, mut pending) = setup();
            let owner = key.operation().owner();
            if invoked {
                pending.invoke(owner, now).unwrap();
            }
            let mut bad = receipt(key);
            if wrong_key {
                bad.key = RecordKey::new(
                    operation(),
                    Phase::FIRST,
                    b"other",
                    key.expected(),
                    b"after",
                );
            } else {
                bad.payload = [0; 32];
            }
            assert_eq!(pending.committed(bad), Err(Error::Binding));
            assert!(pending.needs_completion());
            assert_eq!(
                pending.committed(receipt(key)).unwrap(),
                ReceiptDisposition::RecordedAfterStop
            );
            assert!(!pending.can_continue(owner, now));
        }
    }
    let (_, now, key, mut pending) = setup();
    assert_eq!(pending.committed(receipt(key)), Err(Error::WrongState));
    assert!(pending.needs_completion());
    assert!(!pending.can_continue(key.operation().owner(), now));

    let (_, now, key, mut pending) = setup();
    pending.invoke(key.operation().owner(), now).unwrap();
    pending.committed(receipt(key)).unwrap();
    assert_eq!(
        pending.committed(RecordReceipt {
            key,
            payload: [0; 32]
        }),
        Err(Error::Binding)
    );
    assert_eq!(
        pending.committed(receipt(key)).unwrap(),
        ReceiptDisposition::Duplicate
    );
    assert!(!pending.can_continue(key.operation().owner(), now));
}

#[test]
fn command_invocation_refuses_expired_wrong_owner_and_discontinuous_clock() {
    for mode in 0..3 {
        let (mut clock, now, key, mut pending) = setup();
        let mut owner = key.operation().owner();
        let now = match mode {
            0 => {
                owner = OwnerGeneration::from_fresh_id([9; 32]).unwrap();
                now
            }
            1 => {
                clock
                    .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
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
        assert!(pending.invoke(owner, now).is_err());
        assert_eq!(pending.state(), State::NotStarted);
        assert!(!pending.needs_completion());
        assert!(pending.invoke(key.operation().owner(), now).is_err());
    }
}

#[test]
fn late_command_completion_is_accounted_but_not_live_authority() {
    let (mut clock, now, key, mut pending) = setup();
    let owner = key.operation().owner();
    pending.invoke(owner, now).unwrap();
    let late = clock
        .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
        .unwrap()
        .monotonic;
    pending.committed(receipt(key)).unwrap();
    assert_eq!(pending.state(), State::Committed);
    assert!(!pending.can_continue(owner, late));
    assert!(!pending.can_continue(OwnerGeneration::from_fresh_id([9; 32]).unwrap(), now));
    pending.stop();
    assert!(!pending.can_continue(owner, now));
}
