use super::*;
use crate::{
    runtime::{
        identity::{OperationId, OperationKey, Phase, Scope},
        time::{ClockSource, UnixTime},
    },
    store::{
        tally_evidence::Intake,
        tally_projection::{Mutation, Plan, Rows, Scope as ProjectionScope},
    },
    Network,
};
use core::time::Duration;

fn setup(mutation: Mutation) -> (ClockSource, Moment, ProjectionKey, Pending) {
    let op = OperationKey::new(
        Scope::new(Network::Mutinynet, [1; 32], [2; 32], [3; 32]).unwrap(),
        OwnerGeneration::from_fresh_id([4; 32]).unwrap(),
        OperationId::from_id([5; 32]).unwrap(),
    );
    let rows = Rows::new(ProjectionScope::Session {
        policy: [6; 32],
        owner: 1,
    })
    .unwrap();
    let plan = Plan::new(
        b"authenticated original",
        &rows,
        &rows,
        Intake::Full,
        mutation,
    )
    .unwrap();
    let key = ProjectionKey::new(op, Phase::FIRST, plan);
    let mut clock = ClockSource::new([1; 16]).unwrap();
    let now = clock
        .sample(UnixTime::from_seconds(10), Duration::ZERO)
        .unwrap()
        .monotonic;
    let pending = Pending::offered(key, Deadline::after(now, Duration::from_secs(2)).unwrap());
    (clock, now, key, pending)
}

#[test]
fn projection_receipt_keeps_no_change_distinct_and_rejects_other_phase() {
    let (_, now, key, mut pending) = setup(Mutation::NoChange);
    pending.invoke(key.operation().owner(), now).unwrap();
    let wrong = ProjectionKey::new(key.operation(), key.phase().next().unwrap(), key.plan());
    assert_ne!(key.digest(), wrong.digest());
    assert_eq!(
        pending.completed(Receipt {
            key: wrong,
            fact: Fact::Unchanged(key.plan())
        }),
        Err(Error::Binding)
    );
    assert!(pending.needs_completion());
    let receipt = Receipt {
        key,
        fact: Fact::Unchanged(key.plan()),
    };
    assert_eq!(
        pending.completed(receipt),
        Ok(ReceiptDisposition::RecordedAfterStop)
    );
    assert_eq!(pending.state(), State::Unchanged);
    assert!(!pending.can_continue(key.operation().owner(), now));
    assert_eq!(
        pending.completed(receipt),
        Ok(ReceiptDisposition::Duplicate)
    );
}

#[test]
fn projection_stop_deadline_rollback_and_unknown_completion_do_not_replay() {
    let (mut clock, now, key, mut p) = setup(Mutation::Transaction);
    p.invoke(key.operation().owner(), now).unwrap();
    p.stop();
    assert!(p.needs_completion());
    assert_eq!(
        p.completed(Receipt {
            key,
            fact: Fact::Committed(key.plan())
        }),
        Ok(ReceiptDisposition::RecordedAfterStop)
    );
    assert!(!p.can_continue(key.operation().owner(), now));
    let (_, now, key, mut p) = setup(Mutation::Transaction);
    let late = clock
        .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
        .unwrap()
        .monotonic;
    assert!(p.invoke(key.operation().owner(), late).is_err());
    assert_eq!(p.state(), State::NotStarted);
    assert!(p.invoke(key.operation().owner(), now).is_err());
    let (_, now, key, mut p) = setup(Mutation::Transaction);
    p.invoke(key.operation().owner(), now).unwrap();
    p.aborted().unwrap();
    assert!(!p.needs_completion());
    assert!(!p.can_continue(key.operation().owner(), now));
    assert!(p
        .completed(Receipt {
            key,
            fact: Fact::Committed(key.plan())
        })
        .is_err());
    assert!(
        p.needs_completion(),
        "contradictory commit evidence cannot be discarded"
    );
}

#[test]
fn projection_exact_readback_resolves_facts_without_claiming_a_commit_or_live_permission() {
    let (_, now, key, mut p) = setup(Mutation::Transaction);
    p.invoke(key.operation().owner(), now).unwrap();
    p.indeterminate().unwrap();
    assert_eq!(p.reconciled(key, [0; 32]), Err(Error::Binding));
    assert!(p.needs_completion());
    p.reconciled(key, key.plan().after()).unwrap();
    assert_eq!(p.state(), State::Reconciled);
    assert!(!p.needs_completion());
    assert!(!p.can_continue(key.operation().owner(), now));
    assert!(p.invoke(key.operation().owner(), now).is_err());
}

#[test]
fn projection_positive_not_invoked_is_terminal_but_contradiction_keeps_duty() {
    let (_, now, key, mut p) = setup(Mutation::Transaction);
    assert_eq!(p.not_invoked(), Err(Error::WrongState));
    p.invoke(key.operation().owner(), now).unwrap();
    p.stop();
    p.not_invoked().unwrap();
    assert_eq!(p.state(), State::NotStarted);
    assert!(!p.needs_completion());
    assert!(!p.can_continue(key.operation().owner(), now));
    assert_eq!(
        p.invoke(key.operation().owner(), now),
        Err(Error::WrongState)
    );
    assert!(p
        .completed(Receipt {
            key,
            fact: Fact::Committed(key.plan())
        })
        .is_err());
    assert!(p.needs_completion());
    assert!(!p.can_continue(key.operation().owner(), now));
}

#[test]
fn projection_identity_separates_every_owner_scope_operation_phase_and_plan() {
    let (_, _, base, _) = setup(Mutation::Transaction);
    let mut keys = Vec::new();
    for scope in [
        Scope::new(Network::Signet, [1; 32], [2; 32], [3; 32]).unwrap(),
        Scope::new(Network::Mutinynet, [9; 32], [2; 32], [3; 32]).unwrap(),
        Scope::new(Network::Mutinynet, [1; 32], [9; 32], [3; 32]).unwrap(),
        Scope::new(Network::Mutinynet, [1; 32], [2; 32], [9; 32]).unwrap(),
    ] {
        keys.push(ProjectionKey::new(
            OperationKey::new(
                scope,
                base.operation().owner(),
                OperationId::from_id([5; 32]).unwrap(),
            ),
            base.phase(),
            base.plan(),
        ));
    }
    for (owner, operation) in [([9; 32], [5; 32]), ([4; 32], [9; 32])] {
        keys.push(ProjectionKey::new(
            OperationKey::new(
                base.operation().scope(),
                OwnerGeneration::from_fresh_id(owner).unwrap(),
                OperationId::from_id(operation).unwrap(),
            ),
            base.phase(),
            base.plan(),
        ));
    }
    keys.push(ProjectionKey::new(
        base.operation(),
        base.phase().next().unwrap(),
        base.plan(),
    ));
    for scope in [
        ProjectionScope::Session {
            policy: [9; 32],
            owner: 1,
        },
        ProjectionScope::Session {
            policy: [6; 32],
            owner: 2,
        },
        ProjectionScope::Inventory {
            policy: [6; 32],
            owner: 1,
            proposer: 0,
        },
    ] {
        let rows = Rows::new(scope).unwrap();
        keys.push(ProjectionKey::new(
            base.operation(),
            base.phase(),
            Plan::new(
                b"authenticated original",
                &rows,
                &rows,
                Intake::Full,
                Mutation::Transaction,
            )
            .unwrap(),
        ));
    }
    let rows = Rows::new(base.plan().scope()).unwrap();
    for (request, outcome, mutation) in [
        (
            &b"different original"[..],
            Intake::Full,
            Mutation::Transaction,
        ),
        (
            &b"authenticated original"[..],
            Intake::Duplicate,
            Mutation::Transaction,
        ),
        (
            &b"authenticated original"[..],
            Intake::Full,
            Mutation::NoChange,
        ),
    ] {
        keys.push(ProjectionKey::new(
            base.operation(),
            base.phase(),
            Plan::new(request, &rows, &rows, outcome, mutation).unwrap(),
        ));
    }
    let mut seen = std::collections::BTreeSet::from([base.digest()]);
    for key in keys {
        assert!(seen.insert(key.digest()));
    }
}
