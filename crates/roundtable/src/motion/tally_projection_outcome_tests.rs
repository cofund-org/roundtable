//! Native completion classification and exact readback after losing a reply.
use super::*;
use crate::store::ProjectionOutcome;
use roundtable_core::runtime::{
    effects::Error as EffectError,
    identity::{OperationId, OperationKey, OwnerGeneration, Phase, ProjectionKey, Scope},
    projections::{Pending, State},
    time::{ClockSource, Deadline, Moment, UnixTime},
};
use roundtable_core::store::tally_projection::Plan;
use std::time::Duration;

pub(super) fn duty(f: &InventoryFixture, plan: Plan) -> (ProjectionKey, Pending, Moment) {
    let key = ProjectionKey::new(
        OperationKey::new(
            Scope::new(
                roundtable_core::Network::Regtest,
                f.policy.wallet,
                f.policy.roster[0].0,
                f.ledger.history_identity(),
            )
            .unwrap(),
            OwnerGeneration::from_fresh_id([83; 32]).unwrap(),
            OperationId::from_id([84; 32]).unwrap(),
        ),
        Phase::FIRST,
        plan,
    );
    let mut clock = ClockSource::new([13; 16]).unwrap();
    let now = clock
        .sample(UnixTime::from_seconds(100), Duration::ZERO)
        .unwrap()
        .monotonic;
    let mut pending = Pending::offered(key, Deadline::after(now, Duration::from_secs(5)).unwrap());
    pending.invoke(key.operation().owner(), now).unwrap();
    (key, pending, now)
}

#[test]
fn tally_projection_outcome_stale_or_poisoned_precheck_is_not_invoked() {
    for poison in [false, true] {
        let mut f = InventoryFixture::session_evidence();
        let cp = f.checkpoint(1, &[], None, vec![]);
        let original = f.original(1, &cp);
        let write = f
            .ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
            .unwrap();
        let (key, mut pending, now) = duty(&f, write.plan(&f.ledger).unwrap());
        let before = f.ledger.barriers().count();
        if poison {
            f.ledger.require_reopen();
        } else {
            f.ledger
                .connection()
                .execute(
                    "UPDATE tally_session_evidence_scopes SET incomplete=incomplete",
                    [],
                )
                .unwrap();
            // Force a real SQL-only revision even when the empty table has no rows.
            f.ledger
                .connection()
                .execute(
                    "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,1)",
                    [[95_u8; 32].as_slice()],
                )
                .unwrap();
        }
        let report = f.ledger.complete_session_checkpoint_report(write);
        assert_eq!(
            report.outcome(),
            ProjectionOutcome::NotInvoked(if poison {
                LedgerError::ReopenRequired
            } else {
                LedgerError::StaleProposal
            })
        );
        let (_, readback) = report.into_parts(key).unwrap();
        assert!(readback.is_none());
        pending.not_invoked().unwrap();
        assert_eq!(pending.state(), State::NotStarted);
        assert!(!pending.can_continue(key.operation().owner(), now));
        assert_eq!(f.ledger.barriers().count(), before);
        assert_eq!(
            f.ledger
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM tally_session_evidence_heads",
                    [],
                    |r| r.get::<_, usize>(0)
                )
                .unwrap(),
            0
        );
    }
}

#[test]
fn tally_projection_outcome_explicit_rollback_is_aborted_not_uncertain() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    f.ledger.connection().execute_batch("CREATE TRIGGER change_charge AFTER INSERT ON tally_session_evidence_heads BEGIN UPDATE peer_sql_charges SET bytes=bytes+1 WHERE id=NEW.id; END;").unwrap();
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, mut pending, now) = duty(&f, write.plan(&f.ledger).unwrap());
    let before = f.ledger.barriers().count();
    let report = f.ledger.complete_session_checkpoint_report(write);
    assert_eq!(
        report.outcome(),
        ProjectionOutcome::Aborted(LedgerError::ContextMismatch)
    );
    let (_, probe) = report.into_parts(key).unwrap();
    assert!(matches!(
        probe.unwrap().observe(&f.ledger),
        Err(LedgerError::StaleProposal)
    ));
    pending.aborted().unwrap();
    assert_eq!(pending.state(), State::Aborted);
    assert!(!pending.can_continue(key.operation().owner(), now));
    assert!(!pending.needs_completion());
    assert_eq!(f.ledger.barriers().count(), before);
    assert!(f.ledger.ensure_usable().is_ok());
}

#[test]
fn tally_projection_outcome_failed_rollback_stays_unknown_until_exact_readback() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    f.ledger.connection().execute_batch("CREATE TRIGGER end_transaction BEFORE INSERT ON tally_session_evidence_heads BEGIN SELECT RAISE(ROLLBACK, 'forced'); END;").unwrap();
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, mut pending, now) = duty(&f, write.plan(&f.ledger).unwrap());
    let report = f.ledger.complete_session_checkpoint_report(write);
    assert_eq!(
        report.outcome(),
        ProjectionOutcome::Indeterminate(LedgerError::ReopenRequired)
    );
    let (_, probe) = report.into_parts(key).unwrap();
    let probe = probe.unwrap();
    pending.indeterminate().unwrap();
    assert!(matches!(
        probe.observe(&f.ledger),
        Err(LedgerError::ReopenRequired)
    ));
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let before = f.ledger.barriers().count();
    assert!(matches!(
        probe.observe(&f.ledger),
        Err(LedgerError::StaleProposal)
    ));
    assert_eq!(f.ledger.barriers().count(), before);
    assert!(pending.needs_completion());
    // A separately admitted fresh observation may later produce those rows.
    // Matching state still cannot prove that the old failed invocation committed.
    f.ledger
        .connection()
        .execute_batch("DROP TRIGGER end_transaction")
        .unwrap();
    assert_eq!(f.evidence(1, &cp), Intake::Added);
    probe
        .observe(&f.ledger)
        .unwrap()
        .reconcile(&mut pending)
        .unwrap();
    assert_eq!(pending.state(), State::Reconciled);
    assert!(!pending.can_continue(key.operation().owner(), now));
    assert!(pending.invoke(key.operation().owner(), now).is_err());
}

#[test]
fn tally_projection_outcome_commit_failure_is_indeterminate_without_a_receipt() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    // The projection itself and its postcondition succeed. A deferred FK makes
    // the real SQLite COMMIT fail, independently of the mutation closure.
    f.ledger.connection().execute_batch("CREATE TABLE commit_parent(id INTEGER PRIMARY KEY); CREATE TABLE commit_child(id INTEGER REFERENCES commit_parent(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER fail_commit AFTER INSERT ON tally_session_evidence_heads BEGIN INSERT INTO commit_child(id) VALUES(1); END;").unwrap();
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, mut pending, _) = duty(&f, write.plan(&f.ledger).unwrap());
    let before = f.ledger.barriers().count();
    let report = f.ledger.complete_session_checkpoint_report(write);
    assert_eq!(
        report.outcome(),
        ProjectionOutcome::Indeterminate(LedgerError::ReopenRequired)
    );
    assert_eq!(f.ledger.barriers().count(), before);
    let (_, probe) = report.into_parts(key).unwrap();
    let probe = probe.unwrap();
    pending.indeterminate().unwrap();
    assert!(matches!(
        probe.observe(&f.ledger),
        Err(LedgerError::ReopenRequired)
    ));
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert!(matches!(
        probe.observe(&f.ledger),
        Err(LedgerError::StaleProposal)
    ));
    assert!(pending.needs_completion());
    assert_eq!(
        f.ledger
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM tally_session_evidence_heads",
                [],
                |r| r.get::<_, usize>(0)
            )
            .unwrap(),
        0
    );
}

#[test]
fn tally_projection_outcome_lost_positive_reply_reconciles_exact_history_and_phase_only() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, mut pending, now) = duty(&f, write.plan(&f.ledger).unwrap());
    let report = f.ledger.complete_session_checkpoint_report(write);
    assert!(matches!(
        report.outcome(),
        ProjectionOutcome::Fact(Fact::Committed(_))
    ));
    // Keep the adapter's exact row/operation record but discard its positive reply.
    let (_, probe) = report.into_parts(key).unwrap();
    let probe = probe.unwrap();
    pending.indeterminate().unwrap();
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let mut other = InventoryFixture::session_evidence();
    assert_eq!(other.policy, f.policy);
    assert_eq!(
        other
            .ledger
            .tally_session_checkpoint(&other.policy, &other.stream, 1, original.seal())
            .unwrap(),
        Intake::Added
    );
    assert!(matches!(
        probe.observe(&other.ledger),
        Err(LedgerError::ContextMismatch)
    ));
    let wrong = ProjectionKey::new(key.operation(), key.phase().next().unwrap(), key.plan());
    let mut wrong_pending =
        Pending::offered(wrong, Deadline::after(now, Duration::from_secs(5)).unwrap());
    wrong_pending
        .invoke(wrong.operation().owner(), now)
        .unwrap();
    assert_eq!(
        probe
            .observe(&f.ledger)
            .unwrap()
            .reconcile(&mut wrong_pending),
        Err(EffectError::Binding)
    );
    assert!(wrong_pending.needs_completion());
    let before = f.ledger.barriers().count();
    probe
        .observe(&f.ledger)
        .unwrap()
        .reconcile(&mut pending)
        .unwrap();
    assert_eq!(f.ledger.barriers().count(), before);
    assert_eq!(pending.state(), State::Reconciled);
    assert!(!pending.can_continue(key.operation().owner(), now));
}

#[test]
fn tally_projection_outcome_readback_rejects_missing_changed_and_extra_rows() {
    for mutation in [
        "DELETE FROM tally_session_evidence_heads",
        "UPDATE tally_session_evidence_scopes SET incomplete=1",
        "UPDATE peer_sql_charges SET bytes=bytes+1",
        "INSERT INTO tally_session_evidence_heads(id,scope,seal) SELECT zeroblob(32),scope,seal FROM tally_session_evidence_heads LIMIT 1",
    ] {
        let mut f = InventoryFixture::session_evidence();
        let cp = f.checkpoint(1, &[], None, vec![]);
        let original = f.original(1, &cp);
        let write = f.ledger.prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal()).unwrap();
        let (key, mut pending, _) = duty(&f, write.plan(&f.ledger).unwrap());
        let report = f.ledger.complete_session_checkpoint_report(write);
        let (_, probe) = report.into_parts(key).unwrap();
        let probe = probe.unwrap();
        assert!(probe.observe(&f.ledger).is_ok());
        pending.indeterminate().unwrap();
        f.ledger.connection().execute_batch(mutation).unwrap();
        let before = f.ledger.barriers().count();
        assert!(probe.observe(&f.ledger).is_err(),"{mutation}");
        assert_eq!(f.ledger.barriers().count(),before);
        assert!(pending.needs_completion());
    }
}

#[test]
fn tally_projection_outcome_inventory_abort_preserves_exact_first_stage() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let session = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, _, _) = duty(&f, session.plan(&f.ledger).unwrap());
    let (outcome, first) = f
        .ledger
        .complete_session_checkpoint_report(session)
        .into_parts(key)
        .unwrap();
    assert!(matches!(
        outcome,
        ProjectionOutcome::Fact(Fact::Committed(_))
    ));
    f.ledger.connection().execute_batch("CREATE TRIGGER fail_inventory BEFORE INSERT ON tally_peer_inventory BEGIN SELECT RAISE(ABORT, 'forced'); END;").unwrap();
    let head = Head::open(original.seal(), &f.stream, &f.policy, 1).unwrap();
    let inventory = f
        .ledger
        .prepare_inventory_head(&f.policy, &f.stream, 0, 1, head)
        .unwrap();
    let (second, mut pending, now) = duty(&f, inventory.plan(&f.ledger).unwrap());
    let report = f.ledger.complete_peer_inventory_report(inventory);
    assert_eq!(
        report.outcome(),
        ProjectionOutcome::Aborted(LedgerError::Io)
    );
    let (_, probe) = report.into_parts(second).unwrap();
    pending.aborted().unwrap();
    assert!(!pending.can_continue(second.operation().owner(), now));
    assert!(probe.unwrap().observe(&f.ledger).is_err());
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert!(first.unwrap().observe(&f.ledger).is_ok());
}

#[test]
fn tally_projection_outcome_wrong_binding_returns_intact_completion_without_replay() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let (key, _, _) = duty(&f, write.plan(&f.ledger).unwrap());
    let report = f.ledger.complete_session_checkpoint_report(write);
    let duplicate = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let wrong_plan = ProjectionKey::new(
        key.operation(),
        key.phase(),
        duplicate.plan(&f.ledger).unwrap(),
    );
    let before = f.ledger.barriers().count();
    let (error, report) = report.into_parts(wrong_plan).err().unwrap();
    assert_eq!(error, LedgerError::ContextMismatch);
    let other = OperationKey::new(
        Scope::new(
            roundtable_core::Network::Regtest,
            f.policy.wallet,
            f.policy.roster[0].0,
            [98; 32],
        )
        .unwrap(),
        key.operation().owner(),
        OperationId::from_id([84; 32]).unwrap(),
    );
    let (error, report) = report
        .into_parts(ProjectionKey::new(other, key.phase(), key.plan()))
        .err()
        .unwrap();
    assert_eq!(error, LedgerError::ContextMismatch);
    assert_eq!(
        report.outcome(),
        ProjectionOutcome::Fact(Fact::Committed(key.plan()))
    );
    let (_, probe) = report.into_parts(key).unwrap();
    assert!(probe.unwrap().observe(&f.ledger).is_ok());
    assert_eq!(f.ledger.barriers().count(), before);
}
