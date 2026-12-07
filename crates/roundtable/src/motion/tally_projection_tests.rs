use super::*;
use crate::motion::tally_inventory::Head;
use crate::store::orderings::LedgerError;
use roundtable_core::store::tally_projection::{Fact, Mutation};

#[test]
fn tally_projection_session_candidate_is_owned_and_duplicate_is_not_a_write() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let write = std::thread::spawn(move || write).join().unwrap();
    assert_eq!(
        f.ledger.complete_session_checkpoint(write).unwrap(),
        Intake::Added
    );
    let duplicate = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let barriers = f.ledger.barriers().count();
    assert_eq!(
        f.ledger.complete_session_checkpoint(duplicate).unwrap(),
        Intake::Duplicate
    );
    assert_eq!(f.ledger.barriers().count(), barriers);
}

#[test]
fn tally_projection_session_candidate_rejects_sql_only_change_without_losing_incomplete_scope() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    f.evidence(1, &cp);
    let next = f.checkpoint(1, &[], Some(&cp), vec![]);
    let original = f.original(1, &next);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let barriers = f.ledger.barriers().count();
    f.ledger
        .connection()
        .execute("UPDATE tally_session_evidence_scopes SET incomplete=1", [])
        .unwrap();
    assert_eq!(f.ledger.barriers().count(), barriers);
    assert_eq!(
        f.ledger.complete_session_checkpoint(write),
        Err(LedgerError::StaleProposal)
    );
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete);
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].checkpoint(), &cp);
    // Explicit fresh preparation retains the scope's prior incomplete outcome.
    assert_eq!(f.evidence(1, &next), Intake::Full);
    assert!(
        f.ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .0
    );
}

#[test]
fn tally_projection_new_protected_plan_invalidates_prepared_pruning() {
    use crate::motion::{
        tally_readiness::{Reason, Resource},
        tally_witness,
    };
    let mut f = InventoryFixture::session_evidence();
    let offer = f.offer(1, 1, 4);
    let active = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
    f.evidence(1, &active);
    let retired = f.checkpoint(1, &[], Some(&active), vec![]);
    let original = f.original(1, &retired);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    // This authentic immutable proposer plan pins the activation/omission pair
    // after the old candidate would have pruned the unreferenced activation.
    let pinned = f.bind_evidence_plan();
    assert_eq!(pinned.header, offer.header);
    assert_eq!(
        f.ledger.complete_session_checkpoint(write),
        Err(LedgerError::StaleProposal)
    );
    assert_eq!(f.evidence(1, &retired), Intake::Added);
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert_eq!(heads.len(), 2);
    assert_eq!(
        tally_witness::resource(&f.policy, &offer.header, 1, [8; 32], [9; 32], &heads).unwrap(),
        Resource::Unavailable(Reason::Retired)
    );
}

#[test]
fn tally_projection_candidate_cannot_cross_another_owner_or_reopen() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let foreign = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let mut other = InventoryFixture::session_evidence();
    assert_eq!(
        other.ledger.complete_session_checkpoint(foreign),
        Err(LedgerError::StaleProposal)
    );
    let old = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let history = f.ledger.history_identity();
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert_eq!(f.ledger.history_identity(), history);
    assert_eq!(
        f.ledger.complete_session_checkpoint(old),
        Err(LedgerError::StaleProposal)
    );
    assert!(f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap()
        .1
        .is_empty());
}

#[test]
fn tally_projection_inventory_is_captured_after_session_commit_and_noops_keep_revision_guard() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let head = Head::open(original.seal(), &f.stream, &f.policy, 1).unwrap();
    let stale = f
        .ledger
        .prepare_inventory_head(&f.policy, &f.stream, 0, 1, head.clone())
        .unwrap();
    let log = std::fs::read(&f.layout.log).unwrap();
    assert_eq!(f.evidence(1, &cp), Intake::Added);
    assert_eq!(
        std::fs::read(&f.layout.log).unwrap(),
        log,
        "the journal sequence cannot identify this SQL change"
    );
    assert_eq!(
        f.ledger.complete_peer_inventory(stale),
        Err(LedgerError::StaleProposal)
    );
    let current = f
        .ledger
        .prepare_inventory_head(&f.policy, &f.stream, 0, 1, head.clone())
        .unwrap();
    let current = std::thread::spawn(move || current).join().unwrap();
    assert_eq!(
        f.ledger.complete_peer_inventory(current).unwrap(),
        Intake::Added
    );
    let duplicate = f
        .ledger
        .prepare_inventory_head(&f.policy, &f.stream, 0, 1, head.clone())
        .unwrap();
    f.ledger
        .connection()
        .execute_batch("BEGIN; UPDATE tally_peer_inventory SET body=body; ROLLBACK;")
        .unwrap();
    assert_eq!(
        f.ledger.complete_peer_inventory(duplicate),
        Err(LedgerError::StaleProposal)
    );
    let duplicate = f
        .ledger
        .prepare_inventory_head(&f.policy, &f.stream, 0, 1, head)
        .unwrap();
    let barriers = f.ledger.barriers().count();
    assert_eq!(
        f.ledger.complete_peer_inventory(duplicate).unwrap(),
        Intake::Duplicate
    );
    assert_eq!(f.ledger.barriers().count(), barriers);
}

#[test]
fn tally_projection_receipts_preserve_exact_candidate_and_duplicate_no_write() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let expected = write.plan(&f.ledger).unwrap();
    assert_ne!(expected.before(), expected.after());
    assert_eq!(
        f.ledger.complete_session_checkpoint_fact(write).unwrap(),
        Fact::Committed(expected)
    );
    let head = Head::open(original.seal(), &f.stream, &f.policy, 1).unwrap();
    let write = f
        .ledger
        .prepare_inventory_head(&f.policy, &f.stream, 0, 1, head.clone())
        .unwrap();
    let expected = write.plan(&f.ledger).unwrap();
    assert_eq!(
        f.ledger.complete_peer_inventory_fact(write).unwrap(),
        Fact::Committed(expected)
    );
    let before = f.ledger.barriers().count();
    let session = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let expected = session.plan(&f.ledger).unwrap();
    assert_eq!(expected.outcome(), Intake::Duplicate);
    assert_eq!(expected.before(), expected.after());
    assert_eq!(
        f.ledger.complete_session_checkpoint_fact(session).unwrap(),
        Fact::Unchanged(expected)
    );
    let inventory = f
        .ledger
        .prepare_inventory_head(&f.policy, &f.stream, 0, 1, head)
        .unwrap();
    let expected = inventory.plan(&f.ledger).unwrap();
    assert_eq!(
        f.ledger.complete_peer_inventory_fact(inventory).unwrap(),
        Fact::Unchanged(expected)
    );
    assert_eq!(f.ledger.barriers().count(), before);
}

#[test]
fn tally_projection_receipt_checks_head_set_and_charges_before_sql_commit() {
    for extra_head in [false, true] {
        let mut f = InventoryFixture::session_evidence();
        let cp = f.checkpoint(1, &[], None, vec![]);
        let original = f.original(1, &cp);
        let sql = if extra_head {
            "CREATE TRIGGER mutate_projection AFTER INSERT ON tally_session_evidence_heads
             WHEN NEW.id != zeroblob(32) BEGIN
             INSERT INTO tally_session_evidence_heads(id,scope,seal) VALUES(zeroblob(32),NEW.scope,NEW.seal); END;"
        } else {
            "CREATE TRIGGER mutate_projection AFTER INSERT ON tally_session_evidence_heads BEGIN
             UPDATE peer_sql_charges SET bytes=bytes+1 WHERE id=NEW.id; END;"
        };
        f.ledger.connection().execute_batch(sql).unwrap();
        let write = f
            .ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
            .unwrap();
        let barriers = f.ledger.barriers().count();
        assert_eq!(
            f.ledger.complete_session_checkpoint_fact(write),
            Err(LedgerError::ContextMismatch)
        );
        assert_eq!(f.ledger.barriers().count(), barriers);
        assert!(f.ledger.ensure_usable().is_ok());
        let count: usize = f
            .ledger
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM tally_session_evidence_heads",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            count, 0,
            "head and its unexpected projection side effect roll back together"
        );
        f.ledger
            .connection()
            .execute_batch("DROP TRIGGER mutate_projection")
            .unwrap();
        assert_eq!(f.evidence(1, &cp), Intake::Added);
    }
}

#[test]
fn tally_projection_inventory_postcondition_failure_preserves_session_receipt() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    let session = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    let fact = f.ledger.complete_session_checkpoint_fact(session).unwrap();
    assert!(matches!(fact, Fact::Committed(_)));
    f.ledger
        .connection()
        .execute_batch(
            "CREATE TRIGGER mutate_inventory AFTER INSERT ON tally_peer_inventory BEGIN
         UPDATE peer_sql_charges SET bytes=bytes+1 WHERE id=NEW.id; END;",
        )
        .unwrap();
    let head = Head::open(original.seal(), &f.stream, &f.policy, 1).unwrap();
    let inventory = f
        .ledger
        .prepare_inventory_head(&f.policy, &f.stream, 0, 1, head)
        .unwrap();
    let barriers = f.ledger.barriers().count();
    assert_eq!(
        f.ledger.complete_peer_inventory_fact(inventory),
        Err(LedgerError::ContextMismatch)
    );
    assert_eq!(f.ledger.barriers().count(), barriers);
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].checkpoint(), &cp);
    let count: usize = f
        .ledger
        .connection()
        .query_row("SELECT COUNT(*) FROM tally_peer_inventory", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn tally_projection_full_receipt_distinguishes_incomplete_commit_from_no_change() {
    let mut f = InventoryFixture::session_evidence();
    // This test is about what follows once a record is given up, so give up at once.
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    let offer = f.bind_evidence_plan();
    let mut previous = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
    for _ in 0..crate::motion::tally_witness::MAX_HEADS - 1 {
        let next = f.checkpoint(
            1,
            &[(offer.clone(), 1)],
            Some(&previous),
            vec![Delta {
                header: offer.header.id().unwrap(),
                mask: 1,
            }],
        );
        assert_eq!(f.evidence(1, &next), Intake::Added);
        previous = next;
    }
    let next = f.checkpoint(
        1,
        &[(offer.clone(), 1)],
        Some(&previous),
        vec![Delta {
            header: offer.header.id().unwrap(),
            mask: 1,
        }],
    );
    let original = f.original(1, &next);
    for already_full in [false, true] {
        let write = f
            .ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
            .unwrap();
        let expected = write.plan(&f.ledger).unwrap();
        assert_eq!(expected.outcome(), Intake::Full);
        assert_eq!(expected.mutation(), Mutation::Transaction);
        assert_eq!(expected.before() == expected.after(), already_full);
        let count = f.ledger.barriers().count();
        assert_eq!(
            f.ledger.complete_session_checkpoint_fact(write).unwrap(),
            Fact::Committed(expected)
        );
        assert_eq!(f.ledger.barriers().count(), count + 1);
    }
}

/// A member's first record can be the one there is no room for. Until 30 November 2026 that
/// refusal changed nothing, and the next record that fitted began a history that looked
/// whole. It now commits the mark, as a refusal with a history already does.
#[test]
fn tally_projection_full_missing_scope_commits_the_incomplete_mark() {
    let mut f = InventoryFixture::session_evidence();
    // This test is about what follows once a record is given up, so give up at once.
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    // Saturate this peer's optional SQL accounting without allocating a large
    // database or creating the missing scope that this checkpoint would need.
    f.ledger
        .connection()
        .execute(
            "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,?2)",
            rusqlite::params![[73_u8; 32].as_slice(), 256_u64 * 1024 * 1024],
        )
        .unwrap();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    for already_marked in [false, true] {
        let write = f
            .ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
            .unwrap();
        let expected = write.plan(&f.ledger).unwrap();
        assert_eq!(expected.outcome(), Intake::Full);
        assert_eq!(expected.mutation(), Mutation::Transaction);
        assert_eq!(expected.before() == expected.after(), already_marked);
        let count = f.ledger.barriers().count();
        assert_eq!(
            f.ledger.complete_session_checkpoint_fact(write).unwrap(),
            Fact::Committed(expected)
        );
        assert_eq!(f.ledger.barriers().count(), count + 1);
        let (incomplete, heads) = f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap();
        assert!(incomplete);
        assert!(heads.is_empty());
    }
}

#[test]
fn tally_projection_failed_rollback_returns_no_receipt_and_requires_reopen() {
    let mut f = InventoryFixture::session_evidence();
    let cp = f.checkpoint(1, &[], None, vec![]);
    let original = f.original(1, &cp);
    // SQLite ends the transaction inside the trigger. The adapter's explicit
    // rollback then fails; a generic error must not be called a clean abort.
    f.ledger
        .connection()
        .execute_batch(
            "CREATE TRIGGER end_transaction BEFORE INSERT ON tally_session_evidence_heads
         BEGIN SELECT RAISE(ROLLBACK, 'forced ended transaction'); END;",
        )
        .unwrap();
    let write = f
        .ledger
        .prepare_session_checkpoint(&f.policy, &f.stream, 1, original.seal())
        .unwrap();
    assert_eq!(
        f.ledger.complete_session_checkpoint_fact(write),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(f.ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert!(f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap()
        .1
        .is_empty());
    f.ledger
        .connection()
        .execute_batch("DROP TRIGGER end_transaction")
        .unwrap();
    assert_eq!(f.evidence(1, &cp), Intake::Added);
}

#[path = "tally_intake_tests.rs"]
mod intake;
#[path = "tally_projection_outcome_tests.rs"]
mod outcomes;
#[path = "tally_projection_task_tests.rs"]
mod tasks;
