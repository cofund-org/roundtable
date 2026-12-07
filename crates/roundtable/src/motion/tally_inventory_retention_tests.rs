//! Retention reads may reuse authentication, never current row membership.
use super::*;
use crate::motion::tally_inventory::{test_decodes, test_head_opens};

fn fixture() -> (InventoryFixture, TallyOffer, Checkpoint) {
    let mut f = InventoryFixture::session_evidence();
    let offer = f.offer(1, 1, 4);
    assert_eq!(f.save_offer(&offer), Intake::Added);
    let head = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
    assert_eq!(f.save_head(1, &head), Intake::Added);
    (f, offer, head)
}

fn headers(f: &InventoryFixture) -> std::collections::BTreeSet<[u8; 32]> {
    f.ledger
        .tally_inventory_headers(&f.policy, &f.stream, 1)
        .unwrap()
}

#[test]
fn tally_inventory_retention_reuses_only_current_authenticated_rows() {
    let (f, offer, _) = fixture();
    let capture = private_entry_observer::Capture::start();
    let expected = std::collections::BTreeSet::from([offer.header.id().unwrap()]);
    assert_eq!(headers(&f), expected);
    let before = (test_decodes(), test_head_opens());
    for _ in 0..4 {
        assert_eq!(headers(&f), expected);
    }
    assert_eq!(
        (test_decodes(), test_head_opens()),
        before,
        "unchanged retention rows were authenticated again"
    );
    assert!(capture.entries().is_empty());
    assert!(f.ledger.fixed_test_journal().fixed_acts.acts.is_empty());
}

#[test]
fn tally_inventory_retention_checkpoint_intake_reuses_existing_peer_authentication() {
    let (f, offer, head) = fixture();
    let capture = private_entry_observer::Capture::start();
    let next = f.checkpoint(1, &[(offer, 0)], Some(&head), vec![]);
    let incoming = f.original(1, &next);
    // Warm the real detached preparation path, then discard its candidate.
    // Incoming seals must still authenticate once on every preparation.
    drop(
        f.ledger
            .prepare_session_checkpoint(&f.policy, &f.stream, 1, incoming.seal())
            .unwrap(),
    );
    let before = (test_decodes(), test_head_opens());
    for _ in 0..4 {
        drop(
            f.ledger
                .prepare_session_checkpoint(&f.policy, &f.stream, 1, incoming.seal())
                .unwrap(),
        );
    }
    assert_eq!(
        test_decodes(),
        before.0,
        "checkpoint intake repeatedly decoded unchanged peer inventory"
    );
    assert_eq!(
        test_head_opens(),
        before.1 + 4,
        "incoming checkpoint authentication must remain live"
    );
    assert!(capture.entries().is_empty());
    assert!(f.ledger.fixed_test_journal().fixed_acts.acts.is_empty());
}

#[test]
fn tally_inventory_retention_current_sql_can_remove_or_refuse_warm_rows() {
    for sql in [
        "DELETE FROM tally_peer_inventory",
        "UPDATE tally_peer_inventory SET body=zeroblob(length(body))",
        "UPDATE tally_peer_inventory SET proposer=owner",
        "UPDATE tally_peer_inventory SET proposer=19",
    ] {
        let (f, _, _) = fixture();
        assert_eq!(headers(&f).len(), 1);
        f.ledger.connection().execute(sql, []).unwrap();
        let result = f.ledger.tally_inventory_headers(&f.policy, &f.stream, 1);
        if sql.starts_with("DELETE") {
            assert!(
                result.unwrap().is_empty(),
                "deleted row survived a warm cache"
            );
        } else {
            assert!(result.is_err(), "changed row was hidden: {sql}");
        }
    }
}

#[test]
fn tally_inventory_retention_rechecks_stream_owner_proposer_and_policy() {
    let (f, _, _) = fixture();
    assert_eq!(headers(&f).len(), 1);
    let other_stream = StreamKey::derive(Plane::Table, &[25; 32], &f.policy.wallet).unwrap();
    assert!(f
        .ledger
        .tally_inventory_headers(&f.policy, &other_stream, 1)
        .is_err());
    assert_eq!(
        headers(&f).len(),
        1,
        "an invalid stream must not poison valid bytes"
    );
    for (sql, owner) in [
        ("UPDATE tally_peer_inventory SET owner=2", 2),
        ("UPDATE tally_peer_inventory SET owner=1,proposer=2", 1),
    ] {
        f.ledger.connection().execute(sql, []).unwrap();
        assert!(f
            .ledger
            .tally_inventory_headers(&f.policy, &f.stream, owner)
            .is_err());
    }
    f.ledger
        .connection()
        .execute("UPDATE tally_peer_inventory SET owner=1,proposer=0", [])
        .unwrap();
    let mut changed = f.policy.clone();
    changed.history = [77; 32];
    f.ledger
        .connection()
        .execute(
            "UPDATE tally_peer_inventory SET policy=?1",
            [changed.id().unwrap().as_slice()],
        )
        .unwrap();
    assert!(f
        .ledger
        .tally_inventory_headers(&changed, &f.stream, 1)
        .is_err());
}

#[test]
fn tally_inventory_retention_reopen_requires_authentication_again() {
    let (mut f, _, _) = fixture();
    let expected = headers(&f);
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let before = (test_decodes(), test_head_opens());
    assert_eq!(headers(&f), expected);
    assert!(test_decodes() > before.0 && test_head_opens() > before.1);
}
