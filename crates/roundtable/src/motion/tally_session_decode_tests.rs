//! Exact-byte authentication reuse must not cache a storage result or decision.
use super::*;
use crate::motion::tally_inventory::test_head_opens;

fn fixture() -> InventoryFixture {
    let mut f = InventoryFixture::session_evidence();
    let head = f.checkpoint(1, &[], None, vec![]);
    assert_eq!(f.evidence(1, &head), Intake::Added);
    f.ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    f
}

#[test]
fn tally_session_decode_reuses_only_unchanged_authenticated_bytes() {
    let f = fixture();
    let before = test_head_opens();
    for _ in 0..8 {
        let (incomplete, heads) = f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap();
        assert!(!incomplete);
        assert_eq!(heads.len(), 1);
        assert_eq!(heads[0].checkpoint().sequence, 1);
    }
    assert_eq!(
        test_head_opens(),
        before,
        "unchanged checkpoint seals were authenticated again during display reads"
    );
}

#[test]
fn tally_session_decode_reads_current_missing_and_incomplete_rows() {
    let f = fixture();
    let before = test_head_opens();
    f.ledger
        .connection()
        .execute("UPDATE tally_session_evidence_scopes SET incomplete=1", [])
        .unwrap();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete && heads.len() == 1);
    assert_eq!(test_head_opens(), before);
    f.ledger
        .connection()
        .execute("DELETE FROM tally_session_evidence_heads", [])
        .unwrap();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete && heads.is_empty());
    f.ledger
        .connection()
        .execute("DELETE FROM tally_session_evidence_scopes", [])
        .unwrap();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete && heads.is_empty());
}

#[test]
fn tally_session_decode_rechecks_identity_and_corrupt_bytes() {
    for mutation in [
        "UPDATE tally_session_evidence_heads SET id=zeroblob(32)",
        "UPDATE tally_session_evidence_heads SET seal=zeroblob(length(seal))",
        "DELETE FROM tally_session_evidence_scopes",
    ] {
        let f = fixture();
        f.ledger.connection().execute(mutation, []).unwrap();
        assert!(
            f.ledger
                .tally_session_heads(&f.policy, &f.stream, 1)
                .is_err(),
            "{mutation}"
        );
    }
}

#[test]
fn tally_session_decode_new_fork_preserves_both_authenticated_heads() {
    let mut f = fixture();
    let old = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap()
        .1[0]
        .checkpoint()
        .clone();
    let mut fork = old.clone();
    fork.runtime = [72; 32];
    assert_eq!(f.evidence(1, &fork), Intake::Conflict);
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert_eq!(heads.len(), 2);
    assert!(heads.iter().any(|h| h.checkpoint() == &old));
    assert!(heads.iter().any(|h| h.checkpoint() == &fork));
    assert_eq!(heads[0].compatible(&heads[1]), Ok(false));
    let before = test_head_opens();
    for _ in 0..8 {
        let (_, heads) = f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap();
        assert_eq!(heads.len(), 2);
        assert_eq!(heads[0].compatible(&heads[1]), Ok(false));
    }
    assert_eq!(test_head_opens(), before);
}

#[test]
fn tally_session_decode_does_not_cross_authentication_scope() {
    let f = fixture();
    for stream in [
        StreamKey::derive(Plane::Table, &[25; 32], &f.policy.wallet).unwrap(),
        StreamKey::derive(Plane::Formation, &[24; 32], &f.policy.wallet).unwrap(),
    ] {
        assert!(f.ledger.tally_session_heads(&f.policy, &stream, 1).is_err());
    }
    let mut policy = f.policy.clone();
    policy.wallet[0] ^= 1;
    assert!(f.ledger.tally_session_heads(&policy, &f.stream, 1).is_err());
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 2)
        .unwrap();
    assert!(heads.is_empty());
    assert!(f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 20)
        .is_err());
}

#[test]
fn tally_session_decode_reauthenticates_after_reopen() {
    let mut f = fixture();
    let before = test_head_opens();
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(!incomplete && heads.len() == 1);
    assert!(test_head_opens() > before);
}

fn maximum_fixture() -> InventoryFixture {
    let (rig, _, layout, ledger, _) = durable_rig_shape(
        Scheme::Musig2,
        "tally-session-cache-roster",
        false,
        20,
        20,
        1,
    );
    let policy = policy(&rig);
    let stream = StreamKey::derive(Plane::Table, &[24; 32], &policy.wallet).unwrap();
    // Start the Tally journal before any legacy private act, as the existing
    // session-evidence fixture does. The maximum rig's signing setup is separate.
    let layout = StoreLayout::beside(layout.database.parent().unwrap(), "session-evidence");
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.test_wallet_context(policy.wallet, 20, 20);
    ledger.select_proposal_policy(policy.configuration).unwrap();
    ledger.pin_tally_policy(&policy).unwrap();
    InventoryFixture {
        rig,
        policy,
        stream,
        ledger,
        layout,
    }
}

#[test]
fn tally_session_decode_maximum_roster_reuses_current_authenticated_rows() {
    let mut f = maximum_fixture();
    let capture = private_entry_observer::Capture::start();
    for owner in 0..20 {
        let head = f.checkpoint(owner, &[], None, vec![]);
        assert_eq!(f.evidence(owner, &head), Intake::Added);
    }
    let read_all = || {
        for owner in 0..20 {
            let (incomplete, heads) = f
                .ledger
                .tally_session_heads(&f.policy, &f.stream, owner)
                .unwrap();
            assert!(!incomplete);
            assert_eq!(heads.len(), 1);
            assert_eq!(
                heads[0].checkpoint(),
                &f.checkpoint(owner, &[], None, vec![])
            );
        }
    };
    read_all();
    let before = test_head_opens();
    for _ in 0..3 {
        read_all();
    }
    assert_eq!(
        test_head_opens(),
        before,
        "unchanged maximum-roster session heads were repeatedly authenticated"
    );
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_session_decode_retains_the_previous_four_full_scopes_head_bound() {
    let mut f = maximum_fixture();
    let capture = private_entry_observer::Capture::start();
    let maximum = crate::motion::tally_witness::MAX_HEADS;
    assert_eq!(maximum, 32);
    for owner in 1..=5 {
        for fork in 0..maximum {
            let mut head = f.checkpoint(owner, &[], None, vec![]);
            head.runtime = [fork as u8 + 1; 32];
            if fork == 0 {
                assert_eq!(f.evidence(owner, &head), Intake::Added);
            } else {
                // Ordinary admission prunes unreferenced forks. Populate the
                // untrusted SQL projection directly to exercise its maximum
                // read/cache size; every seal and row identity is genuine and
                // the normal ledger read still authenticates all thirty-two.
                use roundtable_core::store::tally_evidence as shared;
                let original = f.original(owner, &head);
                let opened = crate::motion::tally_inventory::Head::open(
                    original.seal(),
                    &f.stream,
                    &f.policy,
                    owner,
                )
                .unwrap();
                let scope = shared::scope(f.policy.id().unwrap(), owner);
                let id = shared::identity(scope, opened.logical()).unwrap();
                f.ledger
                    .connection()
                    .execute(
                        "INSERT INTO tally_session_evidence_heads(id,scope,seal) VALUES(?1,?2,?3)",
                        rusqlite::params![id.as_slice(), scope.as_slice(), original.seal()],
                    )
                    .unwrap();
            }
        }
        let (incomplete, heads) = f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, owner)
            .unwrap();
        assert!(!incomplete);
        assert_eq!(heads.len(), maximum);
    }
    // Four maximum-sized authentic fork sets fit. A fifth must evict the oldest,
    // even though twenty smaller scopes may fit under the same head ceiling.
    let before = test_head_opens();
    for owner in 2..=5 {
        assert_eq!(
            f.ledger
                .tally_session_heads(&f.policy, &f.stream, owner)
                .unwrap()
                .1
                .len(),
            maximum
        );
    }
    assert_eq!(test_head_opens(), before);
    assert_eq!(
        f.ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .1
            .len(),
        maximum
    );
    assert_eq!(test_head_opens() - before, maximum);
    assert!(capture.entries().is_empty());
}

fn changed_heads_fixture() -> (InventoryFixture, Checkpoint, Checkpoint) {
    let mut f = fixture();
    let old = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap()
        .1[0]
        .checkpoint()
        .clone();
    let mut fork = old.clone();
    fork.runtime = [73; 32];
    assert_eq!(f.evidence(1, &fork), Intake::Conflict);
    (f, old, fork)
}

#[test]
fn tally_session_decode_changed_set_authenticates_only_new_exact_seals() {
    let (f, old, fork) = changed_heads_fixture();
    let capture = private_entry_observer::Capture::start();
    let before = test_head_opens();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(!incomplete);
    assert_eq!(heads.len(), 2);
    assert!(heads.iter().any(|h| h.checkpoint() == &old));
    assert!(heads.iter().any(|h| h.checkpoint() == &fork));
    assert_eq!(heads[0].compatible(&heads[1]), Ok(false));
    assert_eq!(
        test_head_opens() - before,
        1,
        "adding a head reauthenticated an unchanged original seal"
    );
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_session_decode_removed_row_is_not_restored_by_partial_reuse() {
    use roundtable_core::store::tally_evidence as shared;
    let (f, old, fork) = changed_heads_fixture();
    let capture = private_entry_observer::Capture::start();
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    let removed = heads.iter().find(|h| h.checkpoint() == &old).unwrap();
    let scope = shared::scope(f.policy.id().unwrap(), 1);
    let id = shared::identity(scope, removed.logical()).unwrap();
    assert_eq!(
        f.ledger
            .connection()
            .execute(
                "DELETE FROM tally_session_evidence_heads WHERE id=?1",
                [id.as_slice()]
            )
            .unwrap(),
        1
    );
    f.ledger
        .connection()
        .execute("UPDATE tally_session_evidence_scopes SET incomplete=1", [])
        .unwrap();
    let before = test_head_opens();
    let (incomplete, retained) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete);
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].checkpoint(), &fork);
    assert_eq!(
        test_head_opens(),
        before,
        "removing a row reauthenticated the unchanged remaining seal"
    );
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_session_decode_partial_reuse_refuses_another_cached_owners_seal() {
    use roundtable_core::store::tally_evidence as shared;
    let mut f = fixture();
    let capture = private_entry_observer::Capture::start();
    let other = f.checkpoint(2, &[], None, vec![]);
    assert_eq!(f.evidence(2, &other), Intake::Added);
    let (_, other_heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 2)
        .unwrap();
    let head = &other_heads[0];
    let scope = shared::scope(f.policy.id().unwrap(), 1);
    let id = shared::identity(scope, head.logical()).unwrap();
    f.ledger
        .connection()
        .execute(
            "INSERT INTO tally_session_evidence_heads(id,scope,seal) VALUES(?1,?2,?3)",
            rusqlite::params![id.as_slice(), scope.as_slice(), head.seal()],
        )
        .unwrap();
    assert!(f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .is_err());
    assert_eq!(
        f.ledger
            .connection()
            .execute(
                "DELETE FROM tally_session_evidence_heads WHERE id=?1",
                [id.as_slice()]
            )
            .unwrap(),
        1
    );
    let before = test_head_opens();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(!incomplete);
    assert_eq!(heads.len(), 1);
    assert_eq!(
        test_head_opens(),
        before,
        "a rejected mixed set replaced its valid cached original"
    );
    assert!(capture.entries().is_empty());
}
