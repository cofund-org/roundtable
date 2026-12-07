use super::*;
use crate::store::latch::{LatchRecord, LatchState};
use crate::table::negotiation::{test_support as fixture, Participant};
use bitcoin::{hashes::Hash, OutPoint, Txid};

const NOW: u64 = 1_800_200_000;

fn founding_member(label: &str) -> Member {
    let participant = Participant::found(
        &fixture::layout(&format!("{label}-formation")),
        fixture::setup(),
        fixture::key(81),
        fixture::account(82),
        NOW,
    )
    .unwrap();
    Member::negotiate(
        &fixture::layout(&format!("{label}-wallet")),
        participant,
        fixture::layout(&format!("{label}-registry")),
        crate::Network::Regtest,
        NOW,
    )
    .unwrap()
}

fn record(seed: u8) -> LatchRecord {
    LatchRecord {
        txid: Txid::from_byte_array([seed; 32]),
        outpoints: vec![OutPoint::new(Txid::from_byte_array([seed + 1; 32]), 0)],
        state: LatchState::Signing,
    }
}

#[test]
fn sharing_a_seat_requires_a_usable_operating_store() {
    let mut member = founding_member("shareable-seats-storage");
    let seats = member.shareable_seats();
    assert!(!seats.is_empty());
    let append = member.ledger.test_prepare_latch(&record(178));
    assert!(member.shareable_seats().is_empty());
    let receipt = append.write().unwrap();
    member.ledger.test_complete_append(receipt).unwrap();
    assert_eq!(member.shareable_seats(), seats);
    let lost = member.ledger.test_prepare_latch(&record(180));
    drop(lost);
    assert!(member.shareable_seats().is_empty());
}

#[test]
fn pending_snapshot_is_advisory_and_cannot_poison_the_original_writer() {
    let mut member = founding_member("pending-snapshot");
    let before = member.snapshot_at(NOW);
    assert!(!before.storage_pending && !before.reopen_required);
    let append = member.ledger.test_prepare_latch(&record(170));
    for _ in 0..3 {
        let snapshot = member.snapshot_at(NOW + 1);
        assert!(snapshot.storage_pending && !snapshot.reopen_required);
        assert_eq!(snapshot.wave, before.wave);
        assert_eq!(snapshot.maintenance, before.maintenance);
        assert_eq!(snapshot.owed_wraps, before.owed_wraps);
        assert!(snapshot
            .work
            .next_wakeup_unix
            .is_some_and(|wake| wake <= NOW + 2));
        assert_eq!(member.ensure_usable(), Err(LedgerError::Pending));
    }
    let receipt = std::thread::spawn(move || append.write())
        .join()
        .unwrap()
        .unwrap();
    assert!(member.snapshot_at(NOW + 2).storage_pending);
    member.ledger.test_complete_append(receipt).unwrap();
    let after = member.snapshot_at(NOW + 3);
    assert!(!after.storage_pending && !after.reopen_required);
    assert!(member.ensure_usable().is_ok());
}

#[test]
fn uncached_pending_snapshot_and_lost_effect_have_distinct_outcomes() {
    let mut member = founding_member("pending-snapshot-no-cache");
    *member.advisory_snapshot.borrow_mut() = None;
    let append = member.ledger.test_prepare_latch(&record(172));
    let pending = member.snapshot_at(NOW);
    assert!(pending.storage_pending && !pending.reopen_required);
    assert!(pending.address.is_none());
    assert_eq!(member.ensure_usable(), Err(LedgerError::Pending));
    drop(append);
    let lost = member.snapshot_at(NOW + 1);
    assert!(!lost.storage_pending && lost.reopen_required);
    assert_eq!(member.ensure_usable(), Err(LedgerError::ReopenRequired));
}

#[test]
fn cached_pending_snapshot_never_masks_an_independent_retirement() {
    let mut member = founding_member("pending-snapshot-retired");
    let _ = member.snapshot_at(NOW);
    let append = member.ledger.test_prepare_latch(&record(174));
    member.ledger.require_reopen();
    let snapshot = member.snapshot_at(NOW + 1);
    assert!(!snapshot.storage_pending && snapshot.reopen_required);
    let receipt = append.write().unwrap();
    assert_eq!(
        member.ledger.test_complete_append(receipt),
        Err(LedgerError::ReopenRequired)
    );
}
