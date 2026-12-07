//! Payment proposals do not acquire application deadlines from Bitcoin locktime.
use super::operating::{reopen_alice, OperatingGroup};
use super::recovery::payment;
use super::*;
use crate::table::seams::{BroadcastOutcome, ChainSnapshot, ChainView};
use bitcoin::{OutPoint, Transaction};

/// A fresh chain view at one height.
struct Tip(u32);
impl ChainView for Tip {
    fn observe(&self, _: &bitcoin::Txid) -> ChainSnapshot {
        ChainSnapshot {
            tip_height: self.0,
            confirmations: 0,
            spender: None,
            spender_confirmations: None,
            is_fresh: true,
        }
    }
    fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
        true
    }
    fn broadcast(&self, _: &Transaction) -> BroadcastOutcome {
        panic!("these tests never broadcast");
    }
}

#[test]
fn old_zero_locktime_payment_can_be_approved_without_an_application_deadline() {
    let mut group = OperatingGroup::new("untimed-old-payment");
    let (wallet, psbt) = payment(&group.founder);
    let review = group
        .founder
        .review_payment_at(&wallet, &psbt.serialize(), "Old payment", NOW)
        .unwrap();
    assert!(group
        .founder
        .commit_approval(&wallet, &Tip(2_000_000), &review, NOW + 40 * 86_400)
        .is_ok());
}

/// Research regression: use the actual native intake and signing boundary.
/// This is Script/P2WSH; it does not exercise proposed Tally nonce protection.
fn received_payment(
    label: &str,
) -> (
    Member,
    crate::table::seams::StoreLayout,
    super::recovery::Wallet,
    bitcoin::Txid,
) {
    let mut group = OperatingGroup::new(label);
    let (wallet, psbt) = payment(&group.founder);
    let review = group
        .founder
        .review_payment_at(&wallet, &psbt.serialize(), label, NOW)
        .unwrap();
    let txid = review.txid();
    group
        .founder
        .commit_approval(&wallet, &Tip(101), &review, NOW)
        .unwrap();
    let history = group
        .founder
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|row| row.txid == Some(txid))
        .map(|row| row.event_json)
        .collect();
    super::recovery::attach(&mut group.alice, history);
    let clock = ReassessmentClock(NOW + 180);
    for _ in 0..24 {
        group.alice.drive_once(&wallet, &clock, clock.0).unwrap();
        if group.alice.ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    assert!(group.alice.ledger.motion(&txid).unwrap().is_some());
    assert!(group
        .alice
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    (group.alice, group.alice_layout, wallet, txid)
}

struct ReassessmentClock(u64);
impl Clock for ReassessmentClock {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

fn copy_reassessment_fixture(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir(to).unwrap();
    // Preserve the private evidence-directory modes. A permissive copied
    // directory is correctly rejected and would not model a coherent restore.
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
    for item in std::fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let dest = to.join(item.file_name());
        if item.file_type().unwrap().is_dir() {
            copy_reassessment_fixture(&item.path(), &dest);
        } else {
            assert!(item.file_type().unwrap().is_file());
            std::fs::copy(item.path(), dest).unwrap();
        }
    }
}

#[test]
fn coherent_pre_decline_restore_loses_refusal_but_does_not_invent_approval() {
    let (member, layout, wallet, txid) = received_payment("deadline-reassessment-coherent-prefix");
    let root = layout.database.parent().unwrap().to_path_buf();
    assert!(root.starts_with(std::env::temp_dir()));
    let prefix = root.with_extension("pre-decline-prefix");
    drop(member); // checkpoint/close SQLite before taking a coherent copy
    copy_reassessment_fixture(&root, &prefix);

    let mut member = reopen_alice(&layout, NOW + 181);
    let review = member.review_motion(&wallet, &txid).unwrap();
    member
        .decline_motion(&wallet, &review, [173; 32], NOW + 182)
        .unwrap();
    assert!(
        member
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .local_declined
    );
    assert!(!member.ledger.has_signing_intent(&txid));
    assert!(member.ledger.exact_authorization(&txid).unwrap().is_none());
    drop(member);

    // Deliberately roll back ALL local fixture history, not merely SQLite.
    // Retire the predecessor before opening its sole successor. No relay or
    // retained journal supplies the omitted decline in this experiment.
    std::fs::remove_dir_all(&root).unwrap();
    copy_reassessment_fixture(&prefix, &root);
    let late = NOW + 4 * 86_400;
    let mut restored = reopen_alice(&layout, late);
    let bus = std::sync::Arc::new(std::sync::Mutex::new(
        crate::table::negotiation::test_support::Bus::default(),
    ));
    restored.runtime = Runtime::new(ReassessmentClock(late), OsEntropy, move |_, _| {
        Ok(RuntimeLink::new(
            crate::table::negotiation::test_support::socket_fixture_link(bus.clone()),
        ))
    });
    let clock = ReassessmentClock(late);
    for _ in 0..8 {
        restored.drive_once(&wallet, &clock, late).unwrap();
    }
    let state = restored.ledger.proposal_lifecycle(&txid).unwrap().unwrap();
    assert!(
        !state.local_declined,
        "the coherent prefix predates the refusal"
    );
    assert!(
        !state.own_cells,
        "public intake/background turns must not invent a signature"
    );
    assert!(!restored.ledger.has_signing_intent(&txid));
    assert!(restored
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());

    // A new explicit review/approval can contradict the erased historical
    // refusal. This demonstrates the permanent-history limit, not an
    // automatic-signing exploit and not a nonce-reuse/key-extraction result.
    let fresh_review = restored.review_motion(&wallet, &txid).unwrap();
    let receipt = restored
        .commit_approval(&wallet, &Tip(101), &fresh_review, late)
        .unwrap();
    assert_eq!(receipt.txid, txid);
    assert!(restored.ledger.has_signing_intent(&txid));
    assert!(
        restored
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .own_cells
    );
    assert!(!restored.proposal_decline_eligible(&txid).unwrap());
}

#[test]
fn changing_a_payment_copy_or_clock_cannot_clear_an_intact_decline() {
    let (mut member, _layout, wallet, txid) =
        received_payment("deadline-reassessment-intact-refusal");
    let review = member.review_motion(&wallet, &txid).unwrap();
    let before = member
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap()
        .origin
        .unwrap()
        .terms_id;
    member
        .decline_motion(&wallet, &review, [174; 32], NOW + 181)
        .unwrap();
    let (_, baseline) = payment(&member);
    assert_eq!(baseline.unsigned_tx.compute_txid(), txid);
    let baseline = baseline.serialize();
    let late = NOW + 40 * 86_400;
    // A different label/time on the same transaction is not a fresh payment.
    if let Ok(copy) = member.review_payment_at(&wallet, &baseline, "fresh-looking copy", late) {
        assert!(member
            .commit_approval(&wallet, &Tip(101), &copy, late)
            .is_err());
    }
    let state = member.ledger.proposal_lifecycle(&txid).unwrap().unwrap();
    assert_eq!(state.origin.unwrap().terms_id, before);
    assert!(state.local_declined);
    assert!(member.ledger.exact_authorization(&txid).unwrap().is_none());
}

#[test]
fn peer_closure_can_follow_our_existing_payment_authorization() {
    let mut group = OperatingGroup::new("deadline-reassessment-peer-closure");
    let (wallet, psbt) = payment(&group.founder);
    let review = group
        .founder
        .review_payment_at(&wallet, &psbt.serialize(), "peer closure", NOW)
        .unwrap();
    let txid = review.txid();
    group
        .founder
        .commit_approval(&wallet, &Tip(101), &review, NOW)
        .unwrap();
    let before = group
        .founder
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .unwrap();
    let proposal: Vec<_> = group
        .founder
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|row| row.txid == Some(txid))
        .map(|row| row.event_json)
        .collect();
    let clock = ReassessmentClock(NOW + 180);
    let mut declines = Vec::new();
    for member in [&mut group.alice, &mut group.bob] {
        super::recovery::attach(member, proposal.clone());
        for _ in 0..24 {
            member.drive_once(&wallet, &clock, clock.0).unwrap();
            if member.ledger.motion(&txid).unwrap().is_some() {
                break;
            }
        }
        let review = member.review_motion(&wallet, &txid).unwrap();
        member
            .decline_motion(
                &wallet,
                &review,
                [180 + member.identity.my_slot; 32],
                clock.0,
            )
            .unwrap();
        declines.extend(
            member
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|row| row.txid == Some(txid))
                .map(|row| row.event_json),
        );
    }
    super::recovery::attach(&mut group.founder, declines);
    for _ in 0..24 {
        group.founder.drive_once(&wallet, &clock, clock.0).unwrap();
        if group
            .founder
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .closed_by_declines
        {
            break;
        }
    }
    let state = group
        .founder
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap();
    assert!(state.closed_by_declines && !state.local_declined);
    assert!(!state.permits_signing());
    let after = group
        .founder
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .unwrap();
    assert!(!after.recovered);
    assert_eq!(after.review_commitment, before.review_commitment);
    assert!(group.founder.ledger.has_signing_intent(&txid));
    // Do not generalize the no-approval-before-an-OWN-decline invariant to
    // closure by peers: a prefix before this closure contains genuine consent.
}
