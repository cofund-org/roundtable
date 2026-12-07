//! One display observation shares work, never current permission across calls.
use super::*;
use crate::table::negotiation::{self as n, test_support as fixture, Participant};
use std::time::Instant;

fn negotiating(frost: bool, count: usize) -> fixture::TestFormation {
    let seats = (0..count)
        .map(|i| (fixture::key(101 + i as u8), fixture::account(111 + i as u8)))
        .collect::<Vec<_>>();
    if frost {
        return fixture::TestFormation::with_frost_identities(
            if count == 5 { 3 } else { 2 },
            seats
                .into_iter()
                .enumerate()
                .map(|(i, (key, account))| (key, account, fixture::key(121 + i as u8)))
                .collect(),
        );
    }
    fixture::TestFormation::with_identities_and_choice(
        count as u8,
        seats,
        n::Choice::Musig2Tally,
    )
}

fn finish(table: &mut fixture::TestFormation, frost: bool) {
    let id = table.candidate();
    let at = table.at;
    for seat in 0..=table.joiners.len() as u8 {
        table.seat_mut(seat).approve_formation(id, at).unwrap();
    }
    table.drive_until(200, |t| {
        t.review().outcome == n::Outcome::Formed(id)
            && t.joiners.iter().all(|m| {
                m.negotiation_review(t.at).unwrap().unwrap().outcome == n::Outcome::Formed(id)
            })
    });
    assert_eq!(table.review().outcome, n::Outcome::Formed(id));
    if frost {
        let at = table.at;
        for seat in 0..=table.joiners.len() as u8 {
            let member = table.seat_mut(seat);
            let archive = member.export_frost_recovery(at).unwrap();
            member.verify_frost_recovery(&archive, at).unwrap();
        }
    }
    table.drive_until(200, |t| {
        t.founder.is_formed() && t.joiners.iter().all(Member::is_formed)
    });
    assert!(table.founder.is_formed() && table.joiners.iter().all(Member::is_formed));
}

fn assert_same(member: &Member, now: u64) -> StatusObservation {
    // Warm only the existing immutable public projections. Each method still
    // reads its current protected records and service state.
    let calls = Participant::test_review_calls();
    let snapshot = member.snapshot_at(now);
    assert_eq!(Participant::test_review_calls(), calls);
    let delivery = member.negotiated_delivery(now).unwrap().unwrap();
    let review = member.negotiation_review(now).unwrap();
    let before = Participant::test_review_calls();
    let invitation = member.negotiation_invitation_status(now).unwrap();
    assert_eq!(Participant::test_review_calls(), before);
    assert_eq!(
        invitation.as_ref().map(|i| (
            i.seat,
            i.approved,
            i.decided,
            i.service_active,
            i.service_deadline,
            i.next_wake
        )),
        review.as_ref().map(|r| (
            r.seat,
            r.approved,
            r.decided,
            r.service_active,
            r.service_deadline,
            r.next_wake
        ))
    );
    let observed = member.observe_status_at(now);
    assert_eq!(
        Participant::test_review_calls() - before,
        usize::from(review.is_some())
    );
    assert_eq!(observed.member, snapshot);
    assert_eq!(observed.formation_delivery.as_ref().unwrap(), &delivery);
    // Review contains public facts and has no PartialEq. Compare every field
    // through its complete Debug representation, including FROST recovery duty.
    assert_eq!(
        format!("{:?}", observed.negotiation.as_ref().unwrap()),
        format!("{review:?}")
    );
    observed
}

#[test]
fn status_observation_matches_current_negotiated_views_and_expiry() {
    for frost in [false, true]
        .into_iter()
    {
        let mut table = negotiating(frost, 2);
        let before = assert_same(&table.founder, table.at);
        let before = before.negotiation.unwrap().unwrap();
        assert!(!before.approved);
        finish(&mut table, frost);
        let formed = assert_same(&table.founder, table.at);
        assert!(formed.member.address.is_some());
        let execution = table.founder.observe_execution_at(table.at);
        assert_eq!(execution.member, formed.member);
        assert_eq!(
            execution.formation_delivery.as_ref().unwrap(),
            formed.formation_delivery.as_ref().unwrap()
        );
        assert_eq!(
            format!("{:?}", execution.negotiation.as_ref().unwrap()),
            format!("{:?}", formed.negotiation.as_ref().unwrap())
        );
        let formed = formed.negotiation.unwrap().unwrap();
        assert!(formed.approved && formed.service_active);
        let expired = assert_same(&table.founder, formed.service_deadline);
        assert!(!expired.negotiation.unwrap().unwrap().service_active);
        assert!(!expired.formation_delivery.unwrap().service_eligible);

        let ordinary = crate::socket::hub::Authority::adopted();
        let foreground = crate::socket::hub::Authority::adopted();
        table
            .founder
            .set_transport_authorities(ordinary, foreground.clone(), true);
        let visible = assert_same(&table.founder, formed.service_deadline + 1);
        foreground.revoke();
        let hidden = assert_same(&table.founder, formed.service_deadline + 1);
        assert!(
            !hidden
                .negotiation
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .service_active
        );
        assert!(hidden.negotiation.unwrap().unwrap().next_wake.is_none());
        assert!(visible.negotiation.unwrap().unwrap().next_wake.is_some());
    }
}

#[test]
fn status_observation_reads_rejection_and_transferred_owner_again() {
    let mut table = negotiating(false, 2);
    let original = assert_same(&table.founder, table.at)
        .negotiation
        .unwrap()
        .unwrap();
    assert_eq!(original.outcome, n::Outcome::Pending);
    table.founder.reject_formation(table.at).unwrap();
    table.drive_until(100, |t| t.review().outcome == n::Outcome::Rejected);
    let rejected = assert_same(&table.founder, table.at)
        .negotiation
        .unwrap()
        .unwrap();
    assert_eq!(rejected.outcome, n::Outcome::Rejected);
    let retired = table
        .founder
        .retire_negotiated(&fixture::layout("status-transfer"), table.at)
        .unwrap();
    let transferred = assert_same(&table.founder, table.at)
        .negotiation
        .unwrap()
        .unwrap();
    assert!(!transferred.service_active && transferred.next_wake.is_none());
    assert_eq!(
        retired.review(table.at).unwrap().outcome,
        n::Outcome::Rejected
    );
}

#[test]
fn status_observation_pending_and_lost_receipt_never_read_formation() {
    use crate::store::latch::{LatchRecord, LatchState};
    let mut table = negotiating(false, 2);
    finish(&mut table, false);
    let before = assert_same(&table.founder, table.at);
    let record = LatchRecord {
        txid: bitcoin::Txid::from_byte_array([171; 32]),
        outpoints: vec![bitcoin::OutPoint::new(
            bitcoin::Txid::from_byte_array([172; 32]),
            0,
        )],
        state: LatchState::Signing,
    };
    let append = table.founder.ledger.test_prepare_latch(&record);
    let calls = Participant::test_review_calls();
    for _ in 0..3 {
        let pending = table.founder.observe_status_at(table.at);
        assert!(pending.member.storage_pending && !pending.member.reopen_required);
        assert_eq!(pending.member.address, before.member.address);
        assert!(matches!(
            pending.formation_delivery,
            Err(DriveError::Ledger(LedgerError::Pending))
        ));
        assert!(pending.negotiation.is_err());
    }
    assert_eq!(Participant::test_review_calls(), calls);
    let receipt = append.write().unwrap();
    table.founder.ledger.test_complete_append(receipt).unwrap();
    assert_same(&table.founder, table.at);

    let append = table.founder.ledger.test_prepare_latch(&LatchRecord {
        txid: bitcoin::Txid::from_byte_array([173; 32]),
        outpoints: vec![bitcoin::OutPoint::new(
            bitcoin::Txid::from_byte_array([174; 32]),
            0,
        )],
        ..record
    });
    drop(append);
    let calls = Participant::test_review_calls();
    let lost = table.founder.observe_status_at(table.at);
    assert!(lost.member.reopen_required && !lost.member.storage_pending);
    assert!(matches!(
        lost.formation_delivery,
        Err(DriveError::Ledger(LedgerError::ReopenRequired))
    ));
    assert!(lost.negotiation.is_err());
    assert_eq!(Participant::test_review_calls(), calls);
}

#[test]
fn status_observation_rechecks_missing_and_changed_protected_frost_records() {
    let mut table = negotiating(true, 2);
    finish(&mut table, true);
    let initial = assert_same(&table.founder, table.at)
        .negotiation
        .unwrap()
        .unwrap();
    let owner = crate::store::frost_formation::owner(initial.setup, initial.seat, 3);
    let objects = table.layouts.formation.signing.join("objects");
    let file = std::fs::read_dir(&objects)
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            (bytes.get(37..69) == Some(owner.as_slice()) && bytes.get(69) == Some(&17))
                .then_some(path)
        })
        .next()
        .expect("actual protected FROST phase3");
    let original = std::fs::read(&file).unwrap();
    let hidden = table.layouts.formation.signing.with_extension("held-stage");
    for corrupt in [false, true] {
        if corrupt {
            let mut changed = original.clone();
            *changed.last_mut().unwrap() ^= 1;
            std::fs::write(&file, changed).unwrap();
        } else {
            std::fs::rename(&file, &hidden).unwrap();
        }
        let observed = table.founder.observe_status_at(table.at);
        assert!(matches!(
            observed.formation_delivery,
            Err(DriveError::Ledger(LedgerError::ReopenRequired))
        ));
        assert_eq!(observed.negotiation.unwrap_err(), n::Error::Storage);
        // Restore only this disposable corruption fixture; production never
        // repairs a missing protected record from an old status observation.
        if corrupt {
            std::fs::write(&file, &original).unwrap();
        } else {
            std::fs::rename(&hidden, &file).unwrap();
        }
        assert_same(&table.founder, table.at);
    }
}

#[test]
#[ignore = "100 alternating public status samples on real negotiated3of5; not native/application M01"]
fn status_observation_maximum_formation_cost() {
    let mut table = negotiating(true, 5);
    finish(&mut table, true);
    assert_same(&table.founder, table.at);
    let mut separate = Vec::new();
    let mut shared = Vec::new();
    for i in 0..100 {
        for combine in if i % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            let start = Instant::now();
            if combine {
                let read = std::hint::black_box(table.founder.observe_status_at(table.at));
                assert!(read.formation_delivery.is_ok() && read.negotiation.is_ok());
                shared.push(start.elapsed().as_micros());
            } else {
                std::hint::black_box(table.founder.snapshot_at(table.at));
                std::hint::black_box(table.founder.negotiated_delivery(table.at).unwrap().unwrap());
                std::hint::black_box(table.founder.negotiation_review(table.at).unwrap());
                separate.push(start.elapsed().as_micros());
            }
        }
    }
    for (kind, mut samples) in [("separate", separate), ("shared", shared)] {
        samples.sort_unstable();
        eprintln!(
            "Status observation cost: mode={kind} n={} median_us={} p95_us={} max_us={}",
            samples.len(),
            (samples[49] + samples[50]) / 2,
            samples[94],
            samples[99]
        );
    }
}

#[test]
fn enabling_a_second_timing_policy_cannot_rebind_an_existing_threshold_wallet() {
    for frost in [false, true] {
        let mut table = negotiating(frost, 2);
        finish(&mut table, frost);
        let member = &mut table.founder;
        let pinned = member.ledger.tally_policy().unwrap().unwrap();
        assert!(matches!(
            member.enable_tally_preview(Some(30)),
            Err(SpendError::InvalidPayment)
        ));
        assert_eq!(member.ledger.tally_policy().unwrap(), Some(pinned.clone()));
        assert_eq!(member.tally.as_ref().unwrap().policy, pinned);
        member.enable_tally_preview(Some(600)).unwrap();
    }
}

#[test]
fn negotiated_names_bind_each_local_label_to_its_original_seat() {
    let mut table = negotiating(false, 3);
    table.founder.retain_local_name(Some("Riley")).unwrap();
    table.joiners[0].retain_local_name(Some("Morgan")).unwrap();
    assert!(table.founder.retain_local_name(Some("Other")).is_err());
    finish(&mut table, false);
    let roster = table.founder.member_names();
    for (index, facts) in roster.iter().enumerate() {
        let member = table.seat_mut(index as u8);
        assert_eq!(facts.slot as usize, index);
        assert!(facts.claimed && !facts.name_conflict);
        assert_eq!(facts.seal_public, Some(member.seal_public()));
        assert_eq!(facts.publisher_public, Some(member.publisher_public()));
    }
    assert_eq!(roster[0].name.as_deref(), Some("Riley"));
    assert_eq!(roster[1].name, None);
    let peer = table.joiners[0].member_names();
    assert_eq!(peer[1].name.as_deref(), Some("Morgan"));
    assert_eq!(peer[0].name, None);
}
