//! Real authenticated originals recovered into a closed pre-consent snapshot.
//! All post-restore cases observe the production private-entry boundary.
use super::*;
use crate::{
    store::orderings::{ApprovalPhase, ApprovalRecovery},
    table::fixed_signing::{authenticate_approval, RecoveredApproval},
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

fn consent(
    f: &mut Fixture,
    lane: journal_worker::Reservation,
) -> (super::super::ReviewedPayment, Vec<u32>, [u8; 32]) {
    let m = &mut f.f.members[1];
    let review = m.review_motion(&f.f.wallet, &f.f.txid).unwrap();
    let groups = f
        .checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = f.checked.plan(1, &groups).unwrap().id().unwrap();
    m.tally_test_next_consent_lane(lane);
    assert!(m
        .tally_prepare_approval(&review, &f.checked, &groups, f.f.now)
        .unwrap()
        .is_none());
    drain_storage(m).unwrap();
    assert_eq!(
        m.tally_test_approval_ready().unwrap().0,
        ApprovalPhase::Consent
    );
    assert!(m
        .ledger
        .exact_authorization(&f.f.txid)
        .unwrap()
        .is_some_and(|auth| !auth.recovered));
    (review, groups, id)
}
fn capability(f: &Fixture) -> RecoveredApproval {
    let m = &f.f.members[1];
    let object = m.ledger.fixed_read_object(f.slot).unwrap();
    authenticate_approval(&f.checked, 1, &m.stream, &object.originals[0]).unwrap()
}
fn drain_repair(
    flight: &mut ApprovalRecovery,
    ledger: &mut Ledger,
) -> Result<(crate::store::fixed_acts::Act, journal_worker::Reservation), LedgerError> {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match flight.poll(ledger) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn assert_public(f: &Fixture, id: [u8; 32]) {
    let m = &f.f.members[1];
    let act = m.ledger.fixed_act(id).unwrap();
    let object = m.ledger.fixed_read_object(f.slot).unwrap();
    assert_eq!(
        m.ledger.fixed_read(act.result.as_ref().unwrap()).unwrap(),
        object.body
    );
    assert_eq!(
        m.ledger
            .fixed_read(act.publication.as_ref().unwrap())
            .unwrap(),
        object.originals[0]
    );
    assert!(act.tally.is_none() && act.released.is_none());
    assert!(m
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .values()
        .all(|w| w.claims.is_empty()));
}
fn lose_result(f: &Fixture, id: [u8; 32]) {
    let act = f.f.members[1].ledger.fixed_act(id).unwrap();
    let reference = act.result.unwrap();
    let layout = StoreLayout::beside(&f.backup, "member");
    std::fs::remove_file(
        layout
            .signing
            .join("objects")
            .join(crate::socket::event::lower_hex(&reference.digest)),
    )
    .unwrap();
    assert!(f.f.members[1].ledger.fixed_read(&reference).is_err());
}

#[test]
fn tally_approval_recovery_consent_keeps_original_worker_and_stops_after_close_both_schemes() {
    for musig in [false, true] {
        for close in [false, true] {
            let mut f = restored_mode(false, musig);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let armed = Arc::new(AtomicBool::new(false));
            let (lane, observed, release) = journal_worker::Reservation::gated_when(armed.clone());
            let worker = lane.worker_id();
            let (review, groups, id) = consent(&mut f, lane);
            let events = f.f.history.lock().unwrap().events.clone();
            let m = &mut f.f.members[1];
            assert_eq!(
                m.tally_test_approval_ready(),
                Some((ApprovalPhase::Consent, Some(worker)))
            );
            armed.store(true, Ordering::Release);
            assert!(m
                .tally_prepare_approval(&review, &f.checked, &groups, f.f.now)
                .unwrap()
                .is_none());
            observed.recv_timeout(Duration::from_secs(2)).unwrap();
            for _ in 0..8 {
                assert!(!m.poll_tally_storage_completion().unwrap());
                assert!(
                    m.drive_once_until(
                        &f.f.wallet,
                        &At,
                        f.f.now,
                        crate::elapsed::Deadline::expired()
                    )
                    .unwrap()
                    .cooperative_yield
                );
            }
            assert_eq!(inbox_state(m, f.slot), 0);
            if close {
                m.tally.as_mut().unwrap().disconnect();
            }
            release.send(()).unwrap();
            assert_adoption_ready_without_io(m, &StoreLayout::beside(&f.backup, "member"));
            drain_storage(m).unwrap();
            if close {
                assert!(m.tally_test_approval_ready().is_none());
            } else {
                assert_eq!(
                    m.tally_test_approval_ready(),
                    Some((ApprovalPhase::Consent, Some(worker)))
                );
                assert!(m
                    .tally_prepare_approval(&review, &f.checked, &groups, f.f.now)
                    .unwrap()
                    .is_none());
                drain_storage(m).unwrap();
                assert_eq!(
                    m.tally_test_approval_ready(),
                    Some((ApprovalPhase::Prepared, Some(worker)))
                );
            }
            assert_public(&f, id);
            assert_eq!(f.f.history.lock().unwrap().events, events);
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_approval_recovery_inbox_waits_for_own_use_then_repair_before_acceptance_both_schemes() {
    for musig in [false, true] {
        for file_only in [false, true] {
            let mut f = restored_mode(false, musig);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (_, _, id) = consent(&mut f, journal_worker::Reservation::new().unwrap());
            f.f.members[1].tally.as_mut().unwrap().disconnect();
            if file_only {
                let recovery = capability(&f);
                let m = &mut f.f.members[1];
                let mut flight = m
                    .ledger
                    .prepare_approval_recovery(
                        &f.checked,
                        &recovery,
                        journal_worker::Reservation::new().unwrap(),
                    )
                    .unwrap();
                let (_, lane) = drain_repair(&mut flight, &mut m.ledger).unwrap();
                drop(lane);
                lose_result(&f, id);
            }
            let (lane, observed, release) = journal_worker::Reservation::gated_once();
            let m = &mut f.f.members[1];
            m.tally_test_next_approval_recovery_lane(lane);
            // First wait belongs to exact negative nonce-use evidence.
            assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
            drain_storage(m).unwrap();
            assert_eq!(inbox_state(m, f.slot), 0);
            assert_eq!(m.ledger.fixed_act_lookup(id).unwrap().is_some(), file_only);
            // The second wait belongs to the complete authenticated original.
            assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
            observed.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(!m.poll_tally_storage_completion().unwrap());
            assert_eq!(inbox_state(m, f.slot), 0);
            release.send(()).unwrap();
            drain_storage(m).unwrap();
            assert_eq!(inbox_state(m, f.slot), 0);
            assert_public(&f, id);
            let m = &mut f.f.members[1];
            // Full fresh authentication happens on the later original inbox turn.
            assert!(reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
            assert_eq!(inbox_state(m, f.slot), 1);
            assert_eq!(m.fixed_inbox_after, 1);
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_approval_recovery_new_record_sql_drift_refuses_adoption_but_reopen_keeps_public_fact() {
    let mut f = restored_mode(false, true);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (_, _, id) = consent(&mut f, journal_worker::Reservation::new().unwrap());
    f.f.members[1].tally.as_mut().unwrap().disconnect();
    let recovery = capability(&f);
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let m = &mut f.f.members[1];
    let mut flight = m
        .ledger
        .prepare_approval_recovery(&f.checked, &recovery, lane)
        .unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    m.ledger
        .connection()
        .execute_batch(
            "CREATE TEMP TABLE new_repair_drift(v); INSERT INTO new_repair_drift VALUES(1)",
        )
        .unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        drain_repair(&mut flight, &mut m.ledger),
        Err(LedgerError::ReopenRequired)
    ));
    drop(flight);
    assert!(m.ledger.ensure_usable().is_err());
    restart(
        m,
        &StoreLayout::beside(&f.backup, "member"),
        "new-repair-reopen",
    );
    assert!(m
        .ledger
        .approval_recovery_complete(&f.checked, &recovery)
        .unwrap());
    assert_public(&f, id);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_approval_recovery_file_only_keeps_journal_and_worker_and_rejects_changed_original() {
    for musig in [false, true] {
        for prepared in [false, true] {
            let mut f = restored_mode(false, musig);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (_, groups, id) = consent(&mut f, journal_worker::Reservation::new().unwrap());
            f.f.members[1].tally.as_mut().unwrap().disconnect();
            if prepared {
                f.f.members[1]
                    .ledger
                    .prepare_test_tally_act(&f.checked, 1, &groups)
                    .unwrap();
            }
            let recovery = capability(&f);
            let lane = journal_worker::Reservation::new().unwrap();
            let worker = lane.worker_id();
            let m = &mut f.f.members[1];
            let mut flight = m
                .ledger
                .prepare_approval_recovery(&f.checked, &recovery, lane)
                .unwrap();
            let (_, lane) = drain_repair(&mut flight, &mut m.ledger).unwrap();
            assert_eq!(lane.worker_id(), worker);
            assert_public(&f, id);
            let bytes =
                crate::store::journal_state::encode(&f.f.members[1].ledger.fixed_test_journal())
                    .unwrap();
            lose_result(&f, id);
            let m = &mut f.f.members[1];
            assert!(!m
                .ledger
                .approval_recovery_complete(&f.checked, &recovery)
                .unwrap());
            let mut flight = m
                .ledger
                .prepare_approval_recovery(&f.checked, &recovery, lane)
                .unwrap();
            let (_, lane) = drain_repair(&mut flight, &mut m.ledger).unwrap();
            assert_eq!(lane.worker_id(), worker);
            assert_eq!(
                crate::store::journal_state::encode(&m.ledger.fixed_test_journal()).unwrap(),
                bytes
            );
            assert!(m
                .ledger
                .approval_recovery_complete(&f.checked, &recovery)
                .unwrap());
            let other_seal = crate::envelope::build::build_seal(
                &m.stream,
                &m.seal,
                &Payload::FixedSigning {
                    wallet_id: m.identity.wallet_id,
                    unsigned_txid: f.f.txid,
                    body: recovery.body().to_vec(),
                },
                &m.identity.wallet_id,
                f.f.now + 1,
                &mut m.runtime,
            )
            .unwrap();
            let other = authenticate_approval(&f.checked, 1, &m.stream, &other_seal).unwrap();
            assert!(m
                .ledger
                .prepare_approval_recovery(&f.checked, &other, lane)
                .is_err());
            assert_eq!(
                crate::store::journal_state::encode(&m.ledger.fixed_test_journal()).unwrap(),
                bytes
            );
            assert_public(&f, id);
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_approval_recovery_file_only_foreign_owner_sql_drift_and_lost_receipt_require_original_history(
) {
    let mut f = restored_mode(false, true);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (_, _, id) = consent(&mut f, journal_worker::Reservation::new().unwrap());
    f.f.members[1].tally.as_mut().unwrap().disconnect();
    let recovery = capability(&f);
    let mut flight = f.f.members[1]
        .ledger
        .prepare_approval_recovery(
            &f.checked,
            &recovery,
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        flight.poll(&mut f.f.members[0].ledger),
        Poll::Ready(Err(LedgerError::ContextMismatch))
    ));
    let (_, lane) = drain_repair(&mut flight, &mut f.f.members[1].ledger).unwrap();
    drop(lane);
    for stale_sql in [true, false] {
        lose_result(&f, id);
        let (lane, observed, release) = journal_worker::Reservation::gated_once();
        let m = &mut f.f.members[1];
        let mut flight = m
            .ledger
            .prepare_approval_recovery(&f.checked, &recovery, lane)
            .unwrap();
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(
            flight.poll(&mut f.f.members[0].ledger),
            Poll::Ready(Err(LedgerError::ContextMismatch))
        ));
        let m = &mut f.f.members[1];
        assert!(!flight.ready());
        assert!(Ledger::open(&StoreLayout::beside(&f.backup, "member"), &mut OsEntropy).is_err());
        if stale_sql {
            m.ledger
                .connection()
                .execute_batch(
                    "CREATE TEMP TABLE repair_drift(v); INSERT INTO repair_drift VALUES(1)",
                )
                .unwrap();
        }
        release.send(()).unwrap();
        if stale_sql {
            assert!(matches!(
                drain_repair(&mut flight, &mut m.ledger),
                Err(LedgerError::ReopenRequired)
            ));
        } else {
            let until = Instant::now() + Duration::from_secs(3);
            while !flight.ready() {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        drop(flight);
        assert!(m.ledger.ensure_usable().is_err());
        restart(
            m,
            &StoreLayout::beside(&f.backup, "member"),
            "approval-repair-reopen",
        );
        assert!(m
            .ledger
            .approval_recovery_complete(&f.checked, &recovery)
            .unwrap());
        assert_public(&f, id);
    }
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_approval_recovery_subset_burns_only_and_never_becomes_full_repair() {
    let mut f = restored(true);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (_, _, id) = consent(&mut f, journal_worker::Reservation::new().unwrap());
    f.f.members[1].tally.as_mut().unwrap().disconnect();
    let m = &mut f.f.members[1];
    let object = m.ledger.fixed_read_object(f.slot).unwrap();
    assert!(authenticate_approval(&f.checked, 1, &m.stream, &object.originals[0]).is_err());
    assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    drain_storage(m).unwrap();
    assert!(reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert_eq!(inbox_state(m, f.slot), 1);
    assert!(m.ledger.fixed_act_lookup(id).unwrap().is_none());
    assert_burn(&f, &f.f.members[1].ledger);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_approval_recovery_inbox_retirement_saves_public_fact_without_accepting() {
    let mut f = restored(false);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (_, _, id) = consent(&mut f, journal_worker::Reservation::new().unwrap());
    f.f.members[1].tally.as_mut().unwrap().disconnect();
    let recovery = capability(&f);
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let m = &mut f.f.members[1];
    m.tally_test_next_approval_recovery_lane(lane);
    assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    drain_storage(m).unwrap();
    assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let events = f.f.history.lock().unwrap().events.clone();
    let mut retired = f.f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), TallyRetirementStatus::Pending);
    let layout = StoreLayout::beside(&f.backup, "member");
    assert!(Ledger::open(&layout, &mut OsEntropy).is_err());
    release.send(()).unwrap();
    assert_eq!(
        drain_retirement(&mut retired),
        TallyRetirementStatus::Released
    );
    let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(ledger
        .approval_recovery_complete(&f.checked, &recovery)
        .unwrap());
    assert!(ledger.fixed_act(id).unwrap().released.is_none());
    let state: u8 = ledger
        .connection()
        .query_row(
            "SELECT state FROM fixed_inbox_slots WHERE slot=?1",
            [f.slot.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, 0);
    assert_eq!(f.f.history.lock().unwrap().events, events);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_approval_recovery_inbox_worker_pressure_is_pending_without_acceptance() {
    let mut f = restored(false);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (_, _, id) = consent(&mut f, journal_worker::Reservation::new().unwrap());
    f.f.members[1].tally.as_mut().unwrap().disconnect();
    // The fixture keeps the other members alive after preprocessing. A parked
    // supply continuation may legitimately retain one of the shared workers.
    // Close those unrelated owners and drain already invoked writes before
    // asserting that this test can occupy all four process-wide slots.
    for (seat, peer) in f.f.members.iter_mut().enumerate() {
        if seat != 1 {
            eprintln!(
                "recovery pressure setup: closing seat={seat} supply_pending={}",
                peer.tally.as_ref().unwrap().supply_local_pending()
            );
            peer.tally.as_mut().unwrap().disconnect();
            drain_storage(peer).unwrap();
            assert!(!peer.storage_pending());
        }
    }
    let m = &mut f.f.members[1];
    assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    drain_storage(m).unwrap();
    let before = m.ledger.fixed_test_journal().journal_bytes();
    let mut lanes = Vec::new();
    let until = Instant::now() + Duration::from_secs(3);
    while lanes.len() < 4 {
        match journal_worker::Reservation::new() {
            Ok(lane) => lanes.push(lane),
            Err(LedgerError::Capacity) => {
                assert!(
                    Instant::now() < until,
                    "reserved {} of four pressure lanes; subject stage={} pending={}",
                    lanes.len(),
                    m.tally_test_signing_stage(),
                    m.storage_pending()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("{error:?}"),
        }
    }
    assert!(matches!(
        journal_worker::Reservation::new(),
        Err(LedgerError::Capacity)
    ));
    assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert!(!m.storage_pending());
    assert_eq!(inbox_state(m, f.slot), 0);
    assert!(m.ledger.fixed_act_lookup(id).unwrap().is_none());
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), before);
    drop(lanes);
    let until = Instant::now() + Duration::from_secs(3);
    while !m.storage_pending() {
        assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    drain_storage(m).unwrap();
    assert_public(&f, id);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_approval_recovery_reuses_current_verified_inbox_vector_both_schemes() {
    for musig in [false, true] {
        let mut f = restored_mode(false, musig);
        let private = crate::motion::signing_context::private_entry_observer::Capture::start();
        let (_, _, id) = consent(&mut f, journal_worker::Reservation::new().unwrap());
        f.f.members[1].tally.as_mut().unwrap().disconnect();
        let verification =
            crate::motion::signing_context::approval_verification_observer::Capture::start();
        let m = &mut f.f.members[1];
        // The incoming vector is checked before its negative use and recovery.
        assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
        drain_storage(m).unwrap();
        let checked = verification.count();
        assert!(checked > 0);
        let history = f.f.history.lock().unwrap().events.clone();
        assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
        assert_eq!(
            verification.count(),
            checked,
            "recovery repeated the already verified public vector"
        );
        drain_storage(m).unwrap();
        assert_eq!(inbox_state(m, f.slot), 0);
        assert_public(&f, id);
        let m = &mut f.f.members[1];
        assert!(reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
        assert_eq!(
            verification.count(),
            checked,
            "later acceptance repeated the same public math"
        );
        assert_eq!(inbox_state(m, f.slot), 1);
        assert_eq!(f.f.history.lock().unwrap().events, history);
        assert!(private.entries().is_empty());
    }
}
