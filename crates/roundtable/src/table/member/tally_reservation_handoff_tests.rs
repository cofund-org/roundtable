//! A temporarily absent current chain view must not consume a live candidate.
//! Its original observation still expires; a new sample cannot renew it.
use super::*;

fn at_handoff(musig: bool, claimed: bool) -> (ApprovalFixture, [u8; 32]) {
    let f = approval_fixture_mode(musig, None);
    let (mut f, id) = if claimed {
        claim_tests::prepared_from(f, None)
    } else {
        let (f, id, _) = preparation_tests::prepared_from(f, None);
        (f, id)
    };
    drain_storage(&mut f.members[1]).unwrap();
    if !claimed {
        // Reconciliation queued the original Bind domain observation, and the
        // storage drain adopted it. No additional payment turn or binding ran.
        assert_eq!(f.members[1].tally_test_signing_stage(), "ready_bind");
        assert!(!f.members[1].tally_test_binding_pending());
    }
    (f, id)
}

fn input(f: &ApprovalFixture) -> (crate::motion::signing_context::Checked, Vec<u32>) {
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect();
    (checked, groups)
}

fn missing_then_current(musig: bool, claimed: bool) {
    let (mut f, id) = at_handoff(musig, claimed);
    assert!(f.members[1].tally_local_continuation_ready());
    assert!(f.members[1].tally_payment_continuation_pending());
    let ready = f.members[1].tally_test_handoff_timing();
    let (checked, groups) = input(&f);
    let checked_at = f.members[1].tally_test_handoff_timing();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let authorization = f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .unwrap();
    let windows = f.members[1].ledger.nonce_windows().unwrap();
    let sent = f.history.lock().unwrap().events.clone();
    f.members[1].clear_tally_chain();
    assert!(
        f.members[1].tally_local_continuation_ready(),
        "advice yields; the chain driver must still run"
    );
    for _ in 0..2 {
        assert!(
            matches!(
                f.members[1].tally_approval(&checked, &groups, f.now),
                Err(SpendError::StaleChain)
            ),
            "the same live handoff must wait for current chain evidence"
        );
        assert!(!f.members[1].storage_pending());
    }
    assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), windows);
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());

    // Continue once, using a fresh current view while the ORIGINAL candidate
    // view is still eligible. No approval or reservation is reconstructed.
    sample(&mut f.members[1], 150);
    let resumed_at = f.members[1].tally_test_handoff_timing();
    let result = f.members[1].tally_approval(&checked, &groups, f.now);
    eprintln!("Tally handoff observation (sample, age_ms, budget_ms, live_tip): musig={musig} claimed={claimed} ready=[{ready}] checked=[{checked_at}] resume=[{resumed_at}] result={:?}", result.as_ref().map(|act| act.is_some()));
    assert!(
        matches!(result, Ok(None)),
        "original handoff refused: {resumed_at}"
    );
    assert!(f.members[1].storage_pending());
    assert!(
        !f.members[1].tally_local_continuation_ready(),
        "journal completion is a separate scheduling state"
    );
    if !claimed {
        assert!(f.members[1].tally_test_binding_pending());
    }
    assert!(capture.entries().is_empty());
    let after = f.members[1].ledger.exact_authorization(&f.txid);
    // Pending journal ownership deliberately prevents arbitrary SQL reads.
    assert!(matches!(after, Err(LedgerError::Pending)));
    drain_storage(&mut f.members[1]).unwrap();
    let after = f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .unwrap();
    assert_eq!(after.review_commitment, authorization.review_commitment);
    assert_eq!(after.incarnation, authorization.incarnation);
    assert_eq!(
        f.members[1].ledger.fixed_act(id).unwrap().plan,
        checked.plan(1, &groups).unwrap()
    );
    assert!(f.members[1]
        .ledger
        .fixed_proposer_for_payment(&f.txid, 1)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_handoff_reconciled_musig_keeps_candidate_without_current_view() {
    missing_then_current(true, false);
}
#[test]
fn tally_handoff_reconciled_frost_keeps_candidate_without_current_view() {
    missing_then_current(false, false);
}
#[test]
fn tally_handoff_claimed_musig_keeps_candidate_without_current_view() {
    missing_then_current(true, true);
}
#[test]
fn tally_handoff_claimed_frost_keeps_candidate_without_current_view() {
    missing_then_current(false, true);
}

fn expired_original(musig: bool) {
    for claimed in [false, true] {
        let (mut f, _) = at_handoff(musig, claimed);
        let (checked, groups) = input(&f);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let windows = f.members[1].ledger.nonce_windows().unwrap();
        let sent = f.history.lock().unwrap().events.clone();
        f.members[1].clear_tally_chain();
        assert!(matches!(
            f.members[1].tally_approval(&checked, &groups, f.now),
            Err(SpendError::StaleChain)
        ));
        std::thread::sleep(Duration::from_millis(3100));
        assert!(
            !f.members[1].tally_local_continuation_ready(),
            "expiry must release advice even before a new current view exists"
        );
        sample(&mut f.members[1], 150);
        // The replacement current view cannot extend the captured candidate's
        // three-second lifetime, even though its height still permits use.
        assert!(matches!(
            f.members[1].tally_approval(&checked, &groups, f.now),
            Err(SpendError::StaleChain)
        ));
        assert!(!f.members[1].storage_pending());
        assert!(
            !f.members[1].tally_local_continuation_ready(),
            "an expired original cannot pin advisory work"
        );
        assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), windows);
        assert_eq!(f.history.lock().unwrap().events, sent);
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_handoff_musig_new_view_cannot_renew_expired_original() {
    expired_original(true);
}
#[test]
fn tally_handoff_frost_new_view_cannot_renew_expired_original() {
    expired_original(false);
}

#[test]
fn tally_handoff_paused_original_releases_advisory_priority() {
    for musig in [true, false] {
        for claimed in [false, true] {
            let (mut f, _) = at_handoff(musig, claimed);
            let m = &mut f.members[1];
            assert!(m.tally_local_continuation_ready());
            m.ledger.pause_dispatch(&f.txid, [19; 32]).unwrap();
            // Priority is metadata, not permission. The real dispatch gate
            // consumes the stopped continuation without private re-entry.
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            assert!(m.tally_private_target().unwrap().is_none());
            assert!(!m.tally_local_continuation_ready());
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_handoff_confirmed_private_continuation_keeps_advisory_priority() {
    for musig in [true, false] {
        let (mut f, checked, id) = ready_storage_completion_fixture_mode(musig);
        let m = &mut f.members[1];
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(m.tally_test_private_ready());
        assert!(
            m.tally_local_continuation_ready(),
            "confirmed original must precede advisory work"
        );
        m.clear_tally_chain();
        assert!(
            m.tally_local_continuation_ready(),
            "chain acquisition remains independent"
        );
        assert!(capture.entries().is_empty());
        sample(m, 150);
        m.tally_test_begin_entry(
            &checked,
            crate::store::orderings::journal_worker::Reservation::new().unwrap(),
        );
        assert!(
            !m.tally_local_continuation_ready(),
            "journal completion owns its existing pending gate"
        );
        drain_storage(m).unwrap();
        let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(state.entered, 1);
        assert!(state.saved.is_empty());
        assert!(
            m.tally_local_continuation_ready(),
            "original Entered receipt needs its compute turn"
        );
        m.clear_tally_chain();
        assert!(m.tally_local_continuation_ready());
        assert!(capture.entries().is_empty());
        sample(m, 150);
        m.tally_test_compute_save(&checked).unwrap();
        drain_storage(m).unwrap();
        let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(state.entered, 1);
        assert_eq!(state.saved.len(), 1);
        assert_eq!(
            capture.entries().len(),
            1,
            "the original entered component computes exactly once"
        );
    }
}

fn confirmed_private(
    musig: bool,
    entered: bool,
) -> (
    ApprovalFixture,
    crate::motion::signing_context::Checked,
    [u8; 32],
) {
    let (mut f, checked, id) = ready_storage_completion_fixture_mode(musig);
    if entered {
        let m = &mut f.members[1];
        m.tally_test_begin_entry(
            &checked,
            crate::store::orderings::journal_worker::Reservation::new().unwrap(),
        );
        drain_storage(m).unwrap();
    }
    assert!(f.members[1].tally_local_continuation_ready());
    (f, checked, id)
}

/// A scheduling hint is not authority. Losing the separate payment-chain
/// observation after that hint must consume a failed compute attempt, even if
/// the host immediately supplies fresh chain evidence afterward.
#[test]
fn tally_handoff_payment_chain_lost_after_ready_consumes_entered_once() {
    for musig in [true, false] {
        let (mut f, checked, id) = confirmed_private(musig, true);
        let before = network_counts(&f);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        sample(m, 150);
        m.ledger.musig2_chain_checked(f.txid, true);
        assert!(m.tally_signing_continuation_ready());
        let original = m.ledger.fixed_act(id).unwrap();
        let authorization = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
        let windows = m.ledger.nonce_windows().unwrap();

        // Deterministically cross the production authority boundary without
        // sleeping or extending the fixture's chain-observation lifetime.
        // The Tally sample and original relay confirmation remain live.
        m.ledger.musig2_chain_checked(f.txid, false);
        assert!(!m.tally_signing_continuation_ready());
        assert!(matches!(
            m.tally_test_compute_save(&checked),
            Err(SpendError::StaleChain)
        ));
        assert!(!m.storage_pending());
        assert!(capture.entries().is_empty());

        // The failed one-use attempt is terminal. A later genuine payment
        // check and height sample cannot revive it or produce a signature.
        m.ledger.musig2_chain_checked(f.txid, true);
        sample(m, 150);
        assert!(!m.tally_local_continuation_ready());
        assert!(!m.tally_signing_continuation_ready());
        assert!(m.tally_test_compute_save(&checked).is_err());
        assert!(!m.storage_pending());
        assert!(capture.entries().is_empty());
        let after = m.ledger.fixed_act(id).unwrap();
        assert_eq!(after.plan, original.plan);
        assert_eq!(after.tally, original.tally);
        let state = after.tally.unwrap();
        assert_eq!(state.entered, 1);
        assert!(state.saved.is_empty());
        assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
        let after = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
        assert_eq!(after.review_commitment, authorization.review_commitment);
        assert_eq!(after.incarnation, authorization.incarnation);
        assert_eq!(network_counts(&f), before);
    }
}

/// A payment-chain check that still stands but is about to lapse pauses the
/// compute turn. The Entered component is kept and nothing is spent. The
/// host's next check then lets that same component compute exactly once.
#[test]
fn tally_handoff_lapsing_payment_chain_pauses_compute_without_consuming() {
    for musig in [true, false] {
        let (mut f, checked, id) = confirmed_private(musig, true);
        let before = network_counts(&f);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        sample(m, 150);
        m.ledger.musig2_chain_checked(f.txid, true);
        m.ledger.musig2_chain_test_lapsing(f.txid, true);
        // The check still stands, so the scheduling hint is unchanged.
        assert!(m.tally_signing_continuation_ready());
        let windows = m.ledger.nonce_windows().unwrap();

        for _ in 0..3 {
            sample(m, 150);
            m.tally_test_compute_save(&checked).unwrap();
            assert!(!m.storage_pending());
            assert!(capture.entries().is_empty());
            let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
            assert_eq!(state.entered, 1);
            assert!(state.saved.is_empty());
            assert!(
                m.tally_local_continuation_ready(),
                "the Entered component is still owed its compute turn"
            );
        }
        assert_eq!(m.ledger.nonce_windows().unwrap(), windows);

        // A newly recorded check has its whole life.
        m.ledger.musig2_chain_checked(f.txid, true);
        sample(m, 150);
        m.tally_test_compute_save(&checked).unwrap();
        drain_storage(m).unwrap();
        let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(state.entered, 1);
        assert_eq!(state.saved.len(), 1);
        assert_eq!(
            capture.entries().len(),
            1,
            "the waiting component computes exactly once"
        );
        assert_eq!(network_counts(&f), before);
    }
}

/// The wait above is only for a check that still stands. One that the host
/// has replaced with an ineligible result is refused and spends the component,
/// whether or not it had been marked as about to lapse.
#[test]
fn tally_handoff_lapsing_mark_does_not_soften_a_lost_payment_chain_check() {
    for musig in [true, false] {
        let (mut f, checked, id) = confirmed_private(musig, true);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        sample(m, 150);
        m.ledger.musig2_chain_checked(f.txid, true);
        m.ledger.musig2_chain_test_lapsing(f.txid, true);
        m.ledger.musig2_chain_checked(f.txid, false);
        assert!(!m.ledger.musig2_chain_lapsing(&f.txid));
        assert!(matches!(
            m.tally_test_compute_save(&checked),
            Err(SpendError::StaleChain)
        ));
        m.ledger.musig2_chain_checked(f.txid, true);
        sample(m, 150);
        assert!(m.tally_test_compute_save(&checked).is_err());
        assert!(capture.entries().is_empty());
        let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(state.entered, 1);
        assert!(state.saved.is_empty());
    }
}

fn closed_confirmation(musig: bool, entered: bool, expire: bool) {
    let (mut f, checked, id) = confirmed_private(musig, entered);
    let m = &mut f.members[1];
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    m.clear_tally_chain();
    if expire {
        m.tally_test_expire_private_confirmation();
    } else {
        m.set_transport_authority(Authority::adopted());
    }
    assert!(
        !m.tally_local_continuation_ready(),
        "closed work releases display priority without a new chain view"
    );
    sample(m, 150);
    assert!(
        !m.tally_local_continuation_ready(),
        "a new sample never renews the original confirmation"
    );
    assert!(!m.tally_signing_continuation_ready());
    assert!(!m
        .continue_tally_signing_until(
            &f.wallet,
            f.now,
            crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
        )
        .unwrap());
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let mut refused = false;
    for _ in 0..4 {
        // Compute-domain acquisition deliberately clears the current sample.
        // Supply the normal next chain observation so this test reaches the
        // expired confirmation gate instead of waiting for chain acquisition.
        // This never replaces or extends that original confirmation.
        sample(m, 150);
        match m.tally_approval(&checked, &groups, f.now) {
            Err(SpendError::Signing) => {
                refused = true;
                break;
            }
            Ok(None) => drain_storage(m).unwrap(),
            other => panic!("closed original must refuse private work: {other:?}"),
        }
    }
    assert!(refused);
    assert!(capture.entries().is_empty());
    let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(state.entered, u8::from(entered));
    assert!(state.saved.is_empty());
    assert!(!m.tally_local_continuation_ready());
}

#[test]
fn tally_handoff_expired_private_confirmation_releases_priority_without_permission() {
    for musig in [true, false] {
        for entered in [false, true] {
            closed_confirmation(musig, entered, true);
        }
    }
}

#[test]
fn tally_handoff_revoked_private_confirmation_releases_priority_without_permission() {
    for musig in [true, false] {
        for entered in [false, true] {
            closed_confirmation(musig, entered, false);
        }
    }
}

/// An attempt whose confirmation has expired can do no more private work. It
/// must not keep the single writer while no payment-chain check can be had,
/// which is the whole of a chain server outage. Its journal records stay.
#[test]
fn tally_handoff_expired_private_confirmation_frees_the_writer_without_a_chain_check() {
    for musig in [true, false] {
        for entered in [false, true] {
            let (mut f, checked, id) = confirmed_private(musig, entered);
            let m = &mut f.members[1];
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let windows = m.ledger.nonce_windows().unwrap();
            m.tally_test_expire_private_confirmation();
            // No chain view and no payment-chain check can be obtained.
            m.ledger.musig2_chain_checked(f.txid, false);
            m.clear_tally_chain();
            assert_ne!(m.tally_test_signing_stage(), "idle");

            let _ = m.tally_prime_supply(f.now, None);
            assert_eq!(
                m.tally_test_signing_stage(),
                "idle",
                "an expired attempt must not keep the writer"
            );
            assert!(!m.tally_local_continuation_ready());
            assert!(!m.tally_signing_continuation_ready());

            // Releasing the writer changes nothing durable and grants nothing.
            let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
            assert_eq!(state.entered, u8::from(entered));
            assert!(state.saved.is_empty());
            assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
            assert!(capture.entries().is_empty());

            // When the chain returns, the same payment is still refused: its
            // bound vector cannot restart from the journal.
            let groups = checked
                .manifest()
                .groups
                .iter()
                .filter(|g| g.mask & 2 != 0)
                .map(|g| g.mask)
                .collect::<Vec<_>>();
            sample(m, 150);
            m.ledger.musig2_chain_checked(f.txid, true);
            assert!(matches!(
                m.tally_approval(&checked, &groups, f.now),
                Err(SpendError::Signing)
            ));
            assert!(capture.entries().is_empty());
            let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
            assert_eq!(state.entered, u8::from(entered));
            assert!(state.saved.is_empty());
        }
    }
}

/// Once every relay has returned the reservation the attempt reads nothing
/// more from a relay. Losing every relay socket then costs it nothing: it keeps
/// its turn, keeps the writer and computes, with no new network work.
#[test]
fn tally_handoff_relay_socket_loss_after_the_barrier_does_not_stop_the_computation() {
    for musig in [true, false] {
        for entered in [false, true] {
            let (mut f, checked, id) = confirmed_private(musig, entered);
            let before = network_counts(&f);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            f.history
                .lock()
                .unwrap()
                .sockets_lost
                .store(true, Ordering::Release);
            let m = &mut f.members[1];
            sample(m, 150);
            m.ledger.musig2_chain_checked(f.txid, true);
            assert!(m.tally_local_continuation_ready());
            assert!(m.tally_signing_continuation_ready());
            let stage = m.tally_test_signing_stage();

            // The maintenance turn does not take the writer from it.
            let _ = m.tally_prime_supply(f.now, None);
            assert_eq!(m.tally_test_signing_stage(), stage);

            if !entered {
                // Marking the component as started is also allowed.
                sample(m, 150);
                m.tally_test_begin_entry(
                    &checked,
                    crate::store::orderings::journal_worker::Reservation::new().unwrap(),
                );
                drain_storage(m).unwrap();
            }
            sample(m, 150);
            m.ledger.musig2_chain_checked(f.txid, true);
            m.tally_test_compute_save(&checked).unwrap();
            drain_storage(m).unwrap();
            let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
            assert_eq!(state.entered, 1);
            assert_eq!(state.saved.len(), 1);
            assert_eq!(capture.entries().len(), 1);
            assert_eq!(network_counts(&f), before);
        }
    }
}

/// A host network or sleep signal is not a relay fault. It still ends the
/// attempt after the barrier, for good, and what is on disk permits nothing.
#[test]
fn tally_handoff_host_signal_after_the_barrier_still_ends_the_attempt() {
    for musig in [true, false] {
        for entered in [false, true] {
            let (mut f, checked, id) = confirmed_private(musig, entered);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            f.history
                .lock()
                .unwrap()
                .host_signal
                .store(true, Ordering::Release);
            let m = &mut f.members[1];
            sample(m, 150);
            m.ledger.musig2_chain_checked(f.txid, true);
            assert!(!m.tally_local_continuation_ready());
            assert!(!m.tally_signing_continuation_ready());
            assert_ne!(m.tally_test_signing_stage(), "idle");

            let _ = m.tally_prime_supply(f.now, None);
            assert_eq!(
                m.tally_test_signing_stage(),
                "idle",
                "an attempt the host has fenced must not keep the writer"
            );

            // The same payment is refused afterwards: its bound vector cannot
            // restart from the journal.
            let groups = checked
                .manifest()
                .groups
                .iter()
                .filter(|g| g.mask & 2 != 0)
                .map(|g| g.mask)
                .collect::<Vec<_>>();
            sample(m, 150);
            m.ledger.musig2_chain_checked(f.txid, true);
            assert!(matches!(
                m.tally_approval(&checked, &groups, f.now),
                Err(SpendError::Signing)
            ));
            assert!(capture.entries().is_empty());
            let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
            assert_eq!(state.entered, u8::from(entered));
            assert!(state.saved.is_empty());
        }
    }
}

/// A window past its expiry height never becomes eligible again. The attempt
/// ends at once and frees the writer; it does not wait out its deadline. The
/// journal is unchanged, and an earlier height afterwards cannot bring it back.
#[test]
fn tally_handoff_expired_window_ends_the_private_attempt_at_once() {
    for musig in [true, false] {
        let (mut f, checked, id) = confirmed_private(musig, false);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        let expiry = m
            .ledger
            .fixed_act(id)
            .unwrap()
            .tally
            .unwrap()
            .bindings
            .iter()
            .map(|binding| {
                m.ledger.tally_supply().unwrap().windows[&binding.header]
                    .decoded()
                    .unwrap()
                    .header
                    .expires_height
            })
            .max()
            .unwrap();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        let windows = m.ledger.nonce_windows().unwrap();
        assert_eq!(m.tally_test_signing_stage(), "ready_enter");

        sample(m, expiry);
        m.ledger.musig2_chain_checked(f.txid, true);
        assert!(matches!(
            m.tally_approval(&checked, &groups, f.now),
            Err(SpendError::Signing)
        ));
        assert_eq!(m.tally_test_signing_stage(), "idle");
        assert!(!m.tally_local_continuation_ready());
        assert!(!m.storage_pending());
        let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(state.entered, 0);
        assert!(state.saved.is_empty());
        assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
        assert!(capture.entries().is_empty());

        sample(m, 150);
        m.ledger.musig2_chain_checked(f.txid, true);
        assert!(matches!(
            m.tally_approval(&checked, &groups, f.now),
            Err(SpendError::Signing)
        ));
        assert!(capture.entries().is_empty());
        let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(state.entered, 0);
        assert!(state.saved.is_empty());
    }
}

/// One block before expiry the same attempt still enters its component.
#[test]
fn tally_handoff_window_one_block_before_expiry_still_enters() {
    for musig in [true, false] {
        let (mut f, checked, id) = confirmed_private(musig, false);
        let m = &mut f.members[1];
        let expiry = m
            .ledger
            .fixed_act(id)
            .unwrap()
            .tally
            .unwrap()
            .bindings
            .iter()
            .map(|binding| {
                m.ledger.tally_supply().unwrap().windows[&binding.header]
                    .decoded()
                    .unwrap()
                    .header
                    .expires_height
            })
            .min()
            .unwrap();
        sample(m, expiry - 1);
        m.ledger.musig2_chain_checked(f.txid, true);
        m.tally_test_begin_entry(
            &checked,
            crate::store::orderings::journal_worker::Reservation::new().unwrap(),
        );
        drain_storage(m).unwrap();
        assert_eq!(m.ledger.fixed_act(id).unwrap().tally.unwrap().entered, 1);
        assert_eq!(m.tally_test_signing_stage(), "ready_compute");
    }
}

/// A live attempt is never released by the maintenance turn, with or without
/// a chain check.
#[test]
fn tally_handoff_live_private_confirmation_keeps_the_writer_through_maintenance() {
    for musig in [true, false] {
        for entered in [false, true] {
            let (mut f, _, id) = confirmed_private(musig, entered);
            let m = &mut f.members[1];
            let stage = m.tally_test_signing_stage();
            assert_ne!(stage, "idle");
            m.ledger.musig2_chain_checked(f.txid, false);
            m.clear_tally_chain();
            let _ = m.tally_prime_supply(f.now, None);
            assert_eq!(m.tally_test_signing_stage(), stage);
            assert!(m.tally_local_continuation_ready());
            let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
            assert_eq!(state.entered, u8::from(entered));
        }
    }
}

/// Every attempt leaves a record of when it began, the steps it reached and how it ended
/// (`TallyAttemptRecord`): the measurement asked for before any change to the deadline.
#[test]
fn tally_handoff_attempt_records_its_steps_and_how_it_ended() {
    for musig in [true, false] {
        // The thirty seconds run out after the barrier.
        let (mut f, _, _) = confirmed_private(musig, false);
        let txid = f.txid;
        let m = &mut f.members[1];
        let records = m.take_tally_attempts();
        assert_eq!(records.len(), 1, "{records:?}");
        assert!(!records[0].ended && records[0].ending.is_empty());
        assert_eq!((records[0].txid, records[0].limit_ms), (txid, 30_000));
        assert!(m.take_tally_attempts().is_empty(), "each record is given once");
        m.tally_test_expire_private_confirmation();
        let _ = m.tally_prime_supply(f.now, None);
        let records = m.take_tally_attempts();
        assert_eq!(records.len(), 1, "{records:?}");
        let lost = &records[0];
        assert!(lost.ended);
        assert_eq!(lost.ending, "deadline");
        assert_eq!(lost.components, 0);
        let steps = lost.steps.iter().map(|(step, _)| *step).collect::<Vec<_>>();
        assert_eq!(steps.last(), Some(&"ready"), "{steps:?}");
        assert!(lost.steps.windows(2).all(|pair| pair[0].1 <= pair[1].1));

        // The payment is paused under a live attempt.
        let (mut f, checked, _) = confirmed_private(musig, true);
        let m = &mut f.members[1];
        m.take_tally_attempts();
        m.ledger.pause_dispatch(&f.txid, [21; 32]).unwrap();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        let _ = m.tally_local_continuation_ready();
        let _ = m.tally_approval(&checked, &groups, f.now);
        let _ = m.tally_prime_supply(f.now, None);
        let records = m.take_tally_attempts();
        if let Some(ended) = records.iter().find(|record| record.ended) {
            assert_ne!(ended.ending, "finished");
            assert_ne!(ended.ending, "deadline");
        }
    }
}

#[test]
fn tally_handoff_paused_private_continuation_releases_advisory_priority() {
    for musig in [true, false] {
        for entered in [false, true] {
            let (mut f, _, id) = confirmed_private(musig, entered);
            let m = &mut f.members[1];
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            m.ledger.pause_dispatch(&f.txid, [21; 32]).unwrap();
            assert!(m.tally_private_target().unwrap().is_none());
            assert!(!m.tally_local_continuation_ready());
            let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
            assert_eq!(state.entered, u8::from(entered));
            assert!(state.saved.is_empty());
            assert!(capture.entries().is_empty());
        }
    }
}

fn network_counts(f: &ApprovalFixture) -> (usize, usize, usize, usize) {
    let h = f.history.lock().unwrap();
    (h.connections, h.requests, h.publications, h.ordinary_steps)
}

#[test]
fn tally_handoff_bounded_continuation_keeps_original_without_network_demand() {
    for musig in [true, false] {
        for claimed in [false, true] {
            let (mut f, id) = at_handoff(musig, claimed);
            let before = network_counts(&f);
            let auth = f.members[1]
                .ledger
                .exact_authorization(&f.txid)
                .unwrap()
                .unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let m = &mut f.members[1];
            assert!(m.tally_signing_continuation_ready());
            assert!(m
                .continue_tally_signing_until(
                    &f.wallet,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
                )
                .unwrap());
            assert!(
                m.storage_pending(),
                "the original phase must own its effect"
            );
            assert!(!m.tally_signing_continuation_ready());
            if !claimed {
                assert!(m.tally_test_binding_pending());
            }
            drain_storage(m).unwrap();
            let after = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
            assert_eq!(after.review_commitment, auth.review_commitment);
            assert_eq!(after.incarnation, auth.incarnation);
            assert!(m.ledger.fixed_act(id).unwrap().tally.is_some());
            assert!(capture.entries().is_empty());
            assert_eq!(network_counts(&f), before);
        }
    }
}

#[test]
fn tally_handoff_bounded_continuation_requires_both_current_views_and_original_budget() {
    for musig in [true, false] {
        let (mut f, _) = at_handoff(musig, true);
        let before = network_counts(&f);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        let windows = m.ledger.nonce_windows().unwrap();
        let auth = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
        assert!(!m
            .continue_tally_signing_until(
                &f.wallet,
                f.now,
                crate::elapsed::Deadline::expired()
            )
            .unwrap());
        m.clear_tally_chain();
        assert!(
            m.tally_local_continuation_ready(),
            "advice must still yield"
        );
        assert!(!m.tally_signing_continuation_ready());
        assert!(!m
            .continue_tally_signing_until(
                &f.wallet,
                f.now,
                crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
            )
            .unwrap());
        sample(m, 150);
        m.ledger.musig2_chain_checked(f.txid, false);
        assert!(!m.tally_signing_continuation_ready());
        assert!(!m
            .continue_tally_signing_until(
                &f.wallet,
                f.now,
                crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
            )
            .unwrap());
        m.ledger.musig2_chain_checked(f.txid, true);
        assert!(m.tally_signing_continuation_ready());
        std::thread::sleep(Duration::from_millis(3100));
        sample(m, 150);
        assert!(
            !m.tally_signing_continuation_ready(),
            "replacement cannot renew original"
        );
        assert!(!m
            .continue_tally_signing_until(
                &f.wallet,
                f.now,
                crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
            )
            .unwrap());
        assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
        let after = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
        assert_eq!(after.review_commitment, auth.review_commitment);
        assert_eq!(after.incarnation, auth.incarnation);
        assert!(!m.storage_pending());
        assert!(capture.entries().is_empty());
        assert_eq!(network_counts(&f), before);
    }
}

#[test]
fn tally_handoff_bounded_continuation_does_not_fall_through_after_pause() {
    for musig in [true, false] {
        for claimed in [false, true] {
            let (mut f, _) = at_handoff(musig, claimed);
            let before = network_counts(&f);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let m = &mut f.members[1];
            let cursor = m.fixed_work_after;
            m.ledger.pause_dispatch(&f.txid, [42; 32]).unwrap();
            let windows = m.ledger.nonce_windows().unwrap();
            assert!(
                m.tally_signing_continuation_ready(),
                "a stale hint grants no authority"
            );
            assert!(!m
                .continue_tally_signing_until(
                    &f.wallet,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
                )
                .unwrap());
            assert!(!m.tally_signing_continuation_ready());
            assert_eq!(
                m.fixed_work_after, cursor,
                "no other payment gets this turn"
            );
            assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
            assert!(!m.storage_pending());
            assert!(capture.entries().is_empty());
            assert_eq!(network_counts(&f), before);
        }
    }
}

#[test]
fn tally_handoff_bounded_continuation_rechecks_act_and_budget_after_wallet_review() {
    struct DelayedWallet<'a> {
        wallet: &'a Wallet,
        until: crate::elapsed::Deadline,
        called: std::cell::Cell<bool>,
    }
    impl WalletView for DelayedWallet<'_> {
        fn resolve(
            &self,
            outpoint: &bitcoin::OutPoint,
        ) -> Option<crate::table::seams::ResolvedInput> {
            if !self.called.replace(true) {
                std::thread::sleep(
                    self.until.remaining().unwrap_or_default() + Duration::from_millis(1),
                );
            }
            self.wallet.resolve(outpoint)
        }
    }
    for musig in [true, false] {
        let (mut f, _) = at_handoff(musig, true);
        let before = network_counts(&f);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        let windows = m.ledger.nonce_windows().unwrap();
        assert!(matches!(
            m.fixed_continue_approval(
                &f.wallet,
                f.txid,
                0,
                f.now,
                Some((
                    [255; 32],
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
                ))
            ),
            Err(SpendError::Signing)
        ));
        m.ledger.fixed_payment_fault(&f.txid, true).unwrap();
        let fault = m.ledger.musig2_status(&f.txid).unwrap();
        assert_eq!(fault.as_deref(), Some("local_payment_fault"));
        let end = crate::elapsed::Deadline::after(Duration::from_millis(200)).unwrap();
        let wallet = DelayedWallet {
            wallet: &f.wallet,
            until: end,
            called: std::cell::Cell::new(false),
        };
        assert!(!m.continue_tally_signing_until(&wallet, f.now, end).unwrap());
        assert_eq!(
            m.ledger.musig2_status(&f.txid).unwrap(),
            fault,
            "an expired turn must not clear an existing failure"
        );
        assert!(wallet.called.get());
        assert!(
            m.tally_signing_continuation_ready(),
            "the original remains live, but this turn expired"
        );
        assert!(!m.storage_pending());
        assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
        assert!(capture.entries().is_empty());
        assert_eq!(network_counts(&f), before);
    }
}

#[test]
fn tally_handoff_bounded_continuation_saves_original_private_component_once() {
    for musig in [true, false] {
        let (mut f, _, id) = confirmed_private(musig, false);
        let before = network_counts(&f);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        let plan = m.ledger.fixed_act(id).unwrap().plan;
        let auth = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
        for _ in 0..6 {
            // Ordinary host acquisition supplies a CURRENT view after the
            // existing domain read. It cannot renew the original confirmation.
            sample(m, 150);
            m.ledger.musig2_chain_checked(f.txid, true);
            assert!(m.tally_signing_continuation_ready());
            assert!(m
                .continue_tally_signing_until(
                    &f.wallet,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
                )
                .unwrap());
            drain_storage(m).unwrap();
            let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
            if state.saved.len() == 1 {
                break;
            }
        }
        let act = m.ledger.fixed_act(id).unwrap();
        assert_eq!(act.plan, plan);
        let state = act.tally.unwrap();
        assert_eq!(state.entered, 1);
        assert_eq!(state.saved.len(), 1);
        assert_eq!(capture.entries().len(), 1);
        let after = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
        assert_eq!(after.review_commitment, auth.review_commitment);
        assert_eq!(after.incarnation, auth.incarnation);
        assert_eq!(network_counts(&f), before);
    }
}

#[test]
fn tally_handoff_bounded_continuation_rejects_revoked_original_with_fresh_chain() {
    for musig in [true, false] {
        for claimed in [false, true] {
            let (mut f, id) = at_handoff(musig, claimed);
            assert!(f.members[1].tally_signing_continuation_ready());
            let before = network_counts(&f);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let m = &mut f.members[1];
            let before_private = m
                .ledger
                .fixed_act(id)
                .unwrap()
                .tally
                .map(|state| (state.entered, state.saved.len()));
            m.runtime.tally_authority().unwrap().revoke();
            sample(m, 150);
            assert!(!m.tally_signing_continuation_ready());
            assert!(!m
                .continue_tally_signing_until(
                    &f.wallet,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
                )
                .unwrap());
            assert_eq!(
                m.ledger
                    .fixed_act(id)
                    .unwrap()
                    .tally
                    .map(|state| (state.entered, state.saved.len())),
                before_private
            );
            assert!(capture.entries().is_empty());
            assert_eq!(network_counts(&f), before);
        }
    }
}
