use super::*;
use crate::store::orderings::journal_worker;
use crate::table::member::TallyRetirementStatus;

pub(super) fn prepared(
    lane: Option<journal_worker::Reservation>,
) -> (
    ApprovalFixture,
    [u8; 32],
    (crate::motion::nonce_window::WindowId, u32),
) {
    prepared_from(approval_fixture(), lane)
}
pub(super) fn prepared_from<W: WalletView>(
    mut f: ApprovalFixture<W>,
    lane: Option<journal_worker::Reservation>,
) -> (
    ApprovalFixture<W>,
    [u8; 32],
    (crate::motion::nonce_window::WindowId, u32),
) {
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
        .collect::<Vec<_>>();
    let plan = checked.plan(1, &groups).unwrap();
    let id = plan.id().unwrap();
    let (offer_id, mask) = plan.claims[0];
    let crate::motion::sign_protocol::ManifestOffer::Tally(offer) = checked
        .manifest()
        .offers
        .iter()
        .find(|o| o.id().ok() == Some(offer_id))
        .unwrap()
    else {
        panic!("Tally offer")
    };
    let allocation =
        f.members[1].ledger.tally_supply().unwrap().windows[&offer.header.id().unwrap()].allocation;
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    if let Some(lane) = lane {
        f.members[1].tally_test_next_vector_lane(lane);
    }
    for _ in 0..100 {
        if f.members[1].tally_test_preparation_pending() {
            return (f, id, (allocation, mask));
        }
        drain_storage(&mut f.members[1]).unwrap();
        f.now += 1;
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, Ordering::Relaxed);
        sample(&mut f.members[1], 150);
        f.members[1].ledger.musig2_chain_checked(f.txid, true);
        f.members[1].drive_once(&f.wallet, &At, f.now).unwrap();
        run_receive(&mut f.members[1], &f.wallet).unwrap();
    }
    panic!("did not retain a preparation");
}
fn no_binding_or_claims(ledger: &Ledger, id: [u8; 32]) {
    assert!(ledger
        .fixed_act_lookup(id)
        .unwrap()
        .is_none_or(|a| a.tally.is_none()));
    assert!(ledger
        .nonce_windows()
        .unwrap()
        .windows
        .values()
        .all(|w| w.claims.is_empty()));
}
#[test]
fn tally_preparation_member_retirement_before_effects_never_binds_or_claims() {
    let (mut f, id, _) = prepared(None);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    no_binding_or_claims(&f.members[1].ledger, id);
    let sent = f.history.lock().unwrap().events.clone();
    let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(
        drain_retirement(&mut retired),
        TallyRetirementStatus::Released
    );
    let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    no_binding_or_claims(&reopened, id);
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_preparation_member_close_during_negative_write_keeps_original_marker_and_lease() {
    use roundtable_core::runtime::nonce_allocation::window_key;
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let (mut f, id, (allocation, mask)) = prepared(Some(lane));
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let marker = crate::table::nonce_marker::installed().unwrap();
    marker
        .advance(
            window_key(f.members[1].ledger.history_identity(), allocation),
            u64::from(mask),
        )
        .unwrap();
    // A later process-global replacement cannot replace the captured host.
    crate::table::nonce_marker::install_for_this_thread(Arc::new(
        crate::table::nonce_marker::MemoryMarker::default(),
    ));
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(!f.members[1].poll_tally_storage_completion().unwrap());
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    let sent = f.history.lock().unwrap().events.clone();
    let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), TallyRetirementStatus::Pending);
    assert!(matches!(
        Ledger::open(&f.layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    assert_eq!(
        drain_retirement(&mut retired),
        TallyRetirementStatus::Released
    );
    let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    no_binding_or_claims(&reopened, id);
    assert_eq!(
        reopened.nonce_windows().unwrap().windows[&allocation].skipped,
        mask
    );
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
    crate::table::nonce_marker::install_for_this_thread(marker);
}

#[test]
fn tally_preparation_queues_bind_read_without_another_payment_turn_both_schemes() {
    use crate::store::orderings::nonce_domain_read::Reader;
    for musig in [true, false] {
        let (mut f, id, _) = prepared_from(approval_fixture_mode(musig, None), None);
        let m = &mut f.members[1];
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let original = m.ledger.fixed_act(id).unwrap();
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        let sent = f.history.lock().unwrap().events.clone();
        let (reader, observed, release) = Reader::gated();
        m.tally_test_material_reader(id, 1, reader);
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            // Only the original storage completion is polled. There is no new
            // payment pass, chain sample, approval, or private operation here.
            let done = m.poll_tally_storage_completion().unwrap();
            if m.tally_test_signing_stage() == "domain_bind" || done {
                break;
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            m.tally_test_signing_stage(),
            "domain_bind",
            "reconciliation should queue its original ciphertext read without another payment turn"
        );
        observed.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(m.storage_pending());
        for _ in 0..3 {
            assert!(!m.poll_tally_storage_completion().unwrap());
        }
        assert!(matches!(
            Ledger::open(&f.layouts[1], &mut OsEntropy),
            Err(crate::store::open::OpenRefusal::AlreadyLeased)
        ));
        assert_eq!(m.ledger.fixed_act(id).unwrap(), original);
        no_binding_or_claims(&m.ledger, id);
        assert!(capture.entries().is_empty());
        release.send(()).unwrap();
        drain_storage(m).unwrap();
        assert_eq!(m.tally_test_signing_stage(), "ready_bind");
        assert!(m.tally_local_continuation_ready());
        assert_eq!(m.ledger.fixed_act(id).unwrap(), original);
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(f.history.lock().unwrap().events, sent);
        no_binding_or_claims(&m.ledger, id);
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_preparation_maximum_cosigner_binds_and_claims_original_without_another_read_turn() {
    use crate::store::orderings::nonce_domain_read::Reader;
    let (members, layouts, _, psbt) = setup_threshold(3);
    let (psbt, wallet) = largest_payment(&members, &psbt);
    assert_eq!(psbt.inputs.len(), 32);
    let f = approval_fixture_from_setup_with_supply((members, layouts, wallet, psbt), None, 96);
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let all_groups = checked
        .manifest()
        .groups
        .iter()
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    assert_eq!(all_groups, [7, 11, 13, 19, 21, 25]);
    let groups = vec![7, 11, 19];
    let plan = checked.plan(1, &groups).unwrap();
    assert_eq!(plan.claims.len(), 3);
    assert_eq!(
        plan.claims
            .iter()
            .map(|(_, mask)| mask.count_ones())
            .sum::<u32>(),
        96
    );
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    let (mut f, id, _) = prepared_from(f, None);
    assert_eq!(id, plan.id().unwrap());
    let m = &mut f.members[1];
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let original = m.ledger.fixed_act(id).unwrap();
    let authorization = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
    let journal = m.ledger.fixed_test_journal().journal_bytes();
    let sent = f.history.lock().unwrap().events.clone();
    let sample_id = m
        .tally
        .as_ref()
        .unwrap()
        .view
        .as_ref()
        .unwrap()
        .test_timing()
        .0;
    let (reader, observed, release) = Reader::gated();
    m.tally_test_material_reader(id, 1, reader);
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        let done = m.poll_tally_storage_completion().unwrap();
        if m.tally_test_signing_stage() == "domain_bind" || done {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(m.tally_test_signing_stage(), "domain_bind");
    observed.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(m.storage_pending());
    assert_eq!(m.ledger.fixed_act(id).unwrap(), original);
    no_binding_or_claims(&m.ledger, id);
    assert!(capture.entries().is_empty());
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    assert_eq!(m.tally_test_signing_stage(), "ready_bind");
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
    eprintln!(
        "maximum cosigner before binding: {}",
        m.tally_test_handoff_timing()
    );
    // One real payment continuation can now bind. No chain observation, user
    // approval, original owner, or nonce selection is replaced between stages.
    let receipt = m
        .fixed_commit_approval(&f.wallet, &review, &checked, f.now)
        .unwrap();
    assert_eq!(receipt.txid, f.txid);
    assert!(receipt.event_id.is_none());
    assert!(receipt.broadcast.is_none());
    assert!(receipt.progress_error.is_none());
    assert!(m.tally_test_binding_pending());
    drain_storage(m).unwrap();
    eprintln!(
        "maximum cosigner after claims: {}",
        m.tally_test_handoff_timing()
    );
    assert_eq!(m.tally_test_signing_stage(), "ready_claimed");
    assert_eq!(
        m.tally
            .as_ref()
            .unwrap()
            .view
            .as_ref()
            .unwrap()
            .test_timing()
            .0,
        sample_id
    );
    let act = m.ledger.fixed_act(id).unwrap();
    assert_eq!(act.plan, plan);
    let state = act.tally.unwrap();
    assert_eq!(state.components.len(), 96);
    assert_eq!(state.bindings.len(), 3);
    assert_eq!(state.entered, 0);
    assert!(state.saved.is_empty());
    assert!(state.confirmed.is_none());
    let windows = m.ledger.nonce_windows().unwrap();
    for binding in &state.bindings {
        assert_eq!(binding.mask.count_ones(), 32);
        assert!(windows.windows[&binding.allocation].claimed_by(
            crate::store::nonce_windows::Claim {
                mask: binding.mask,
                owner: act.plan.manifest,
                transcript: id,
            }
        ));
    }
    let after = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
    assert_eq!(after.review_commitment, authorization.review_commitment);
    assert_eq!(after.incarnation, authorization.incarnation);
    assert!(m
        .ledger
        .fixed_proposer_for_payment(&f.txid, 1)
        .unwrap()
        .is_none());
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

/// One host-like maximum path, including advisory projection, the real outer
/// payment turns, and original claim finish. This is not full native/UI or G3
/// qualification; it uses the same MAX_AGE that native chain acquisition uses.
#[test]
fn tally_preparation_maximum_outer_pipeline_finishes_original_after_status_refresh() {
    maximum_outer_pipeline(false);
}
#[test]
fn tally_preparation_maximum_bounded_continuation_finishes_same_original() {
    maximum_outer_pipeline(true);
}
fn maximum_outer_pipeline(continuation: bool) {
    use crate::store::orderings::nonce_domain_read::Reader;
    let (members, layouts, _, psbt) = setup_threshold(3);
    let (psbt, wallet) = largest_payment(&members, &psbt);
    let mut f = approval_fixture_from_setup_with_supply((members, layouts, wallet, psbt), None, 96);
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = vec![7, 11, 19];
    let plan = checked.plan(1, &groups).unwrap();
    assert_eq!(checked.profile().inputs, 32);
    assert_eq!(
        checked
            .manifest()
            .groups
            .iter()
            .map(|g| g.mask)
            .collect::<Vec<_>>(),
        [7, 11, 13, 19, 21, 25]
    );
    assert_eq!(
        plan.claims
            .iter()
            .map(|(_, mask)| mask.count_ones())
            .sum::<u32>(),
        96
    );
    let id = plan.id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    let (reader, observed, release) = Reader::gated();
    f.members[1].tally_test_material_reader(id, 0, reader);
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let m = &mut f.members[1];
        if m.poll_tally_storage_completion().unwrap() {
            f.now += 1;
            f.history
                .lock()
                .unwrap()
                .time
                .store(f.now, Ordering::Relaxed);
            sample(m, 150);
            m.ledger.musig2_chain_checked(f.txid, true);
            if m.tally_prepare_approval(&review, &checked, &groups, f.now)
                .unwrap()
                .is_some()
            {
                assert!(m
                    .tally_approval(&checked, &groups, f.now)
                    .unwrap()
                    .is_none());
            }
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < end, "original Prepare read did not arrive");
        std::thread::sleep(Duration::from_millis(1));
    }
    release.send(()).unwrap();
    let m = &mut f.members[1];
    drain_storage(m).unwrap();
    assert_eq!(m.tally_test_signing_stage(), "ready_material");
    assert!(m.tally.as_ref().unwrap().view.is_none());
    let authorization = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let heights = m.tally_chain_heights().unwrap().unwrap();
    let view = View::acquire(
        &mut ChainReader(150),
        &crate::Network::Regtest.negotiation_chain(),
        &heights,
        crate::elapsed::Deadline::after(crate::table::tally_chain::MAX_AGE).unwrap(),
    )
    .unwrap();
    let sample_id = view.test_timing().0;
    m.observe_tally_chain(view).unwrap();
    let started = Instant::now();
    // This is the real public projection, not an artificial clock advance.
    m.tally_payment_status(&f.wallet, &f.txid).unwrap();
    eprintln!(
        "maximum outer pipeline: phase=status elapsed_ms={}",
        started.elapsed().as_millis()
    );
    for (phase, ready) in [("prepare", "ready_bind"), ("bind-claim", "ready_claimed")] {
        if continuation && phase != "prepare" {
            assert!(m
                .continue_tally_signing_until(
                    &f.wallet,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
                )
                .unwrap());
        } else {
            let turn = m
                .drive_once(&f.wallet, &At, f.now)
                .expect("original maximum pipeline turn");
            assert!(turn.cooperative_yield);
        }
        drain_storage(m).expect("original maximum pipeline completion");
        eprintln!(
            "maximum outer pipeline: phase={phase} elapsed_ms={} {}",
            started.elapsed().as_millis(),
            m.tally_test_handoff_timing()
        );
        assert_eq!(m.tally_test_signing_stage(), ready);
        assert_eq!(
            m.tally
                .as_ref()
                .unwrap()
                .view
                .as_ref()
                .unwrap()
                .test_timing()
                .0,
            sample_id
        );
    }
    if continuation {
        assert!(m
            .continue_tally_signing_until(
                &f.wallet,
                f.now,
                crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap()
            )
            .unwrap());
    } else {
        m.drive_once(&f.wallet, &At, f.now)
            .expect("original maximum claim finish turn");
    }
    eprintln!(
        "maximum outer pipeline: phase=finished elapsed_ms={} reserved={}",
        started.elapsed().as_millis(),
        m.tally_test_reservation_finished(id)
    );
    assert!(
        m.tally_test_reservation_finished(id),
        "original maximum claim finish must retain Reserved"
    );
    drain_storage(m).unwrap();
    let act = m.ledger.fixed_act(id).unwrap();
    assert_eq!(act.plan, plan);
    let state = act.tally.unwrap();
    assert_eq!(state.components.len(), 96);
    assert_eq!(state.bindings.len(), 3);
    assert_eq!(state.entered, 0);
    assert!(state.saved.is_empty());
    assert!(state.confirmed.is_none());
    let windows = m.ledger.nonce_windows().unwrap();
    for binding in &state.bindings {
        assert_eq!(binding.mask.count_ones(), 32);
        assert!(windows.windows[&binding.allocation].claimed_by(
            crate::store::nonce_windows::Claim {
                mask: binding.mask,
                owner: act.plan.manifest,
                transcript: id,
            }
        ));
    }
    let after = m.ledger.exact_authorization(&f.txid).unwrap().unwrap();
    assert_eq!(after.review_commitment, authorization.review_commitment);
    assert_eq!(after.incarnation, authorization.incarnation);
    assert!(m
        .ledger
        .fixed_proposer_for_payment(&f.txid, 1)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}
