use super::*;
use crate::store::orderings::journal_worker;
use crate::table::member::TallyRetirementStatus;

fn saved() -> (
    ApprovalFixture,
    crate::motion::signing_context::Checked,
    [u8; 32],
    Vec<u32>,
) {
    saved_from_ready(ready_storage_completion_fixture())
}
fn saved_mode(
    musig: bool,
) -> (
    ApprovalFixture,
    crate::motion::signing_context::Checked,
    [u8; 32],
    Vec<u32>,
) {
    saved_from_ready(ready_storage_completion_fixture_mode(musig))
}
fn saved_from_ready<W: WalletView>(
    ready: (
        ApprovalFixture<W>,
        crate::motion::signing_context::Checked,
        [u8; 32],
    ),
) -> (
    ApprovalFixture<W>,
    crate::motion::signing_context::Checked,
    [u8; 32],
    Vec<u32>,
) {
    let (mut f, checked, id, groups) = saved_from_ready_with_custody(ready);
    // Public recovery needs no new custody, chain or relay permission.
    let m = &mut f.members[1];
    m.frost_share = None;
    m.clear_tally_chain();
    m.set_transport_authority(Authority::default());
    (f, checked, id, groups)
}
fn saved_from_ready_with_custody<W: WalletView>(
    ready: (
        ApprovalFixture<W>,
        crate::motion::signing_context::Checked,
        [u8; 32],
    ),
) -> (
    ApprovalFixture<W>,
    crate::motion::signing_context::Checked,
    [u8; 32],
    Vec<u32>,
) {
    let (mut f, checked, id) = ready;
    let m = &mut f.members[1];
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let count = m
        .ledger
        .fixed_act(id)
        .unwrap()
        .tally
        .unwrap()
        .components
        .len();
    for _ in 0..count {
        sample(m, 150);
        m.tally_test_begin_entry(&checked, journal_worker::Reservation::new().unwrap());
        drain_storage(m).unwrap();
        sample(m, 150);
        m.tally_test_compute_save(&checked).unwrap();
        drain_storage(m).unwrap();
    }
    assert!(!m.tally_test_signing_pending());
    let act = m.ledger.fixed_act(id).unwrap();
    assert!(act.result.is_none() && act.tally.unwrap().complete());
    (f, checked, id, groups)
}
fn verified(member: &Member, checked: &crate::motion::signing_context::Checked, id: [u8; 32]) {
    let act = member.ledger.fixed_act(id).unwrap();
    let body = member
        .ledger
        .fixed_read(act.result.as_ref().unwrap())
        .unwrap();
    checked
        .verify_approval(
            crate::motion::sign_protocol::Approval::decode(&body).unwrap(),
            1,
        )
        .unwrap();
}

#[test]
fn tally_public_approval_saved_vector_finishes_through_member_progress_both_schemes() {
    saved_vector_finishes(false);
}

#[test]
fn tally_public_approval_saved_vector_finishes_through_full_driver_both_schemes() {
    saved_vector_finishes(true);
}

fn saved_vector_finishes(full_driver: bool) {
    for musig in [false, true] {
        let (mut f, _checked, id, _groups) = saved_mode(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        assert_eq!(m.identity.threshold, 2);
        assert_eq!(m.identity.members, 2);
        m.set_transport_authority(Authority::adopted());
        let mut completed = false;
        let mut stages = Vec::new();
        for _ in 0..20 {
            f.now += 1;
            f.history
                .lock()
                .unwrap()
                .time
                .store(f.now, Ordering::Relaxed);
            // Fresh transaction-input evidence is still required. The complete
            // Saved vector needs no new nonce custody or Tally private permit.
            m.ledger.musig2_chain_checked(f.txid, true);
            if full_driver {
                m.drive_test_complete(&f.wallet, &At, f.now).unwrap();
            } else {
                m.fixed_progress_pending(&f.wallet, f.now).unwrap();
            }
            drain_storage(m).unwrap();
            completed = m
                .ledger
                .fixed_payment(&f.txid)
                .unwrap()
                .is_some_and(|payment| payment.completion.is_some());
            if completed {
                break;
            }
            let act = m.ledger.fixed_act_lookup(id).unwrap();
            stages.push(format!(
                "ready={:?} result={} released={} projected={} pending={} complete={completed}",
                m.tally_test_approval_ready().map(|v| v.0),
                act.as_ref().is_some_and(|a| a.result.is_some()),
                act.as_ref().is_some_and(|a| a.released.is_some()),
                m.ledger.fixed_delivery_projected(id).unwrap(),
                m.storage_pending()
            ));
        }
        let act = m.ledger.fixed_act_lookup(id).unwrap();
        assert!(completed, "musig={musig}; full_driver={full_driver}; saved={}, public_approval={}; stages={stages:#?}",
            act.as_ref().is_some_and(|a| a.tally.as_ref().is_some_and(|t| t.complete())),
            act.as_ref().is_some_and(|a| a.result.is_some()));
        assert!(
            capture.entries().is_empty(),
            "public completion must not sign again"
        );
    }
}

// Reach the original worker boundary without draining the vector in one turn.
fn start_public_save(
    member: &mut Member,
    checked: &crate::motion::signing_context::Checked,
    groups: &[u32],
    id: [u8; 32],
    now: u64,
) {
    let count = member
        .ledger
        .fixed_act(id)
        .unwrap()
        .tally
        .unwrap()
        .components
        .len();
    let checks = crate::motion::signing_context::approval_verification_observer::Capture::start();
    for ordinal in 0..count {
        let before = checks.count();
        assert!(member
            .tally_approval(checked, groups, now)
            .unwrap()
            .is_none());
        assert_eq!(checks.count() - before, 1);
        assert_eq!(
            member.tally_test_public_approval_pending(),
            ordinal + 1 == count
        );
    }
}

#[test]
fn tally_public_approval_member_held_write_yields_and_recovers_without_custody() {
    let (mut f, checked, id, groups) = saved();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let sent = f.history.lock().unwrap().events.clone();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let m = &mut f.members[1];
    m.tally_test_next_public_approval_lane(lane);
    start_public_save(m, &checked, &groups, id, f.now);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    for _ in 0..10 {
        assert!(!m.poll_tally_storage_completion().unwrap());
        assert!(
            m.drive_once_until(
                &f.wallet,
                &At,
                f.now,
                crate::elapsed::Deadline::expired()
            )
            .unwrap()
            .cooperative_yield
        );
    }
    release.send(()).unwrap();
    assert_adoption_ready_without_io(m, &f.layouts[1]);
    drain_storage(m).unwrap();
    verified(m, &checked, id);
    assert!(m
        .tally_approval(&checked, &groups, f.now)
        .unwrap()
        .is_some());
    assert!(!m.tally_test_signing_pending());
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_public_approval_member_retirement_finishes_file_and_record_without_publication() {
    let (mut f, checked, id, groups) = saved();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let sent = f.history.lock().unwrap().events.clone();
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    f.members[1].tally_test_next_public_approval_lane(lane);
    start_public_save(&mut f.members[1], &checked, &groups, id, f.now);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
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
    assert!(
        !retired.has_public_result(),
        "all public components were already durable"
    );
    let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    let act = reopened.fixed_act(id).unwrap();
    checked
        .verify_approval(
            crate::motion::sign_protocol::Approval::decode(
                &reopened.fixed_read(act.result.as_ref().unwrap()).unwrap(),
            )
            .unwrap(),
            1,
        )
        .unwrap();
    assert_eq!(f.history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_public_approval_member_pool_pressure_keeps_complete_public_vector_unmodified() {
    let (mut f, checked, id, groups) = saved();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let before = f.members[1].ledger.fixed_act(id).unwrap();
    let mut lanes = Vec::new();
    let until = Instant::now() + Duration::from_secs(2);
    while lanes.len() < 4 {
        match journal_worker::Reservation::new() {
            Ok(lane) => lanes.push(lane),
            Err(LedgerError::Capacity) => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("worker admission: {e:?}"),
        }
    }
    for _ in 0..5 {
        assert!(f.members[1]
            .tally_approval(&checked, &groups, f.now)
            .unwrap()
            .is_none());
        assert!(!f.members[1].tally_test_public_approval_pending());
        assert_eq!(f.members[1].ledger.fixed_act(id).unwrap(), before);
    }
    drop(lanes);
    let until = Instant::now() + Duration::from_secs(2);
    while !f.members[1].tally_test_public_approval_pending() {
        assert!(f.members[1]
            .tally_approval(&checked, &groups, f.now)
            .unwrap()
            .is_none());
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    drain_storage(&mut f.members[1]).unwrap();
    verified(&f.members[1], &checked, id);
    assert!(!f.members[1].tally_test_signing_pending());
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_saved_approval_checks_one_partial_per_turn_and_reuses_publication_proof() {
    for musig in [false, true] {
        let members_count = if musig { 3 } else { 5 };
        let (members, layouts, wallet, mut psbt) =
            setup_profile_with_relays(3, members_count, musig, vec!["ws://127.0.0.1:1/".into()]);
        // Distinct outpoints using the same derivation are valid for either
        // scheme; each input still consumes its own nonce component.
        let mut second = wallet.0.clone();
        second.outpoint.vout += 1;
        let mut input = psbt.unsigned_tx.input[0].clone();
        input.previous_output = second.outpoint;
        psbt.unsigned_tx.input.push(input);
        psbt.inputs.push(psbt.inputs[0].clone());
        psbt.unsigned_tx.output[0].value += second.txout.value;
        let wallet = CrashWallet(vec![wallet.0, second]);
        let ready = ready_storage_completion_fixture_from(approval_fixture_from_setup_with_supply(
            (members, layouts, wallet, psbt),
            None,
            6,
        ));
        let (mut f, checked, id, groups) = saved_from_ready(ready);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        m.set_transport_authority(Authority::adopted());
        m.ledger.musig2_chain_checked(f.txid, true);
        let review = m.review_motion(&f.wallet, &f.txid).unwrap();
        // Finish the original consent/dependency stages before inspecting the
        // Saved vector. A later commit must genuinely reach publication.
        drain_public_approval(m, &review, &checked, &groups, f.now).unwrap();
        let original = m.ledger.fixed_act(id).unwrap();
        let count = original.tally.as_ref().unwrap().components.len();
        assert_eq!(count, if musig { 2 } else { 6 });
        m.clear_tally_chain();
        let checks =
            crate::motion::signing_context::approval_verification_observer::Capture::start();
        let history = f.history.lock().unwrap().events.clone();
        let mut completed = false;
        for _ in 0..count + 8 {
            let before = checks.count();
            let result = m.tally_approval(&checked, &groups, f.now).unwrap();
            assert!(
                checks.count() - before <= 1,
                "one saved approval turn checked the whole vector: before={before}, after={}",
                checks.count()
            );
            assert!(capture.entries().is_empty());
            if result.is_some() {
                completed = true;
                break;
            }
            drain_storage(m).unwrap();
        }
        assert!(completed, "saved public vector did not finish");
        assert_eq!(
            checks.count(),
            count,
            "saved-file adoption rechecked the public vector"
        );
        assert_eq!(m.ledger.fixed_act(id).unwrap().tally, original.tally);
        // Publication consumes the same public proof but rechecks its current
        // protected bytes and all ordinary release/authority conditions.
        m.ledger.musig2_chain_checked(f.txid, true);
        let before = checks.count();
        let receipt = m
            .fixed_commit_approval(&f.wallet, &review, &checked, f.now)
            .unwrap();
        assert!(receipt.event_id.is_some());
        assert_eq!(
            checks.count(),
            before,
            "publication repeated the already checked vector"
        );
        assert_eq!(m.ledger.fixed_act(id).unwrap().tally, original.tally);
        assert!(capture.entries().is_empty());
        assert_eq!(f.history.lock().unwrap().events, history);
        eprintln!("Saved approval bounded: musig={musig} components={count} partial_checks={} private_entries=0", checks.count());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

struct PublicPair {
    f: ApprovalFixture<CrashWallet>,
    checked: [crate::motion::signing_context::Checked; 2],
    ids: [[u8; 32]; 2],
    groups: [Vec<u32>; 2],
}

fn two_saved_payments(musig: bool) -> PublicPair {
    let (members, layouts, wallet, mut first) = setup_profile_with_relays(
        3,
        if musig { 3 } else { 5 },
        musig,
        vec!["ws://127.0.0.1:1/".into()],
    );
    let mut coins = vec![wallet.0.clone()];
    for offset in 1..4 {
        let mut coin = wallet.0.clone();
        coin.outpoint.vout += offset;
        coins.push(coin);
    }
    let mut input = first.unsigned_tx.input[0].clone();
    input.previous_output = coins[1].outpoint;
    first.unsigned_tx.input.push(input);
    first.inputs.push(first.inputs[0].clone());
    first.unsigned_tx.output[0].value += coins[1].txout.value;
    let mut second = first.clone();
    for (input, coin) in second.unsigned_tx.input.iter_mut().zip(&coins[2..]) {
        input.previous_output = coin.outpoint;
    }
    let f = approval_fixture_from_setup_with_supply(
        (members, layouts, CrashWallet(coins), first),
        None,
        12,
    );
    let (mut f, a, aid, ag) =
        saved_from_ready_with_custody(ready_storage_completion_fixture_from(f));
    let a_txid = f.txid;
    // Keep A's complete public vector pending while B receives its one original
    // approval. Its nonce reservation is already witnessed before any signing.
    f.members[1].ledger.musig2_chain_checked(a_txid, false);
    let review = f.members[0]
        .review_payment_at(
            &f.wallet,
            &second.serialize(),
            "second pending public vector",
            f.now,
        )
        .unwrap();
    let b_txid = review.txid();
    assert_ne!(a_txid, b_txid);
    approve_ready_draft(
        &mut f.members[0],
        &f.wallet,
        &f.history,
        &review,
        &mut f.now,
    );
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[0],
            &f.wallet,
            &f.history,
            Some(b_txid),
            f.now,
        );
        if proposer_delivered(&f.members[0], &b_txid) {
            break;
        }
    }
    assert!(proposer_delivered(&f.members[0], &b_txid));
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(b_txid),
            f.now,
        );
        if f.members[1].ledger.motion(&b_txid).unwrap().is_some() {
            break;
        }
    }
    assert!(f.members[1].ledger.motion(&b_txid).unwrap().is_some());
    assert!(f.members[1].ledger.fixed_act(aid).unwrap().result.is_none());
    f.txid = b_txid;
    let (mut f, b, bid, bg) =
        saved_from_ready_with_custody(ready_storage_completion_fixture_from(f));
    let m = &mut f.members[1];
    let aa = m.ledger.fixed_act(aid).unwrap();
    let ba = m.ledger.fixed_act(bid).unwrap();
    assert!(aa.result.is_none() && ba.result.is_none());
    for (window, bits) in aa.native_claims().unwrap() {
        for (other_window, other_bits) in ba.native_claims().unwrap() {
            if window == other_window {
                assert_eq!(bits & other_bits, 0);
            }
        }
    }
    m.frost_share = None;
    m.clear_tally_chain();
    m.set_transport_authority(Authority::default());
    m.ledger.musig2_chain_checked(a_txid, true);
    m.ledger.musig2_chain_checked(b_txid, true);
    PublicPair {
        f,
        checked: [a, b],
        ids: [aid, bid],
        groups: [ag, bg],
    }
}

#[test]
fn tally_public_approval_two_pending_vectors_keep_progress_and_release_stale_slot() {
    for musig in [false, true] {
        let PublicPair {
            mut f,
            checked,
            ids,
            groups,
        } = two_saved_payments(musig);
        let original = ids.map(|id| f.members[1].ledger.fixed_act(id).unwrap());
        let counts = original
            .each_ref()
            .map(|act| act.tally.as_ref().unwrap().components.len());
        assert!(counts.iter().all(|count| *count >= 2));
        let history = f.history.lock().unwrap().events.clone();
        let private = crate::motion::signing_context::private_entry_observer::Capture::start();
        let checks =
            crate::motion::signing_context::approval_verification_observer::Capture::start();
        let m = &mut f.members[1];
        assert!(m
            .tally_approval(&checked[0], &groups[0], f.now)
            .unwrap()
            .is_none());
        assert_eq!(checks.count(), 1);
        assert!(m
            .tally_approval(&checked[1], &groups[1], f.now)
            .unwrap()
            .is_none());
        assert_eq!(
            checks.count(),
            1,
            "second complete vector replaced a live prefix"
        );
        m.ledger
            .musig2_chain_checked(Txid::from_byte_array(original[0].txid), false);
        assert!(m
            .tally_approval(&checked[1], &groups[1], f.now)
            .unwrap()
            .is_none());
        assert_eq!(
            checks.count(),
            2,
            "an ineligible original held the public slot"
        );
        m.ledger
            .musig2_chain_checked(Txid::from_byte_array(original[0].txid), true);
        // B keeps its prefix across alternating calls. Its complete proof is
        // explicitly consumed before A can restart; no prefix becomes private.
        for selected in [1, 0] {
            let mut ready = false;
            for _ in 0..counts[selected] + 4 {
                if selected == 1 {
                    let before = checks.count();
                    assert!(m
                        .tally_approval(&checked[0], &groups[0], f.now)
                        .unwrap()
                        .is_none());
                    assert_eq!(checks.count(), before);
                }
                let before = checks.count();
                let value = m
                    .tally_approval(&checked[selected], &groups[selected], f.now)
                    .unwrap();
                assert!(checks.count() - before <= 1);
                if value.is_some() {
                    ready = true;
                    break;
                }
                drain_storage(m).unwrap();
            }
            assert!(ready, "selected={selected} musig={musig}");
            drop(m.tally_take_approval_proof(ids[selected]).unwrap());
            assert_eq!(
                m.ledger.fixed_act(ids[selected]).unwrap().tally,
                original[selected].tally
            );
        }
        assert_eq!(
            checks.count(),
            counts.iter().sum::<usize>() + 1,
            "only A's deliberately discarded first partial may be checked twice"
        );
        assert!(private.entries().is_empty());
        assert_eq!(f.history.lock().unwrap().events, history);
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}
