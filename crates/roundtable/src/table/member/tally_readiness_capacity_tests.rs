//! Nonempty shortage and competing drafts through real Member/relay/storage gates.
use super::*;
use crate::motion::sign_protocol::{Manifest, ManifestOffer};
use crate::table::member::TallyProposalReadiness as R;

pub(super) fn two_inputs(wallet: Wallet, psbt: Psbt) -> (CrashWallet, Psbt) {
    let mut second = wallet.0.clone();
    second.outpoint.vout += 1;
    let mut tx = psbt.unsigned_tx;
    let mut input = tx.input[0].clone();
    input.previous_output = second.outpoint;
    tx.input.push(input);
    tx.output[0].value = Amount::from_sat(198_000);
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(wallet.0.txout.clone());
    psbt.inputs[1].witness_utxo = Some(second.txout.clone());
    (CrashWallet(vec![wallet.0, second]), psbt)
}

fn candidates(member: &Member) -> Vec<(u8, crate::motion::tally_nonce::Offer, u32)> {
    let state = member.tally.as_ref().unwrap();
    member
        .ledger
        .tally_peer_candidates(
            &state.policy,
            &member.stream,
            0,
            state.view.as_ref().unwrap(),
        )
        .unwrap()
}

fn supply(
    members: &mut [Member],
    wallet: &impl WalletView,
    history: &Arc<Mutex<History>>,
    now: &mut u64,
) {
    attach(members, history);
    for _ in 0..100 {
        *now += 1;
        for member in &mut *members {
            tick(member, wallet, history, None, *now);
        }
        if candidates(&members[0])
            .iter()
            .map(|c| c.0)
            .collect::<BTreeSet<_>>()
            .len()
            == members.len() - 1
        {
            return;
        }
    }
    panic!("real supply never became available");
}

// The authenticated owner declares cumulative unavailable bits. This fixture
// models prior usage without pretending those burns are payment signatures.
// Do not drive this owner again: an ordinary refill would remove the shortage.
fn leave_slots(owner: &mut Member, history: &Arc<Mutex<History>>, now: &mut u64, slots: u32) {
    let policy = owner.ledger.tally_policy().unwrap().unwrap();
    let runtime = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    *now += 2;
    let mut cp = runtime
        .next_checkpoint(
            &owner.ledger,
            &policy,
            owner.identity.my_slot,
            &[],
            *now as u32,
            &mut OsEntropy,
        )
        .unwrap();
    let supply = owner.ledger.tally_supply().unwrap();
    let mut remaining = slots;
    for window in &mut cp.windows {
        if supply.windows[&window.header]
            .decoded()
            .unwrap()
            .header
            .proposer
            != 0
        {
            continue;
        }
        let full = crate::motion::tally_checkpoint::full_mask(window.count).unwrap();
        let mut keep = 0;
        for bit in 0..window.count {
            if remaining > 0 && window.unavailable & (1 << bit) == 0 {
                keep |= 1 << bit;
                remaining -= 1;
            }
        }
        window.unavailable |= full & !keep;
    }
    assert_eq!(remaining, 0);
    let event = crate::envelope::tally::build_original(
        &owner.stream,
        &policy,
        owner.identity.my_slot,
        &owner.seal,
        &owner.publisher,
        &cp,
        &mut OsEntropy,
    )
    .unwrap();
    let original = crate::envelope::tally::open_original(
        &event.event,
        &owner.stream,
        &policy,
        owner.identity.my_slot,
        owner.publisher.public(),
        crate::socket::event::Window {
            table_created: owner.identity.table_created,
            backdate_margin: 0,
            now: *now,
        },
    )
    .unwrap();
    owner.ledger.prepare_tally_checkpoint(&original).unwrap();
    owner
        .ledger
        .record_tally_confirmation(
            (
                policy.id().unwrap(),
                policy.roster[owner.identity.my_slot as usize].0,
            ),
            original.id(),
        )
        .unwrap();
    let encoded: Value = serde_json::from_slice(&event.event).unwrap();
    history
        .lock()
        .unwrap()
        .events
        .insert(encoded["id"].as_str().unwrap().into(), encoded);
}

fn wait_state(
    member: &mut Member,
    wallet: &impl WalletView,
    history: &Arc<Mutex<History>>,
    review: &ReviewedPayment,
    now: &mut u64,
    expected: R,
) {
    for _ in 0..100 {
        if member
            .tally_proposal_readiness(wallet, &review.txid())
            .unwrap()
            == Some(expected)
        {
            return;
        }
        *now += 1;
        tick(member, wallet, history, Some(review.txid()), *now);
    }
    panic!(
        "expected {expected:?}, got {:?}",
        member.tally_proposal_readiness(wallet, &review.txid())
    );
}

fn plan(member: &mut Member, wallet: &impl WalletView, review: &ReviewedPayment) -> Manifest {
    let stored = member.ledger.motion(&review.txid()).unwrap().unwrap();
    let context = member.fixed_context(wallet, &stored.psbt, 0).unwrap();
    Manifest::decode(
        &member
            .tally_select_proposer_plan(&context, &stored)
            .unwrap()
            .encode()
            .unwrap(),
    )
    .unwrap()
}

fn no_consent(member: &Member, review: &ReviewedPayment) {
    assert!(member
        .ledger
        .exact_authorization(&review.txid())
        .unwrap()
        .is_none());
    assert!(member
        .ledger
        .fixed_payment(&review.txid())
        .unwrap()
        .is_none());
    assert!(member
        .ledger
        .fixed_proposer_for_payment(&review.txid(), 0)
        .unwrap()
        .is_none());
}

fn cleanup(members: Vec<Member>, layouts: Vec<StoreLayout>) {
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_readiness_capacity_two_inputs_one_free_slot_refuses_consent_both_schemes() {
    for musig in [false, true] {
        let (mut members, layouts, wallet, psbt) = if musig {
            setup_mode(true)
        } else {
            setup_quorum(2, 2)
        };
        let (wallet, psbt) = two_inputs(wallet, psbt);
        let history = Arc::new(Mutex::new(History::default()));
        let mut now = NOW;
        supply(&mut members, &wallet, &history, &mut now);
        leave_slots(&mut members[1], &history, &mut now, 1);
        let m = &mut members[0];
        let review = m
            .review_payment_at(
                &wallet,
                &psbt.serialize(),
                "two inputs need two nonces",
                now,
            )
            .unwrap();
        // Review enriches Taproot metadata using resolved wallet facts. Preserve
        // that accepted PSBT, while asserting its unsigned payment is unchanged.
        let reviewed_psbt = m.ledger.motion(&review.txid()).unwrap().unwrap().psbt;
        assert_eq!(
            Psbt::deserialize(&reviewed_psbt).unwrap().unsigned_tx,
            psbt.unsigned_tx
        );
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        wait_state(
            m,
            &wallet,
            &history,
            &review,
            &mut now,
            R::InsufficientSupply,
        );
        assert_eq!(
            candidates(m).iter().map(|c| c.2.count_ones()).sum::<u32>(),
            1
        );
        assert_eq!(
            m.tally_approval_preflight(&wallet, &review),
            Err(SpendError::SigningDataNotReady(R::InsufficientSupply))
        );
        assert_eq!(
            m.commit_approval(&wallet, &Chain, &review, now),
            Err(SpendError::SigningDataNotReady(R::InsufficientSupply))
        );
        no_consent(m, &review);
        assert!(capture.entries().is_empty());
        restart(m, &layouts[0], "two-input-shortage");
        no_consent(m, &review);
        assert_eq!(
            m.ledger.motion(&review.txid()).unwrap().unwrap().psbt,
            reviewed_psbt
        );
        cleanup(members, layouts);
    }
}

#[test]
fn tally_readiness_capacity_frost_uses_sufficient_group_despite_peer_shortage() {
    let (mut members, layouts, wallet, psbt) = setup_quorum(2, 3);
    let (wallet, psbt) = two_inputs(wallet, psbt);
    let history = Arc::new(Mutex::new(History::default()));
    let mut now = NOW;
    supply(&mut members, &wallet, &history, &mut now);
    leave_slots(&mut members[1], &history, &mut now, 1);
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "healthy alternative", now)
        .unwrap();
    let txid = review.txid();
    wait_state(
        &mut members[0],
        &wallet,
        &history,
        &review,
        &mut now,
        R::Ready,
    );
    assert_eq!(
        candidates(&members[0])
            .iter()
            .filter(|c| c.0 == 1)
            .map(|c| c.2.count_ones())
            .sum::<u32>(),
        1
    );
    let selected = plan(&mut members[0], &wallet, &review);
    assert_eq!(selected.groups.len(), 1);
    assert_eq!(selected.groups[0].mask, 0b101);
    assert_eq!(selected.groups[0].inputs.len(), 2);
    assert!(selected
        .offers
        .iter()
        .all(|o| matches!(o, ManifestOffer::Tally(o) if o.header.owner == 2)));
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    members[0]
        .commit_approval(&wallet, &Chain, &review, now)
        .unwrap();
    drain_storage(&mut members[0]).unwrap();
    for _ in 0..120 {
        now += 1;
        tick(&mut members[0], &wallet, &history, Some(txid), now);
        if proposer_delivered(&members[0], &txid) {
            break;
        }
    }
    assert!(proposer_delivered(&members[0], &txid));
    let bound = members[0]
        .ledger
        .fixed_proposer_for_payment(&txid, 0)
        .unwrap()
        .unwrap();
    assert_eq!(
        members[0].ledger.fixed_read(&bound.plan).unwrap(),
        selected.encode().unwrap()
    );
    // The proposer leaves; the sufficient cosigner uses the original group.
    for _ in 0..80 {
        now += 1;
        tick(&mut members[2], &wallet, &history, Some(txid), now);
        if members[2].ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    let review = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &review, now)
        .unwrap();
    for _ in 0..120 {
        now += 1;
        tick(&mut members[2], &wallet, &history, Some(txid), now);
        if members[2]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .is_some_and(|p| p.completion.is_some())
        {
            break;
        }
    }
    assert!(members[2]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    let entries = capture.entries();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries.iter().collect::<BTreeSet<_>>().len(), 4);
    assert!(entries.iter().all(|e| e.0 == 0 || e.0 == 2));
    assert!(members[1]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    cleanup(members, layouts);
}

#[test]
fn tally_readiness_capacity_competing_drafts_keep_one_assignment_after_reopen_both_schemes() {
    for musig in [false, true] {
        let (mut members, layouts, wallet, psbt) = if musig {
            setup_mode(true)
        } else {
            setup_quorum(2, 2)
        };
        let (mut wallet, first) = two_inputs(wallet, psbt);
        let mut second = first.clone();
        for (input, coin) in second.unsigned_tx.input.iter_mut().zip(wallet.0.clone()) {
            let mut extra = coin;
            extra.outpoint.vout += 2;
            input.previous_output = extra.outpoint;
            wallet.0.push(extra);
        }
        assert_ne!(
            first.unsigned_tx.compute_txid(),
            second.unsigned_tx.compute_txid()
        );
        let history = Arc::new(Mutex::new(History::default()));
        let mut now = NOW;
        supply(&mut members, &wallet, &history, &mut now);
        leave_slots(&mut members[1], &history, &mut now, 2);
        let m = &mut members[0];
        let a = m
            .review_payment_at(&wallet, &first.serialize(), "draft A", now)
            .unwrap();
        wait_state(m, &wallet, &history, &a, &mut now, R::Ready);
        let a_plan = plan(m, &wallet, &a);
        let b = m
            .review_payment_at(&wallet, &second.serialize(), "draft B", now)
            .unwrap();
        wait_state(m, &wallet, &history, &b, &mut now, R::Ready);
        let b_plan = plan(m, &wallet, &b);
        assert_eq!(a_plan.groups, b_plan.groups);
        assert_eq!(a_plan.offers, b_plan.offers);
        no_consent(m, &a);
        no_consent(m, &b);
        m.commit_approval(&wallet, &Chain, &b, now).unwrap();
        drain_storage(m).unwrap();
        let held = m
            .ledger
            .fixed_proposer_for_payment(&b.txid(), 0)
            .unwrap()
            .unwrap();
        assert_eq!(
            m.ledger.fixed_read(&held.plan).unwrap(),
            b_plan.encode().unwrap()
        );
        let assigned = m
            .ledger
            .fixed_test_journal()
            .fixed_acts
            .proposers
            .assigned
            .clone();
        assert_eq!(
            assigned.values().map(|mask| mask.count_ones()).sum::<u32>(),
            2
        );
        assert!(candidates(m).is_empty());
        wait_state(m, &wallet, &history, &a, &mut now, R::InsufficientSupply);
        assert_eq!(
            m.commit_approval(&wallet, &Chain, &a, now),
            Err(SpendError::SigningDataNotReady(R::InsufficientSupply))
        );
        no_consent(m, &a);
        assert_eq!(
            m.ledger.fixed_read(&held.plan).unwrap(),
            b_plan.encode().unwrap()
        );
        restart(m, &layouts[0], "competing-slot-drafts");
        assert_eq!(
            m.ledger.fixed_test_journal().fixed_acts.proposers.assigned,
            assigned
        );
        no_consent(m, &a);
        assert!(m.ledger.exact_authorization(&b.txid()).unwrap().is_some());
        cleanup(members, layouts);
    }
}

#[path = "tally_maximum_capacity_tests.rs"]
mod maximum_budget_tests;

#[path = "tally_optional_supply_tests.rs"]
mod optional_supply_tests;

#[path = "tally_optional_refresh_tests.rs"]
mod optional_refresh_tests;
