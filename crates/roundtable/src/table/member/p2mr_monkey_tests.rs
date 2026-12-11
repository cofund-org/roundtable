//! Monkey test: a 2-of-3 Post-quantum table under random sequences of proposals over shared
//! coins, deliveries (in order, reversed, partial, repeated), approvals (repeated, and with
//! checkpoint relays failing so seats fall back to stateless signing), declines, broadcasts,
//! mining, settlement and held retries. After every step it checks what must always hold:
//!
//! - no seat ever signs two messages at one stateful SHRINCS position (one-time keys);
//! - an approval repeated returns the very same signatures;
//! - a seat that declined a proposal cannot approve it;
//! - no seat lists a signer that never approved;
//! - at most one spender of a coin ever confirms;
//! - once a spender confirms, every other proposal on its coins closes as conflicted (or
//!   was already declined) on every seat that holds it, and none of them can be approved.
//!
//! Seeds and length: `P2MR_MONKEY_SEEDS` (default 2) and `P2MR_MONKEY_STEPS` (default 220).
use super::*;
use crate::table::seams::{BroadcastRejectReason, InputChainObservation, InputChainState};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

/// A deterministic generator: splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// A chain with a mempool: a broadcast that spends a coin something else already spends is
/// refused, and mining confirms one mempool transaction.
#[derive(Default)]
struct Mempool {
    mempool: Mutex<Map<Txid, Transaction>>,
    confirmed: Mutex<Map<Txid, Transaction>>,
}

impl Mempool {
    /// The transaction other than `txid` spending `outpoint`, and whether it confirmed.
    fn spender(&self, outpoint: &OutPoint, txid: &Txid) -> Option<(Txid, bool)> {
        let spends = |tx: &Transaction| tx.input.iter().any(|i| i.previous_output == *outpoint);
        for (id, tx) in self.confirmed.lock().unwrap().iter() {
            if id != txid && spends(tx) {
                return Some((*id, true));
            }
        }
        for (id, tx) in self.mempool.lock().unwrap().iter() {
            if id != txid && spends(tx) {
                return Some((*id, false));
            }
        }
        None
    }

    /// Confirm one mempool transaction, if any.
    fn mine(&self, pick: usize) -> Option<Transaction> {
        let mut mempool = self.mempool.lock().unwrap();
        let id = *mempool.keys().nth(pick % mempool.len().max(1))?;
        let tx = mempool.remove(&id)?;
        self.confirmed.lock().unwrap().insert(id, tx.clone());
        Some(tx)
    }
}

impl ChainView for Mempool {
    fn observe(&self, txid: &Txid) -> ChainSnapshot {
        ChainSnapshot {
            tip_height: 200,
            confirmations: u32::from(self.confirmed.lock().unwrap().contains_key(txid)),
            spender: None,
            spender_confirmations: None,
            is_fresh: true,
        }
    }
    fn observe_inputs(&self, txid: &Txid, outpoints: &[OutPoint]) -> ChainSnapshot {
        let mut observed = self.observe(txid);
        let spenders: Vec<(Txid, bool)> = outpoints
            .iter()
            .filter_map(|o| self.spender(o, txid))
            .collect();
        // A confirmed spender is the stronger fact.
        if let Some((id, confirmed)) = spenders
            .iter()
            .find(|(_, confirmed)| *confirmed)
            .or(spenders.first())
        {
            observed.spender = Some(*id);
            observed.spender_confirmations = Some(u32::from(*confirmed));
        }
        observed
    }
    fn input_observations(
        &self,
        txid: &Txid,
        outpoints: &[OutPoint],
    ) -> Vec<InputChainObservation> {
        outpoints
            .iter()
            .map(|outpoint| InputChainObservation {
                outpoint: *outpoint,
                state: match self.spender(outpoint, txid) {
                    Some((id, confirmed)) => InputChainState::Spent {
                        txid: id,
                        confirmations: u32::from(confirmed),
                        block: None,
                    },
                    None => InputChainState::Unspent,
                },
            })
            .collect()
    }
    fn inputs_actionable(&self, outpoints: &[OutPoint]) -> bool {
        outpoints
            .iter()
            .all(|o| self.spender(o, &Txid::all_zeros()).is_none())
    }
    fn inputs_submittable(&self, txid: &Txid, outpoints: &[OutPoint]) -> bool {
        outpoints.iter().all(|o| self.spender(o, txid).is_none())
    }
    fn broadcast(&self, transaction: &Transaction) -> BroadcastOutcome {
        let txid = transaction.compute_txid();
        if self.confirmed.lock().unwrap().contains_key(&txid)
            || self.mempool.lock().unwrap().contains_key(&txid)
        {
            return BroadcastOutcome::Accepted;
        }
        if transaction
            .input
            .iter()
            .any(|i| self.spender(&i.previous_output, &txid).is_some())
        {
            return BroadcastOutcome::Rejected(BroadcastRejectReason::InputsUnavailable);
        }
        self.mempool
            .lock()
            .unwrap()
            .insert(txid, transaction.clone());
        BroadcastOutcome::Accepted
    }
    fn minimum_fee_rate_sat_per_kvb(&self) -> u64 {
        1_000
    }
    fn transaction(&self, txid: &Txid) -> Option<Transaction> {
        self.mempool
            .lock()
            .unwrap()
            .get(txid)
            .or(self.confirmed.lock().unwrap().get(txid))
            .cloned()
    }
}

/// A payment by `proposer` of `coins` (indices into the table's coins): `amount` to a P2MR
/// recipient, the rest less a 10,000 sat fee to the proposer's change.
fn payment(table: &Table, proposer: u8, coins: &[usize], amount: u64) -> P2mrPaymentRequest {
    let p2mr = table.seats[0].p2mr_table().unwrap();
    let chosen: Vec<(OutPoint, TxOut)> = coins
        .iter()
        .map(|i| {
            let (o, t) = table.coins.0.iter().nth(*i).unwrap();
            (*o, t.clone())
        })
        .collect();
    let total: u64 = chosen.iter().map(|(_, t)| t.value.to_sat()).sum();
    P2mrPaymentRequest {
        transaction: Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(200).unwrap(),
            input: chosen
                .iter()
                .map(|(o, _)| TxIn {
                    previous_output: *o,
                    sequence: Sequence(0xffff_fffd),
                    ..TxIn::default()
                })
                .collect(),
            output: vec![
                TxOut {
                    value: Amount::from_sat(amount),
                    script_pubkey: p2mr.address(receive(2, 7)).unwrap().script_pubkey(),
                },
                TxOut {
                    value: Amount::from_sat(total - amount - 10_000),
                    script_pubkey: p2mr.address(change(proposer, 0)).unwrap().script_pubkey(),
                },
            ],
        },
        inputs: vec![receive(0, 0); chosen.len()],
        change: vec![(1, change(proposer, 0))],
    }
}

/// Every wrap `from` holds for `txid`, to every other seat (in reverse order sometimes).
fn spread(table: &mut Table, rng: &mut Rng, from: usize, txid: &Txid) {
    let Ok(wraps) = table.seats[from].p2mr_wraps(txid) else {
        return;
    };
    let mut events: Vec<Vec<u8>> = wraps.into_iter().map(|(_, e)| e).collect();
    if rng.chance(30) {
        events.reverse();
    }
    for to in 0..3 {
        if to != from && !events.is_empty() {
            deliver(table, from, to, &events);
        }
    }
}

/// What the test knows of each proposal and seat, to check against.
#[derive(Default)]
struct Ledger {
    /// Every proposal made, with its inputs.
    proposals: Map<Txid, Vec<OutPoint>>,
    /// Seat -> stateful position -> (proposal, input, signature).
    positions: Map<usize, Map<u64, (Txid, usize, Vec<u8>)>>,
    /// (seat, proposal) -> the signatures its approval returned.
    approved: Map<(usize, Txid), Vec<Vec<u8>>>,
    /// (seat, proposal) declined on that seat.
    declined: Set<(usize, Txid)>,
    /// Counts, to see the run did something.
    stats: Map<&'static str, usize>,
}

impl Ledger {
    fn count(&mut self, what: &'static str) {
        *self.stats.entry(what).or_default() += 1;
    }
}

fn run(seed: u64, steps: usize) {
    let _marker = marker();
    let mut rng = Rng(seed);
    let mut table = formed(5);
    let chain = Mempool::default();
    let relays: Vec<Arc<MemoryRelays>> = (0..3).map(|_| Arc::new(MemoryRelays::new(2))).collect();
    for (seat, relay) in relays.iter().enumerate() {
        table.seats[seat].set_p2mr_checkpoint_relays(Some(relay.clone()));
    }
    let mut ledger = Ledger::default();
    let mut minted = 0u8;

    for step in 0..steps {
        table.at += 1 + rng.below(90) as u64;
        let at = table.at;
        let action = rng.below(100);
        let coins = table.coins.0.len();
        let known: Vec<Txid> = ledger.proposals.keys().copied().collect();
        let pick = |rng: &mut Rng| known.get(rng.below(known.len().max(1))).copied();
        match action {
            // Propose: one or two coins, sometimes the very request made before.
            0..=17 => {
                let proposer = rng.below(3);
                let first = rng.below(coins);
                let mut chosen = vec![first];
                if rng.chance(30) {
                    let second = rng.below(coins);
                    if second != first {
                        chosen.push(second);
                    }
                }
                chosen.sort_unstable();
                let amount = 1_000 * (1 + rng.below(40) as u64);
                let paid = payment(&table, proposer as u8, &chosen, amount);
                let repeats = if rng.chance(15) { 2 } else { 1 };
                for _ in 0..repeats {
                    let result = {
                        let Table { seats, coins, .. } = &mut table;
                        seats[proposer].p2mr_propose(coins, &chain, &paid, "", at)
                    };
                    match result {
                        Ok(txid) => {
                            assert_eq!(
                                txid,
                                paid.transaction.compute_txid(),
                                "seed {seed} step {step}"
                            );
                            let inputs = paid
                                .transaction
                                .input
                                .iter()
                                .map(|i| i.previous_output)
                                .collect();
                            ledger.proposals.insert(txid, inputs);
                            ledger.count("proposed");
                            if rng.chance(70) {
                                spread(&mut table, &mut rng, proposer, &txid);
                            }
                        }
                        Err(_) => ledger.count("propose refused"),
                    }
                }
            }
            // Deliver one seat's wraps for a proposal to another seat, in some order.
            18..=44 => {
                let Some(txid) = pick(&mut rng) else { continue };
                let from = rng.below(3);
                let to = (from + 1 + rng.below(2)) % 3;
                let Ok(wraps) = table.seats[from].p2mr_wraps(&txid) else {
                    continue;
                };
                let mut events: Vec<Vec<u8>> = wraps.into_iter().map(|(_, e)| e).collect();
                if events.is_empty() {
                    continue;
                }
                match rng.below(4) {
                    0 => events.reverse(),
                    1 => {
                        let keep = 1 + rng.below(events.len());
                        events.truncate(keep);
                    }
                    2 => {
                        let again = events.clone();
                        events.extend(again);
                    }
                    _ => {}
                }
                deliver(&mut table, from, to, &events);
                ledger.count("delivered");
            }
            // Approve, sometimes with checkpoint relays down.
            45..=64 => {
                let Some(txid) = pick(&mut rng) else { continue };
                let seat = rng.below(3);
                if rng.chance(15) {
                    relays[seat].set_down(rng.below(2), rng.chance(50));
                }
                let result = {
                    let Table { seats, coins, .. } = &mut table;
                    seats[seat].p2mr_approve(coins, &chain, &txid, at)
                };
                let approval = match result {
                    Ok(approval) => approval,
                    Err(error) => {
                        ledger.count("approve refused");
                        // Refused only for a reason: not held or not open here, declined here, or
                        // a coin spent (in the mempool or the chain).
                        let open_here = table.seats[seat]
                            .p2mr_proposal_statuses(&chain, at)
                            .unwrap()
                            .iter()
                            .any(|s| s.txid == txid && s.state == ProposalState::Open);
                        let inputs = &ledger.proposals[&txid];
                        let coin_free = inputs.iter().all(|o| chain.spender(o, &txid).is_none())
                            && chain.transaction(&txid).is_none();
                        assert!(
                            !(open_here && coin_free && !ledger.declined.contains(&(seat, txid))),
                            "seed {seed} step {step}: seat {seat} refused to approve open {txid} \
                             with free coins: {error:?}"
                        );
                        continue;
                    }
                };
                assert!(
                    !ledger.declined.contains(&(seat, txid)),
                    "seed {seed} step {step}: seat {seat} approved {txid} it declined"
                );
                if approval.pending {
                    ledger.count("approve pending");
                    continue;
                }
                if let Some(before) = ledger.approved.get(&(seat, txid)) {
                    assert_eq!(
                        before, &approval.signatures,
                        "seed {seed} step {step}: seat {seat} re-signed {txid} differently"
                    );
                }
                for (input, position) in approval.positions.iter().enumerate() {
                    let Some(position) = position else {
                        ledger.count("stateless signature");
                        continue;
                    };
                    let signature = approval.signatures[input].clone();
                    let used = ledger.positions.entry(seat).or_default();
                    match used.get(position) {
                        Some((other, other_input, other_signature)) => assert!(
                            *other == txid
                                && *other_input == input
                                && *other_signature == signature,
                            "seed {seed} step {step}: seat {seat} reused stateful position \
                             {position} for {txid}:{input} (first {other}:{other_input})"
                        ),
                        None => {
                            used.insert(*position, (txid, input, signature));
                            ledger.count("stateful signature");
                        }
                    }
                }
                ledger.approved.insert((seat, txid), approval.signatures);
                if rng.chance(70) {
                    spread(&mut table, &mut rng, seat, &txid);
                }
            }
            // Decline.
            65..=71 => {
                let Some(txid) = pick(&mut rng) else { continue };
                let seat = rng.below(3);
                if table.seats[seat].p2mr_decline(&txid, at).is_ok() {
                    ledger.declined.insert((seat, txid));
                    ledger.count("declined");
                }
            }
            // Finalize and broadcast.
            72..=81 => {
                let seat = rng.below(3);
                let ready: Vec<Txid> = known
                    .iter()
                    .copied()
                    .filter(|txid| {
                        let Table { seats, coins, .. } = &mut table;
                        matches!(seats[seat].p2mr_finalize(coins, txid), Ok(Some(_)))
                    })
                    .collect();
                let txid = if !ready.is_empty() && rng.chance(80) {
                    ready[rng.below(ready.len())]
                } else {
                    let Some(txid) = pick(&mut rng) else { continue };
                    txid
                };
                let Table { seats, coins, .. } = &mut table;
                match seats[seat].p2mr_broadcast(coins, &chain, &txid) {
                    Ok(sent) if sent.sent == crate::motion::broadcast::Sent::Accepted => {
                        ledger.count("broadcast accepted")
                    }
                    Ok(_) => ledger.count("broadcast not accepted"),
                    Err(_) => ledger.count("broadcast refused"),
                }
            }
            // Mine one mempool transaction, then every seat settles against the chain.
            82..=89 => {
                if let Some(mined) = chain.mine(rng.below(8)) {
                    ledger.count("mined");
                    // The table is paid again: a fresh coin at its receive address.
                    let script = table.coins.0.values().next().unwrap().script_pubkey.clone();
                    minted = minted.wrapping_add(1);
                    table.coins.0.insert(
                        OutPoint::new(Txid::from_byte_array([minted; 32]), 7),
                        TxOut {
                            value: Amount::from_sat(100_000),
                            script_pubkey: script,
                        },
                    );
                    let _ = mined;
                }
                for seat in 0..3 {
                    let _ = table.seats[seat].p2mr_proposal_statuses(&chain, at);
                }
            }
            // Retry held proposals, or read statuses.
            _ => {
                let seat = rng.below(3);
                let Table { seats, coins, .. } = &mut table;
                let _ = seats[seat].p2mr_retry_held(coins, at);
                let _ = seats[seat].p2mr_proposal_statuses(&chain, at);
            }
        }
        check(&mut table, &chain, &mut ledger, seed, step);
    }
    eprintln!("seed {seed}: {:?}", ledger.stats);
    for needed in [
        "stateful signature",
        "broadcast accepted",
        "mined",
        "seen settled",
    ] {
        assert!(
            ledger.stats.get(needed).copied().unwrap_or(0) > 0,
            "seed {seed}: no {needed}"
        );
    }
}

/// What must hold after every step.
fn check(table: &mut Table, chain: &Mempool, ledger: &mut Ledger, seed: u64, step: usize) {
    // At most one confirmed spender per coin.
    let confirmed = chain.confirmed.lock().unwrap().clone();
    let mut spent: Map<OutPoint, Txid> = Map::new();
    for (txid, tx) in &confirmed {
        for input in &tx.input {
            if let Some(other) = spent.insert(input.previous_output, *txid) {
                panic!(
                    "seed {seed} step {step}: {} spent by {other} and {txid}",
                    input.previous_output
                );
            }
        }
    }
    let at = table.at;
    for seat in 0..3 {
        let statuses = table.seats[seat].p2mr_proposal_statuses(chain, at).unwrap();
        // The coins a new payment avoids are exactly those of this seat's open and held
        // proposals, and each proposal's coins are the ones it was made with.
        let held: Vec<Txid> = table.seats[seat]
            .p2mr_held_proposals()
            .unwrap()
            .into_iter()
            .map(|(txid, ..)| txid)
            .collect();
        let expected: Set<OutPoint> = statuses
            .iter()
            .filter(|status| status.state == ProposalState::Open)
            .map(|status| status.txid)
            .chain(held)
            .flat_map(|txid| ledger.proposals[&txid].clone())
            .collect();
        assert_eq!(
            table.seats[seat].p2mr_reserved_outpoints().unwrap(),
            expected,
            "seed {seed} step {step}: seat {seat} reserves the wrong coins"
        );
        for status in &statuses {
            assert_eq!(
                table.seats[seat]
                    .p2mr_proposal_inputs(&status.txid)
                    .unwrap(),
                ledger.proposals[&status.txid],
                "seed {seed} step {step}: seat {seat}: inputs of {}",
                status.txid
            );
        }
        for status in &statuses {
            // Every listed signer approved (this seat's own signatures included).
            for signer in &status.signers {
                assert!(
                    ledger.approved.contains_key(&(usize::from(*signer), status.txid)),
                    "seed {seed} step {step}: seat {seat} lists {signer} as a signer of {} it never approved",
                    status.txid
                );
            }
            if confirmed.contains_key(&status.txid) {
                ledger.count("seen settled");
                assert_eq!(
                    status.state,
                    ProposalState::Settled,
                    "seed {seed} step {step}: seat {seat}: confirmed {} not settled",
                    status.txid
                );
                continue;
            }
            let Some(inputs) = ledger.proposals.get(&status.txid) else {
                continue;
            };
            let lost = inputs.iter().any(|o| spent.contains_key(o));
            if lost {
                if status.state == ProposalState::Conflicted {
                    ledger.count("seen conflicted");
                }
                assert!(
                    matches!(
                        status.state,
                        ProposalState::Conflicted | ProposalState::Declined
                    ),
                    "seed {seed} step {step}: seat {seat}: {} lost a coin but is {:?}",
                    status.txid,
                    status.state
                );
            }
        }
    }
    // A proposal whose coin another confirmed transaction spent is never signed again.
    for (txid, inputs) in &ledger.proposals {
        if confirmed.contains_key(txid) || !inputs.iter().any(|o| spent.contains_key(o)) {
            continue;
        }
        for seat in 0..3 {
            if ledger.approved.contains_key(&(seat, *txid)) {
                continue;
            }
            let Table { seats, coins, .. } = &mut *table;
            assert!(
                seats[seat].p2mr_approve(coins, chain, txid, at).is_err(),
                "seed {seed} step {step}: seat {seat} signed {txid} after its coin was spent"
            );
        }
    }
}

#[test]
fn proposals_over_shared_coins_in_random_orders_keep_every_safety_invariant() {
    let seeds: u64 = std::env::var("P2MR_MONKEY_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let first: u64 = std::env::var("P2MR_MONKEY_FIRST")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let steps: usize = std::env::var("P2MR_MONKEY_STEPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(220);
    for seed in first..first + seeds {
        run(seed, steps);
    }
}
