//! The Post-quantum wallet model: tracking with the gap limit and candidate scripts, coin
//! selection and the fee floor, proposal building, the recovery file and watch-only export,
//! and the custody's stepped key generation.
#[path = "../src/wallet/signers/p2mr.rs"]
mod p2mr_custody;
#[path = "../src/wallet/p2mr_payment.rs"]
mod p2mr_payment;
#[path = "../src/wallet/p2mr_tracking.rs"]
mod p2mr_tracking;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use p2mr_payment::{Coin, Context, PaymentError, Recipient, SendRequest};
use p2mr_tracking::{ChainSource, HistoryEntry, P2mrTracker, P2mrWalletStore, TrackingError, GAP};
use rand::rngs::StdRng;
use rand::SeedableRng;
use roundtable::table::seams::WalletView;
use roundtable::wallet_signer::p2mr::P2mrCustody;
use roundtable_core::negotiation::{KeyBinding, P2MR_RULES_VERSION};
use roundtable_core::spend_verification::script::p2mr::{P2mrInput, P2mrTable};
use roundtable_p2mr::{
    weight, AccountKey, AddressSecret, Coordinates, DeviceId, DeviceRecord, Keychain, LaneStarts,
    StaticKey,
};

const SETUP: [u8; 32] = [9; 32];
const WALLET: [u8; 32] = [4; 32];

/// A key of the right shape: `0x01`, then 48 bytes; an identity key's last 16 are zero.
fn key(seed: u8, identity: bool) -> [u8; 49] {
    let mut out = [0u8; 49];
    out[0] = 0x01;
    for (i, byte) in out[1..].iter_mut().enumerate() {
        *byte = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_add(1) | 1;
    }
    if identity {
        out[33..].fill(0);
    }
    out
}

fn bindings(n: u8) -> Vec<KeyBinding> {
    (0..n)
        .map(|seat| KeyBinding::P2mr {
            rules_version: P2MR_RULES_VERSION,
            device: [seat + 1; 20],
            static_key: key(10 + seat, false),
            identity_key: key(50 + seat, true),
        })
        .collect()
}

fn secret() -> AddressSecret {
    AddressSecret::derive(&SETUP, &[7; 32])
}

/// A 2-of-3 table, and a device record of seat 1 starting its new key at receive position 5
/// of lane 0 and change position 3 of lane 1.
fn record() -> DeviceRecord {
    let mut starts = vec![LaneStarts::default(); 3];
    starts[0].receive = 5;
    starts[1].change = 3;
    DeviceRecord {
        setup_id: SETUP,
        seat: 1,
        epoch: 1,
        device: DeviceId([200; 20]),
        static_key: roundtable_p2mr::P2mrKey::from_slice(&key(99, false)).unwrap(),
        starts,
    }
}

fn table(records: &[DeviceRecord]) -> P2mrTable {
    P2mrTable::new(SETUP, 2, &bindings(3), secret(), records).unwrap()
}

fn tracker(records: &[DeviceRecord]) -> P2mrTracker {
    P2mrTracker::new(
        table(records),
        records.iter().map(|r| r.starts.clone()).collect(),
        P2mrWalletStore::in_memory(WALLET).unwrap(),
    )
    .unwrap()
}

fn at(keychain: Keychain, lane: u8, position: u32) -> Coordinates {
    Coordinates {
        keychain,
        lane,
        position,
    }
}

/// A fake Electrum: confirmed and mempool transactions, histories by script.
#[derive(Default)]
struct Chain {
    tip: u32,
    txs: BTreeMap<Txid, (Transaction, i32)>,
    status_calls: usize,
    history_calls: usize,
    histories_read: usize,
}

impl Chain {
    /// A transaction paying `value` to each script, spending `spends`, at `height` (0 mempool).
    fn pay(&mut self, outputs: &[(&ScriptBuf, u64)], spends: &[OutPoint], height: i32) -> Txid {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(self.txs.len() as u32).unwrap(),
            input: if spends.is_empty() {
                vec![TxIn {
                    previous_output: OutPoint::new(
                        Txid::from_byte_array([self.txs.len() as u8 + 1; 32]),
                        0,
                    ),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }]
            } else {
                spends
                    .iter()
                    .map(|outpoint| TxIn {
                        previous_output: *outpoint,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::MAX,
                        witness: Witness::new(),
                    })
                    .collect()
            },
            output: outputs
                .iter()
                .map(|(script, value)| TxOut {
                    value: Amount::from_sat(*value),
                    script_pubkey: (*script).clone(),
                })
                .collect(),
        };
        let txid = tx.compute_txid();
        self.txs.insert(txid, (tx, height));
        txid
    }

    fn history(&self, script: &ScriptBuf) -> Vec<HistoryEntry> {
        let mut out: Vec<HistoryEntry> = self
            .txs
            .iter()
            .filter(|(_, (tx, _))| {
                tx.output.iter().any(|o| o.script_pubkey == *script)
                    || tx.input.iter().any(|i| {
                        self.txs
                            .get(&i.previous_output.txid)
                            .is_some_and(|(prev, _)| {
                                prev.output
                                    .get(i.previous_output.vout as usize)
                                    .is_some_and(|o| o.script_pubkey == *script)
                            })
                    })
            })
            .map(|(txid, (_, height))| HistoryEntry {
                txid: *txid,
                height: *height,
            })
            .collect();
        out.sort_by_key(|e| (e.height <= 0, e.height, e.txid));
        out
    }
}

impl ChainSource for Chain {
    fn tip(&mut self) -> Result<u32, TrackingError> {
        Ok(self.tip)
    }
    fn statuses(&mut self, scripts: &[ScriptBuf]) -> Result<Vec<Option<String>>, TrackingError> {
        self.status_calls += 1;
        Ok(scripts
            .iter()
            .map(|s| p2mr_tracking::electrum_status(&self.history(s)))
            .collect())
    }
    fn histories(
        &mut self,
        scripts: &[ScriptBuf],
    ) -> Result<Vec<Vec<HistoryEntry>>, TrackingError> {
        self.history_calls += 1;
        self.histories_read += scripts.len();
        Ok(scripts.iter().map(|s| self.history(s)).collect())
    }
    fn transaction(&mut self, txid: &Txid) -> Result<Transaction, TrackingError> {
        self.txs
            .get(txid)
            .map(|(tx, _)| tx.clone())
            .ok_or(TrackingError::Source("unknown".into()))
    }
}

fn script(table: &P2mrTable, at: Coordinates) -> ScriptBuf {
    table.address(at).unwrap().script_pubkey()
}

#[test]
fn a_fresh_table_watches_twenty_positions_per_lane_and_keychain() {
    let tracker = tracker(&[]);
    for keychain in [Keychain::Receive, Keychain::Change] {
        for lane in 0..3 {
            assert_eq!(tracker.windows(keychain, lane).unwrap(), vec![(0, GAP)]);
        }
    }
    // One candidate per position without device records.
    assert_eq!(tracker.watch_list().unwrap().len(), 2 * 3 * GAP as usize);
    assert_eq!(tracker.receive_coordinates(), at(Keychain::Receive, 0, 0));
}

#[test]
fn usage_near_the_gap_widens_the_watch_until_twenty_unused_follow() {
    let mut tracker = tracker(&[]);
    let t = tracker.table().clone();
    let mut chain = Chain {
        tip: 100,
        ..Chain::default()
    };
    // Position 19 is the last watched; 35 is found only once 19 widened the window.
    chain.pay(
        &[(&script(&t, at(Keychain::Receive, 2, 19)), 10_000)],
        &[],
        90,
    );
    chain.pay(
        &[(&script(&t, at(Keychain::Receive, 2, 35)), 20_000)],
        &[],
        91,
    );
    chain.pay(
        &[(&script(&t, at(Keychain::Receive, 2, 60)), 40_000)],
        &[],
        92,
    );
    let report = tracker.sync(&mut chain).unwrap();
    assert_eq!(
        report.used,
        vec![at(Keychain::Receive, 2, 19), at(Keychain::Receive, 2, 35)]
    );
    // Position 60 lies beyond 35 + 20: never seen, as with BIP32 wallets.
    assert_eq!(
        tracker.windows(Keychain::Receive, 2).unwrap(),
        vec![(0, 36 + GAP)]
    );
    assert_eq!(tracker.balance().unwrap().confirmed_sat, 30_000);
    assert_eq!(report.fetched, 2);

    // A second sync with nothing new reads no history again.
    let before = chain.histories_read;
    let again = tracker.sync(&mut chain).unwrap();
    assert_eq!(again.changed, 0);
    assert_eq!(chain.histories_read, before);
    assert_eq!(again.used, report.used);
}

#[test]
fn both_candidate_scripts_are_watched_from_a_record_start_and_history_wins() {
    let record = record();
    let mut tracker = tracker(&[record.clone()]);
    let t = tracker.table().clone();
    // Lane 0's receive keychain: positions from 5 have two candidates (seat 1's old and new
    // key); the window from the start merges with the first one.
    assert_eq!(
        tracker.windows(Keychain::Receive, 0).unwrap(),
        vec![(0, 5 + GAP)]
    );
    let candidates = t.candidates(at(Keychain::Receive, 0, 6)).unwrap();
    assert_eq!(candidates.len(), 2);
    assert_eq!(t.candidates(at(Keychain::Receive, 0, 4)).unwrap().len(), 1);
    let watched = tracker.watch_list().unwrap();
    let in_lane0 = watched
        .iter()
        .filter(|(c, _)| c.keychain == Keychain::Receive && c.lane == 0)
        .count();
    assert_eq!(in_lane0, 5 + 2 * GAP as usize);

    // The table's receive address moved to the record's start, with the new key.
    assert_eq!(tracker.receive_coordinates(), at(Keychain::Receive, 0, 5));
    let new_script = tracker.receive_address().unwrap().script_pubkey();
    assert_eq!(new_script, candidates_at(&t, 5)[0]);

    // A late payment to position 6 under the old key is found, and position 6 keeps that
    // script from then on.
    let old_script = candidates[1].script_pubkey();
    let mut chain = Chain {
        tip: 50,
        ..Chain::default()
    };
    let txid = chain.pay(&[(&old_script, 5_000)], &[], 40);
    let report = tracker.sync(&mut chain).unwrap();
    assert_eq!(report.used, vec![at(Keychain::Receive, 0, 6)]);
    assert_eq!(
        tracker
            .table()
            .address(at(Keychain::Receive, 0, 6))
            .unwrap()
            .script_pubkey(),
        old_script
    );
    let utxos = tracker.utxos().unwrap();
    assert_eq!(utxos.len(), 1);
    assert_eq!(utxos[0].outpoint, OutPoint::new(txid, 0));
    assert_eq!(utxos[0].confirmations(50), 11);

    // The pin survives a reopen of the same store. The database refuses symbolic links in
    // its path, as the engine's other wallet databases do.
    let mut path = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    path.push(format!(
        "roundtable-p2mr-{}-{}.sqlite3",
        std::process::id(),
        rand::random::<u64>()
    ));
    {
        let mut on_disk = P2mrTracker::new(
            table(&[record.clone()]),
            vec![record.starts.clone()],
            P2mrWalletStore::open(&path, WALLET).unwrap(),
        )
        .unwrap();
        on_disk.sync(&mut chain).unwrap();
    }
    let reopened = P2mrTracker::new(
        table(&[record.clone()]),
        vec![record.starts.clone()],
        P2mrWalletStore::open(&path, WALLET).unwrap(),
    )
    .unwrap();
    assert_eq!(
        reopened
            .table()
            .address(at(Keychain::Receive, 0, 6))
            .unwrap()
            .script_pubkey(),
        old_script
    );
    assert_eq!(reopened.balance().unwrap().confirmed_sat, 5_000);
    // Another table's wallet id is refused.
    assert!(matches!(
        P2mrWalletStore::open(&path, [5; 32]),
        Err(TrackingError::Store(_))
    ));
    let _ = std::fs::remove_file(&path);
}

fn candidates_at(t: &P2mrTable, position: u32) -> Vec<ScriptBuf> {
    t.candidates(at(Keychain::Receive, 0, position))
        .unwrap()
        .iter()
        .map(|c| c.script_pubkey())
        .collect()
}

#[test]
fn balance_history_confirmations_and_spends() {
    let mut tracker = tracker(&[]);
    let t = tracker.table().clone();
    let receive = script(&t, at(Keychain::Receive, 0, 0));
    let change = script(&t, at(Keychain::Change, 1, 0));
    let outside = ScriptBuf::from_bytes(vec![
        0x00, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    ]);
    let mut chain = Chain {
        tip: 200,
        ..Chain::default()
    };
    let funding = chain.pay(&[(&receive, 100_000)], &[], 190);
    let second = chain.pay(&[(&receive, 7_000)], &[], 0);
    let spend = chain.pay(
        &[(&outside, 60_000), (&change, 39_000)],
        &[OutPoint::new(funding, 0)],
        0,
    );
    tracker.sync(&mut chain).unwrap();
    let balance = tracker.balance().unwrap();
    // The funding coin is spent in the mempool; its change and the second receipt pend.
    assert_eq!(balance.confirmed_sat, 0);
    assert_eq!(balance.pending_sat, 46_000);
    assert_eq!(balance.total_sat, 46_000);
    let history = tracker.history().unwrap();
    assert_eq!(history.len(), 3);
    let spent = history.iter().find(|h| h.txid == spend).unwrap();
    assert_eq!(spent.sent_sat, 100_000);
    assert_eq!(spent.received_sat, 39_000);
    assert_eq!(spent.fee_sat, Some(1_000));
    assert_eq!(spent.confirmations, 0);
    let first = history.iter().find(|h| h.txid == funding).unwrap();
    assert_eq!(first.confirmations, 11);
    assert!(history.iter().any(|h| h.txid == second));
    // The coordinator resolves only confirmed coins.
    assert!(tracker.resolve(&OutPoint::new(funding, 0)).is_some());
    assert!(tracker.resolve(&OutPoint::new(second, 0)).is_none());

    // The spend confirms: its change is confirmed too.
    chain.txs.get_mut(&spend).unwrap().1 = 201;
    chain.tip = 201;
    tracker.sync(&mut chain).unwrap();
    assert_eq!(tracker.balance().unwrap().confirmed_sat, 39_000);
    // The change position is in use: the next change goes beyond it, and beyond reserved ones.
    assert_eq!(tracker.next_change(1).unwrap(), at(Keychain::Change, 1, 1));
    tracker
        .reserve_change(at(Keychain::Change, 1, 4), &spend)
        .unwrap();
    assert_eq!(tracker.next_change(1).unwrap(), at(Keychain::Change, 1, 5));
    assert_eq!(tracker.next_change(2).unwrap(), at(Keychain::Change, 2, 0));
    assert!(tracker.next_change(3).is_err());
}

fn coin(t: &P2mrTable, n: u8, value: u64, confirmations: u32) -> Coin {
    let at = at(Keychain::Receive, 0, u32::from(n));
    Coin {
        outpoint: OutPoint::new(Txid::from_byte_array([n; 32]), 0),
        txout: TxOut {
            value: Amount::from_sat(value),
            script_pubkey: script(t, at),
        },
        at,
        confirmations,
    }
}

fn payee(amount_sat: u64) -> Recipient {
    Recipient {
        script: ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0x42; 20]].concat()),
        amount_sat,
    }
}

fn context(minimum: u64) -> Context {
    Context {
        threshold: 2,
        members: 3,
        minimum_fee_rate_sat_per_kvb: minimum,
        height: 321,
    }
}

/// Every member's review of the built proposal, at the same minimum fee rate.
fn review(t: &P2mrTable, coins: &[Coin], built: &p2mr_payment::BuiltPayment, minimum: u64) {
    let inputs: Vec<P2mrInput> = built
        .transaction
        .input
        .iter()
        .zip(&built.inputs)
        .map(|(txin, at)| {
            let coin = coins
                .iter()
                .find(|c| c.outpoint == txin.previous_output)
                .unwrap();
            P2mrInput {
                outpoint: coin.outpoint,
                txout: coin.txout.clone(),
                at: *at,
            }
        })
        .collect();
    let reviewed = t
        .review_payment(
            &built.transaction,
            &inputs,
            1,
            &built.change,
            &[0, 1, 2, 3, 4, 5],
            minimum,
        )
        .unwrap();
    assert_eq!(reviewed.fee_sat(), built.fee_sat);
    assert!(built.fee_sat >= reviewed.fee_floor_sat());
}

#[test]
fn a_payment_with_change_meets_the_floor_and_passes_review() {
    let t = table(&[]);
    let coins = vec![
        coin(&t, 1, 50_000, 3),
        coin(&t, 2, 400_000, 1),
        coin(&t, 3, 900_000, 0),
    ];
    let change_at = at(Keychain::Change, 1, 0);
    let change_script = script(&t, change_at);
    let request = SendRequest {
        recipients: vec![payee(150_000)],
        fee_rate_sat_per_kvb: 2_000,
    };
    let built = p2mr_payment::build(
        context(1_000),
        &coins,
        &request,
        change_at,
        &change_script,
        &mut StdRng::seed_from_u64(1),
    )
    .unwrap();
    let tx = &built.transaction;
    assert_eq!(tx.version, Version::TWO);
    assert_eq!(tx.lock_time, LockTime::from_height(321).unwrap());
    assert!(tx
        .input
        .iter()
        .all(|i| i.sequence == p2mr_payment::SEQUENCE));
    // The unconfirmed 900,000 sat coin is never chosen.
    assert!(tx
        .input
        .iter()
        .all(|i| i.previous_output != coins[2].outpoint));
    assert_eq!(tx.output.len(), 2);
    assert_eq!(built.change.len(), 1);
    let (index, at_change) = built.change[0];
    assert_eq!(at_change, change_at);
    assert_eq!(tx.output[index].script_pubkey, change_script);
    // The fee is the larger of the requested rate on the expected size and the floor.
    let floor = weight::fee_floor(1_000, built.worst_case_weight_wu);
    assert_eq!(built.fee_floor_sat, floor);
    assert!(built.fee_sat >= floor && built.fee_sat <= floor + floor / 50 + 1);
    assert!(built.fee_sat >= 2 * weight::vsize(built.expected_weight_wu));
    let spent: u64 = tx
        .input
        .iter()
        .map(|i| {
            coins
                .iter()
                .find(|c| c.outpoint == i.previous_output)
                .unwrap()
                .txout
                .value
                .to_sat()
        })
        .sum();
    let paid: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    assert_eq!(spent - paid, built.fee_sat);
    review(&t, &coins, &built, 1_000);
}

#[test]
fn a_high_requested_rate_sets_the_fee_and_outputs_are_shuffled() {
    let t = table(&[]);
    let coins = vec![coin(&t, 1, 2_000_000, 6)];
    let change_at = at(Keychain::Change, 1, 7);
    let change_script = script(&t, change_at);
    let request = SendRequest {
        recipients: vec![payee(100_000), payee(200_000)],
        fee_rate_sat_per_kvb: 50_000,
    };
    let mut positions = std::collections::BTreeSet::new();
    for seed in 0..16 {
        let built = p2mr_payment::build(
            context(1_000),
            &coins,
            &request,
            change_at,
            &change_script,
            &mut StdRng::seed_from_u64(seed),
        )
        .unwrap();
        assert_eq!(
            built.fee_sat,
            (50_000 * weight::vsize(built.expected_weight_wu)).div_ceil(1000)
        );
        positions.insert(built.change[0].0);
        review(&t, &coins, &built, 1_000);
    }
    assert!(
        positions.len() > 1,
        "the change output is not always in one place"
    );
}

#[test]
fn branch_and_bound_finds_a_spend_without_change() {
    let t = table(&[]);
    let change_at = at(Keychain::Change, 1, 0);
    let change_script = script(&t, change_at);
    // A coin worth exactly the payment and its fee at the floor, and a decoy.
    let probe = p2mr_payment::build(
        context(1_000),
        &[coin(&t, 1, 10_000_000, 1)],
        &SendRequest {
            recipients: vec![payee(500_000)],
            fee_rate_sat_per_kvb: 1_000,
        },
        change_at,
        &change_script,
        &mut StdRng::seed_from_u64(0),
    )
    .unwrap();
    let one_output_fee = probe.fee_sat;
    let exact = 500_000 + one_output_fee + 100;
    let coins = vec![coin(&t, 1, 10_000_000, 1), coin(&t, 2, exact, 1)];
    let built = p2mr_payment::build(
        context(1_000),
        &coins,
        &SendRequest {
            recipients: vec![payee(500_000)],
            fee_rate_sat_per_kvb: 1_000,
        },
        change_at,
        &change_script,
        &mut StdRng::seed_from_u64(0),
    )
    .unwrap();
    assert_eq!(built.transaction.input.len(), 1);
    assert_eq!(
        built.transaction.input[0].previous_output,
        coins[1].outpoint
    );
    assert!(built.change.is_empty());
    assert_eq!(built.transaction.output.len(), 1);
    review(&t, &coins, &built, 1_000);
}

#[test]
fn refusals_insufficient_funds_dust_uneconomic_coins_and_input_limits() {
    let t = table(&[]);
    let change_at = at(Keychain::Change, 1, 0);
    let change_script = script(&t, change_at);
    let build = |coins: &[Coin], amount: u64, minimum: u64| {
        p2mr_payment::build(
            context(minimum),
            coins,
            &SendRequest {
                recipients: vec![payee(amount)],
                fee_rate_sat_per_kvb: 1_000,
            },
            change_at,
            &change_script,
            &mut StdRng::seed_from_u64(3),
        )
    };
    assert!(matches!(
        build(&[coin(&t, 1, 100_000, 1)], 99_000, 1_000),
        Err(PaymentError::InsufficientFunds { .. })
    ));
    assert_eq!(
        build(&[coin(&t, 1, 100_000, 1)], 100, 1_000),
        Err(PaymentError::Dust { recipient: 0 })
    );
    // A coin worth less than its worst-case cost at the live minimum is left out.
    let small = coin(&t, 1, 2_000, 1);
    assert!(matches!(
        build(&[small], 400, 1_000),
        Err(PaymentError::InsufficientFunds {
            available_sat: 0,
            ..
        })
    ));
    // Thirty inputs at most for a 2-of-3 table: thirty-one small coins cannot pay.
    let many: Vec<Coin> = (1..=31).map(|n| coin(&t, n, 10_000, 1)).collect();
    assert!(matches!(
        build(&many, 290_000, 1_000),
        Err(PaymentError::InsufficientFunds { .. })
    ));
    let built = build(&many, 100_000, 1_000).unwrap();
    assert!(built.transaction.input.len() <= weight::max_inputs(2, 3));
    review(&t, &many, &built, 1_000);
}

#[test]
fn the_live_minimum_is_the_larger_of_relay_and_mempool_minimums() {
    assert_eq!(p2mr_payment::live_minimum_fee_rate(&[]), 1_000);
    assert_eq!(
        p2mr_payment::live_minimum_fee_rate(&[Some(0.00001), Some(0.00002), None]),
        2_000
    );
    assert_eq!(
        p2mr_payment::live_minimum_fee_rate(&[Some(0.000001), Some(f64::NAN), Some(-1.0)]),
        100
    );
    // At a higher live minimum the floor rises with it.
    let t = table(&[]);
    let coins = vec![coin(&t, 1, 5_000_000, 1)];
    let change_at = at(Keychain::Change, 1, 0);
    let built = p2mr_payment::build(
        context(5_000),
        &coins,
        &SendRequest {
            recipients: vec![payee(100_000)],
            fee_rate_sat_per_kvb: 1_000,
        },
        change_at,
        &script(&t, change_at),
        &mut StdRng::seed_from_u64(9),
    )
    .unwrap();
    assert!(built.fee_sat >= weight::fee_floor(5_000, built.worst_case_weight_wu));
    review(&t, &coins, &built, 5_000);
    assert!(p2mr_payment::change_floor(2, 3, 1_000) > weight::DUST_THRESHOLD_SAT);
}

#[test]
fn recovery_file_and_watch_only_export_round_trip() {
    let agreement = vec![0xA5; 900];
    let records = vec![vec![1; 5_900], vec![2; 5_900]];
    let file = p2mr_tracking::encode_recovery_file(
        roundtable_p2mr::NETWORK_REGTEST,
        agreement.clone(),
        records.clone(),
    )
    .unwrap();
    assert!(roundtable::app::files::is_p2mr_recovery(&file));
    assert!(roundtable::app::files::table_prefix(&file));
    let decoded =
        p2mr_tracking::decode_recovery_file(&file, Some(roundtable_p2mr::NETWORK_REGTEST)).unwrap();
    assert_eq!(decoded.agreement, agreement);
    assert_eq!(decoded.records, records);
    // Another network, a truncated file and an unknown network code are refused.
    assert_eq!(
        p2mr_tracking::decode_recovery_file(&file, Some(roundtable_p2mr::NETWORK_SHRINCSNET)),
        Err(TrackingError::File)
    );
    assert!(p2mr_tracking::decode_recovery_file(&file[..file.len() - 1], None).is_err());
    assert!(p2mr_tracking::encode_recovery_file(2, agreement.clone(), vec![]).is_err());

    // The type's own 1 MiB limit: well past the 128 KiB of other imports, and no further.
    let large: Vec<Vec<u8>> = (0..40).map(|i| vec![i as u8; 5_900]).collect();
    let file = p2mr_tracking::encode_recovery_file(
        roundtable_p2mr::NETWORK_SHRINCSNET,
        agreement.clone(),
        large,
    )
    .unwrap();
    assert!(file.len() > roundtable::app::files::MAX_ATTACHMENT_BYTES);
    assert!(roundtable::app::files::content_len_for(&file, file.len() as u64).is_ok());
    assert!(roundtable::app::files::content_len_for(b"RTBLRCV1", file.len() as u64).is_err());
    let too_large: Vec<Vec<u8>> = (0..180).map(|i| vec![i as u8; 5_900]).collect();
    assert!(p2mr_tracking::encode_recovery_file(
        roundtable_p2mr::NETWORK_SHRINCSNET,
        agreement.clone(),
        too_large
    )
    .is_err());

    let secret = secret();
    let watch = p2mr_tracking::encode_watch_only(
        roundtable_p2mr::NETWORK_REGTEST,
        agreement.clone(),
        records.clone(),
        &secret,
    )
    .unwrap();
    assert!(roundtable::app::files::is_p2mr_watch_only(&watch));
    // A watch-only export is not a table backup.
    assert!(!roundtable::app::files::table_prefix(&watch));
    let (file, opened) = p2mr_tracking::decode_watch_only(&watch, None).unwrap();
    assert_eq!(opened, secret);
    assert_eq!(file.agreement, agreement);
    assert_eq!(file.records, records);
}

/// One real static key, generated once for every test that needs it.
fn account() -> &'static AccountKey {
    static ACCOUNT: OnceLock<AccountKey> = OnceLock::new();
    ACCOUNT.get_or_init(|| AccountKey::from_bytes([11; 32]))
}

#[test]
fn custody_generates_a_static_key_in_steps_and_refuses_until_it_is_ready() {
    use p2mr_custody::{self as custody, P2mrSeedCustody};
    let seat = P2mrSeedCustody::from_account(AccountKey::from_bytes([11; 32]));
    let device = [21; 20];
    // The first ask queues the generation and refuses.
    assert!(seat.keys(SETUP, device).is_err());
    assert_eq!(seat.progress(SETUP, device), Some((0, 1024)));
    assert!(custody::pending());
    // Asking again does not start a second generation.
    assert!(seat.keys(SETUP, device).is_err());
    let mut steps = 0;
    while custody::step(64) {
        steps += 1;
        assert!(seat.keys(SETUP, device).is_err() || !custody::pending());
    }
    assert!(steps >= 15, "generation ran in short steps: {steps}");
    let keys = seat.keys(SETUP, device).unwrap();
    // The key rebuilt from the stored cache is the same key, so the cache is this key's.
    let rebuilt =
        StaticKey::with_stored_cache(account(), &SETUP, &DeviceId(device), &keys.cache).unwrap();
    assert_eq!(rebuilt.key().as_bytes(), &keys.static_key);
    assert_eq!(
        account().identity_key(&SETUP).key().as_bytes(),
        &keys.identity_key
    );
    rebuilt.key().check_static().unwrap();
    roundtable_p2mr::P2mrKey::from_slice(&keys.identity_key)
        .unwrap()
        .check_identity()
        .unwrap();
    // A signature through the custody verifies against the key.
    let sighash = [3; 32];
    let signature = seat
        .sign(
            SETUP,
            device,
            &keys.cache,
            &sighash,
            roundtable_p2mr::SigningPath::Stateless,
        )
        .unwrap();
    assert!(roundtable_p2mr::signing::verify(
        &rebuilt.key(),
        &sighash,
        &signature
    ));
    assert!(!custody::pending());
}

/// What the session adopts after each refresh: the mempool as pending receipts and payments,
/// the transaction rows every wallet's page lists, the coins the coordinator resolves, the
/// chain facts its payment statuses use, and every position in use for its device records.
/// A coin with a mempool spender is neither spendable nor selected.
#[test]
fn a_refresh_projects_the_mempool_as_pending_and_never_offers_a_coin_it_spends() {
    use roundtable::table::seams::ChainView;
    let mut tracker = tracker(&[]);
    let t = tracker.table().clone();
    let receive = script(&t, at(Keychain::Receive, 0, 0));
    let receive_1 = script(&t, at(Keychain::Receive, 0, 1));
    let change = script(&t, at(Keychain::Change, 1, 0));
    let outside = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0x42; 20]].concat());
    let mut chain = Chain {
        tip: 300,
        ..Chain::default()
    };
    let first = chain.pay(&[(&receive, 50_000)], &[], 290);
    let second = chain.pay(&[(&receive_1, 70_000)], &[], 295);
    // A payment from the first coin, in the mempool, and a receipt still in the mempool.
    let spend = chain.pay(
        &[(&outside, 30_000), (&change, 19_000)],
        &[OutPoint::new(first, 0)],
        0,
    );
    let incoming = chain.pay(&[(&receive, 8_000)], &[], 0);
    let report = tracker.sync(&mut chain).unwrap();
    tracker.note_synced(1_000).unwrap();
    assert_eq!(tracker.synced_at().unwrap(), Some(1_000));

    // Every position with history is reported to the coordinator, mempool-only ones too.
    for position in [
        at(Keychain::Receive, 0, 0),
        at(Keychain::Receive, 0, 1),
        at(Keychain::Change, 1, 0),
    ] {
        assert!(report.used.contains(&position), "{position:?}");
    }

    // Balance: the second coin confirmed; the change and the receipt pending.
    let balance = tracker.balance().unwrap();
    assert_eq!(balance.confirmed_sat, 70_000);
    assert_eq!(balance.pending_sat, 27_000);

    // The page's rows: pending first, amounts as balance changes, fees where known.
    let rows = tracker
        .recent_transactions(bitcoin::Network::Regtest, 50)
        .unwrap();
    assert_eq!(rows.len(), 4);
    assert!(!rows[0].confirmed && !rows[1].confirmed);
    assert!(rows[2].confirmed && rows[3].confirmed);
    let row = |txid: Txid| rows.iter().find(|r| r.txid == txid.to_string()).unwrap();
    let paid = row(spend);
    assert_eq!(paid.balance_change_sat, -31_000);
    assert_eq!(paid.fee_sat, Some(1_000));
    assert!(!paid.self_transfer);
    assert_eq!(paid.confirmations, Some(0));
    assert_eq!(
        (paid.timestamp, paid.first_seen),
        (Some(1_000), Some(1_000))
    );
    assert_eq!(
        paid.recipient_address,
        Some(
            bitcoin::Address::from_script(&outside, bitcoin::Network::Regtest)
                .unwrap()
                .to_string()
        )
    );
    let received = row(incoming);
    assert_eq!(received.balance_change_sat, 8_000);
    assert_eq!(
        (received.fee_sat, received.recipient_address.clone()),
        (None, None)
    );
    assert_eq!(row(first).confirmations, Some(11));
    assert_eq!(row(second).balance_change_sat, 70_000);
    assert_eq!(row(second).confirmations, Some(6));

    // The chain as read: a coin with a mempool spender, or one still in the mempool, is not
    // actionable; an unspent confirmed coin is, while the facts are current.
    let facts = tracker.chain_facts(true).unwrap();
    assert!(!facts.inputs_actionable(&[OutPoint::new(first, 0)]));
    assert!(!facts.inputs_actionable(&[OutPoint::new(incoming, 0)]));
    assert!(facts.inputs_actionable(&[OutPoint::new(second, 0)]));
    assert!(!facts
        .clone()
        .aged()
        .inputs_actionable(&[OutPoint::new(second, 0)]));
    let observed = facts.observe_inputs(&Txid::all_zeros(), &[OutPoint::new(first, 0)]);
    assert_eq!(
        (observed.spender, observed.spender_confirmations),
        (Some(spend), Some(0))
    );
    assert!(observed.is_fresh);
    assert_eq!(facts.observe(&second).confirmations, 6);
    assert_eq!(facts.observe(&spend).confirmations, 0);

    // The coordinator's evidence: confirmed outputs, spent or not; never a mempool one.
    let evidence = tracker.evidence().unwrap();
    let mut coins: Vec<OutPoint> = evidence.coins.iter().map(|c| c.outpoint).collect();
    coins.sort();
    let mut expected = vec![OutPoint::new(first, 0), OutPoint::new(second, 0)];
    expected.sort();
    assert_eq!(coins, expected);
    assert!(evidence.scripts.contains(&(
        receive.clone(),
        roundtable_core::spend_verification::script::Keychain::External,
        0
    )));
    assert!(evidence.scripts.contains(&(
        change.clone(),
        roundtable_core::spend_verification::script::Keychain::Internal,
        0
    )));

    // A payment selects only the confirmed coin nothing spends.
    let coins: Vec<Coin> = tracker
        .utxos()
        .unwrap()
        .into_iter()
        .map(|utxo| Coin {
            confirmations: utxo.confirmations(300),
            outpoint: utxo.outpoint,
            txout: utxo.txout,
            at: utxo.at,
        })
        .collect();
    assert!(coins.iter().all(|c| c.outpoint != OutPoint::new(first, 0)));
    let change_at = at(Keychain::Change, 1, 1);
    let built = p2mr_payment::build(
        context(1_000),
        &coins,
        &SendRequest {
            recipients: vec![payee(20_000)],
            fee_rate_sat_per_kvb: 2_000,
        },
        change_at,
        &script(&t, change_at),
        &mut StdRng::seed_from_u64(3),
    )
    .unwrap();
    assert_eq!(
        built
            .transaction
            .input
            .iter()
            .map(|txin| txin.previous_output)
            .collect::<Vec<_>>(),
        vec![OutPoint::new(second, 0)]
    );

    // The payment confirms: its row keeps the time this device first saw it.
    chain.txs.get_mut(&spend).unwrap().1 = 301;
    chain.tip = 301;
    tracker.sync(&mut chain).unwrap();
    tracker.note_synced(2_000).unwrap();
    let rows = tracker
        .recent_transactions(bitcoin::Network::Regtest, 50)
        .unwrap();
    let paid = rows.iter().find(|r| r.txid == spend.to_string()).unwrap();
    assert!(paid.confirmed);
    assert_eq!(paid.confirmations, Some(1));
    assert_eq!(paid.timestamp, Some(1_000));
    let facts = tracker.chain_facts(true).unwrap();
    assert_eq!(
        facts
            .observe_inputs(&Txid::all_zeros(), &[OutPoint::new(first, 0)])
            .spender_confirmations,
        Some(1)
    );
    // At most `limit` rows.
    assert_eq!(
        tracker
            .recent_transactions(bitcoin::Network::Regtest, 2)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_proposal_is_broadcast_once_k_seats_signed_until_the_chain_holds_it() {
    use roundtable::table::member::P2mrProposalStatus;
    use roundtable::table::p2mr_state::ProposalState;
    let mut tracker = tracker(&[]);
    let t = tracker.table().clone();
    let receive = script(&t, at(Keychain::Receive, 0, 0));
    let outside = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0x42; 20]].concat());
    let mut chain = Chain {
        tip: 300,
        ..Chain::default()
    };
    let funding = chain.pay(&[(&receive, 50_000)], &[], 290);
    tracker.sync(&mut chain).unwrap();

    let status = |txid: Txid, signers: Vec<u8>, state: ProposalState| P2mrProposalStatus {
        txid,
        proposer: 0,
        memo: String::new(),
        admitted_at: 1_000,
        state,
        closed_at: None,
        approved: true,
        signing: false,
        signers,
        threshold: 2,
        broadcast: false,
    };
    let complete = Txid::from_byte_array([7; 32]);
    let short = Txid::from_byte_array([8; 32]);
    let declined = Txid::from_byte_array([9; 32]);
    let statuses = vec![
        status(complete, vec![0, 2], ProposalState::Open),
        status(short, vec![1], ProposalState::Open),
        status(declined, vec![0, 1], ProposalState::Declined),
    ];
    let facts = tracker.chain_facts(true).unwrap();
    assert_eq!(
        p2mr_tracking::broadcast_due(&statuses, &facts),
        vec![complete]
    );

    // Once the chain holds the payment (here in the mempool), it is not sent again.
    let sent = chain.pay(&[(&outside, 49_000)], &[OutPoint::new(funding, 0)], 0);
    tracker.sync(&mut chain).unwrap();
    let statuses = vec![status(sent, vec![0, 1], ProposalState::Open)];
    let facts = tracker.chain_facts(true).unwrap();
    assert!(facts.holds(&sent));
    assert!(p2mr_tracking::broadcast_due(&statuses, &facts).is_empty());
}
