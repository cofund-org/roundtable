//! Building a Post-quantum payment proposal from the page's send request
//! (`docs/post-quantum-multisig.md` §3 "Size, fee and limits"; spec §2.4, §7).
//!
//! - **Coins.** Confirmed table coins only. A coin worth less than its own cost to spend is
//!   left out.
//! - **Selection.** Branch-and-bound with the waste metric for a spend without change, under
//!   the input limits; otherwise the largest coins first, with change.
//! - **Fee.** The requested rate on the expected size (every signer stateful, the k smallest
//!   signatures), but never below the floor: the live minimum fee rate on the worst-case size
//!   (every signer stateless), plus 0 to 2% random noise. The live minimum is the larger of the
//!   minimum relay fee (`blockchain.relayfee`) and the mempool minimum (`mempool.get_info`).
//! - **Change** goes to the fresh position in the proposer's change lane the caller gives, and
//!   only if it is worth at least the change floor: the quorum's worst-case cost to spend it at
//!   the live minimum, and never below the node's 330 sat P2MR dust threshold. Smaller change
//!   goes to the fee. Change amounts are not rounded.
//! - **Shape.** `nVersion` 2, `nLockTime` the current height, `nSequence` `0xfffffffd`, and
//!   the outputs in random order.
//!
//! The result is what `Member::p2mr_propose` takes. Every member reviews it again.

use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use rand::seq::SliceRandom;
use rand::Rng;
use roundtable_p2mr::{weight, Coordinates, Keychain};

/// `nSequence` of every input: final for relative locks, signalling replaceability.
pub const SEQUENCE: Sequence = Sequence(0xffff_fffd);
/// The default minimum relay fee, 1 sat/vB, when the server gives none.
pub const DEFAULT_MINIMUM_FEE_RATE_SAT_PER_KVB: u64 = 1_000;
/// The most branch-and-bound steps one selection takes.
const MAX_TRIES: usize = 100_000;
/// The fee floor's random noise: up to 2%, in parts per million.
const MAX_NOISE_PPM: u64 = 20_000;

/// One table coin that may be spent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Coin {
    /// The coin.
    pub outpoint: OutPoint,
    /// Its value and script.
    pub txout: TxOut,
    /// Its address's coordinates.
    pub at: Coordinates,
    /// Its confirmations: 0 in the mempool.
    pub confirmations: u32,
}

/// One payee.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Recipient {
    /// The payee's output script.
    pub script: ScriptBuf,
    /// The amount, in satoshis.
    pub amount_sat: u64,
}

/// The page's send request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SendRequest {
    /// Who is paid.
    pub recipients: Vec<Recipient>,
    /// The fee rate the user chose, in satoshis per 1,000 vbytes, on the expected size.
    pub fee_rate_sat_per_kvb: u64,
}

/// The table's quorum and the chain's state at build time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// k.
    pub threshold: u8,
    /// n.
    pub members: u8,
    /// The live minimum fee rate, in satoshis per 1,000 vbytes.
    pub minimum_fee_rate_sat_per_kvb: u64,
    /// The current chain height: the transaction's `nLockTime`.
    pub height: u32,
}

/// A proposal ready for the coordinator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltPayment {
    /// The unsigned transaction.
    pub transaction: Transaction,
    /// Each input's coordinates, in input order.
    pub inputs: Vec<Coordinates>,
    /// The change output, by index, at its coordinates.
    pub change: Vec<(usize, Coordinates)>,
    /// The absolute fee.
    pub fee_sat: u64,
    /// The floor it meets: the live minimum on the worst-case weight.
    pub fee_floor_sat: u64,
    /// The weight if every signer signs statelessly.
    pub worst_case_weight_wu: u64,
    /// The weight if every signer signs statefully.
    pub expected_weight_wu: u64,
}

/// Why a payment could not be built.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaymentError {
    /// No recipient.
    NoRecipients,
    /// A recipient's amount is below the dust threshold of its script.
    Dust {
        /// The recipient's index in the request.
        recipient: usize,
    },
    /// The fee rate is zero or absurd.
    FeeRate,
    /// The change coordinates are not in a change keychain.
    Change,
    /// The confirmed coins do not cover the payment and its fee within the input limits.
    InsufficientFunds {
        /// Confirmed, economic coins' total.
        available_sat: u64,
        /// The payment and the fee it would need.
        needed_sat: u64,
    },
    /// The payment cannot fit the input and output limits.
    Limits,
    /// An amount overflows.
    Amount,
}

impl std::fmt::Display for PaymentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "P2MR payment: {self:?}")
    }
}

impl std::error::Error for PaymentError {}

/// The live minimum fee rate in satoshis per 1,000 vbytes from Electrum's answers, in BTC per
/// kvB: the larger of `blockchain.relayfee` and `mempool.get_info`'s `mempoolminfee` and
/// `minrelaytxfee`. With no answer, 1 sat/vB.
pub fn live_minimum_fee_rate(answers: &[Option<f64>]) -> u64 {
    answers
        .iter()
        .flatten()
        .filter(|btc| btc.is_finite() && **btc >= 0.0 && **btc < 1.0)
        // Satoshis per kvB are whole at Electrum's eight decimals; a sub-satoshi part is
        // floating-point noise, except for a rate below one satoshi, rounded up.
        .map(|btc| {
            let sat = btc * 100_000_000.0;
            let rounded = sat.round();
            if (sat - rounded).abs() < 1e-6 {
                rounded as u64
            } else {
                sat.ceil() as u64
            }
        })
        .max()
        .unwrap_or(DEFAULT_MINIMUM_FEE_RATE_SAT_PER_KVB)
        .max(1)
}

fn output_weight(script: &ScriptBuf) -> u64 {
    let len = script.len() as u64;
    4 * (8 + weight::compact_size_len(len) + len)
}

/// The dust threshold of an output script, as the coordinator's review applies it.
pub fn dust_threshold(script: &ScriptBuf) -> u64 {
    weight::DUST_THRESHOLD_SAT.max(script.minimal_non_dust().to_sat())
}

/// The smallest change output worth creating: the quorum's worst-case cost to spend it at
/// the live minimum, and never below the P2MR dust threshold.
pub fn change_floor(threshold: u8, members: u8, minimum_fee_rate_sat_per_kvb: u64) -> u64 {
    weight::DUST_THRESHOLD_SAT.max(weight::fee_floor(
        minimum_fee_rate_sat_per_kvb,
        weight::worst_case_input_weight(threshold, members),
    ))
}

/// The fee rules for one quorum, rate and noise.
struct Pricing {
    k: u8,
    n: u8,
    rate: u64,
    minimum: u64,
    noise_ppm: u64,
}

impl Pricing {
    fn weights(&self, inputs: usize, outputs: &[&ScriptBuf]) -> (u64, u64) {
        let base = weight::fixed_weight(inputs, outputs.len())
            + outputs.iter().map(|s| output_weight(s)).sum::<u64>();
        let count = inputs as u64;
        (
            base + count * weight::worst_case_input_weight(self.k, self.n),
            base + count * weight::stateful_input_weight(self.k, self.n),
        )
    }

    fn floor(&self, worst: u64) -> u64 {
        weight::fee_floor(self.minimum, worst)
    }

    /// The fee for a spend: the requested rate on the expected weight, or the noisy floor on
    /// the worst-case weight, whichever is more.
    fn fee(&self, inputs: usize, outputs: &[&ScriptBuf]) -> (u64, u64, u64, u64) {
        let (worst, expected) = self.weights(inputs, outputs);
        let floor = self.floor(worst);
        let noisy = floor + (floor * self.noise_ppm).div_ceil(1_000_000);
        let requested = (self.rate * weight::vsize(expected)).div_ceil(1000);
        (requested.max(noisy), floor, worst, expected)
    }

    /// One input's share of the fee, priced as the fee is: the larger of the requested rate on
    /// its stateful weight and the noisy minimum on its worst-case weight.
    fn input_cost(&self) -> u64 {
        let requested = (self.rate * weight::stateful_input_weight(self.k, self.n)).div_ceil(4000);
        let floor = (self.minimum * weight::worst_case_input_weight(self.k, self.n)).div_ceil(4000);
        let floor = floor + (floor * self.noise_ppm).div_ceil(1_000_000);
        requested.max(floor) + 1
    }

    /// The fee of a spend's fixed part and outputs, priced as [`Self::input_cost`].
    fn fixed_cost(&self, outputs: &[&ScriptBuf]) -> u64 {
        let base = weight::fixed_weight(weight::max_inputs(self.k, self.n), outputs.len())
            + outputs.iter().map(|s| output_weight(s)).sum::<u64>();
        let requested = (self.rate * base).div_ceil(4000);
        let floor = (self.minimum * base).div_ceil(4000);
        let floor = floor + (floor * self.noise_ppm).div_ceil(1_000_000);
        requested.max(floor) + 1
    }
}

/// Branch-and-bound over `values` (effective values, sorted descending): a subset whose sum
/// lies in `[target, target + window]` with the fewest wasted satoshis, under `max_inputs`.
fn branch_and_bound(
    values: &[u64],
    costs: &[i64],
    target: u64,
    window: u64,
    max_inputs: usize,
) -> Option<Vec<usize>> {
    struct Search<'a> {
        values: &'a [u64],
        costs: &'a [i64],
        suffix: Vec<u64>,
        target: u64,
        window: u64,
        max_inputs: usize,
        tries: usize,
        selected: Vec<usize>,
        best: Option<(i64, Vec<usize>)>,
    }
    fn search(s: &mut Search<'_>, index: usize, sum: u64, waste: i64) {
        s.tries += 1;
        if s.tries > MAX_TRIES || sum > s.target + s.window {
            return;
        }
        // With every input costing more now than later, more inputs only add waste.
        if s.costs.iter().all(|cost| *cost >= 0)
            && s.best.as_ref().is_some_and(|(best, _)| waste >= *best)
        {
            return;
        }
        if sum >= s.target {
            let total = waste + (sum - s.target) as i64;
            if s.best.as_ref().is_none_or(|(best, _)| total < *best) {
                s.best = Some((total, s.selected.clone()));
            }
            return;
        }
        if index >= s.values.len()
            || sum + s.suffix[index] < s.target
            || s.selected.len() >= s.max_inputs
        {
            return;
        }
        s.selected.push(index);
        search(s, index + 1, sum + s.values[index], waste + s.costs[index]);
        s.selected.pop();
        search(s, index + 1, sum, waste);
    }
    // The search's depth is the number of coins it considers: the largest ones.
    let values = &values[..values.len().min(512)];
    let mut suffix = vec![0u64; values.len() + 1];
    for i in (0..values.len()).rev() {
        suffix[i] = suffix[i + 1] + values[i];
    }
    if suffix[0] < target {
        return None;
    }
    let mut s = Search {
        values,
        costs,
        suffix,
        target,
        window,
        max_inputs,
        tries: 0,
        selected: Vec::new(),
        best: None,
    };
    search(&mut s, 0, 0, 0);
    s.best.map(|(_, set)| set)
}

/// Build the unsigned proposal for `request` from `coins`, with change at `change_at` (a
/// fresh position in the proposer's change lane). `change_script` is that address's script.
pub fn build(
    context: Context,
    coins: &[Coin],
    request: &SendRequest,
    change_at: Coordinates,
    change_script: &ScriptBuf,
    rng: &mut impl Rng,
) -> Result<BuiltPayment, PaymentError> {
    if request.recipients.is_empty() {
        return Err(PaymentError::NoRecipients);
    }
    if request.fee_rate_sat_per_kvb == 0 || request.fee_rate_sat_per_kvb > 10_000_000 {
        return Err(PaymentError::FeeRate);
    }
    if change_at.keychain != Keychain::Change {
        return Err(PaymentError::Change);
    }
    for (recipient, payee) in request.recipients.iter().enumerate() {
        if payee.amount_sat < dust_threshold(&payee.script) {
            return Err(PaymentError::Dust { recipient });
        }
    }
    let (k, n) = (context.threshold, context.members);
    let max_inputs = weight::max_inputs(k, n);
    if !weight::within_limits(k, n, 1, request.recipients.len()) {
        return Err(PaymentError::Limits);
    }
    let pricing = Pricing {
        k,
        n,
        rate: request.fee_rate_sat_per_kvb,
        minimum: context.minimum_fee_rate_sat_per_kvb.max(1),
        noise_ppm: rng.gen_range(0..=MAX_NOISE_PPM),
    };
    let paid = request
        .recipients
        .iter()
        .try_fold(0u64, |sum, r| sum.checked_add(r.amount_sat))
        .ok_or(PaymentError::Amount)?;
    let payees: Vec<&ScriptBuf> = request.recipients.iter().map(|r| &r.script).collect();
    let mut with_change = payees.clone();
    with_change.push(change_script);

    // Confirmed, economic coins, largest first.
    let input_cost = pricing.input_cost();
    let mut usable: Vec<&Coin> = coins
        .iter()
        .filter(|coin| coin.confirmations >= 1 && coin.txout.value.to_sat() > input_cost)
        .collect();
    usable.sort_by(|a, b| {
        b.txout
            .value
            .cmp(&a.txout.value)
            .then(a.outpoint.cmp(&b.outpoint))
    });
    usable.dedup_by(|a, b| a.outpoint == b.outpoint);
    let available: u64 = usable.iter().map(|c| c.txout.value.to_sat()).sum();

    let floor = change_floor(k, n, pricing.minimum);
    let effective: Vec<u64> = usable
        .iter()
        .map(|c| c.txout.value.to_sat() - input_cost)
        .collect();
    // Waste of an input: its cost now less its cost at the live minimum later.
    let long_term = (pricing.minimum * weight::worst_case_input_weight(k, n)).div_ceil(4000);
    let costs: Vec<i64> = effective
        .iter()
        .map(|_| input_cost as i64 - long_term as i64)
        .collect();

    let target_no_change = paid
        .checked_add(pricing.fixed_cost(&payees))
        .ok_or(PaymentError::Amount)?;
    let cost_of_change = pricing.fixed_cost(&with_change) - pricing.fixed_cost(&payees) + floor;

    let selection = branch_and_bound(
        &effective,
        &costs,
        target_no_change,
        cost_of_change,
        max_inputs,
    )
    .map(|set| (set, false))
    .or_else(|| {
        // Largest first, with change worth at least the floor.
        let target = paid
            .checked_add(pricing.fixed_cost(&with_change))?
            .checked_add(floor)?;
        let mut sum = 0u64;
        let mut set = Vec::new();
        for (index, value) in effective.iter().enumerate() {
            if set.len() == max_inputs {
                break;
            }
            set.push(index);
            sum += value;
            if sum >= target {
                return Some((set, true));
            }
        }
        None
    });
    let Some((set, mut has_change)) = selection else {
        let needed = paid
            .saturating_add(pricing.fixed_cost(&with_change))
            .saturating_add(input_cost);
        return Err(PaymentError::InsufficientFunds {
            available_sat: available,
            needed_sat: needed,
        });
    };
    let chosen: Vec<&Coin> = set.iter().map(|i| usable[*i]).collect();
    let spent: u64 = chosen.iter().map(|c| c.txout.value.to_sat()).sum();

    let (mut fee, mut fee_floor, mut worst, mut expected) = if has_change {
        pricing.fee(chosen.len(), &with_change)
    } else {
        pricing.fee(chosen.len(), &payees)
    };
    let mut change_sat = 0;
    if has_change {
        change_sat = spent
            .checked_sub(paid)
            .and_then(|rest| rest.checked_sub(fee))
            .unwrap_or(0);
        if change_sat < floor {
            has_change = false;
            (fee, fee_floor, worst, expected) = pricing.fee(chosen.len(), &payees);
        }
    }
    if !has_change {
        // Everything not paid is the fee.
        let rest = spent.checked_sub(paid).ok_or(PaymentError::Amount)?;
        if rest < fee {
            return Err(PaymentError::InsufficientFunds {
                available_sat: available,
                needed_sat: paid + fee,
            });
        }
        fee = rest;
    }
    let outputs = request.recipients.len() + usize::from(has_change);
    if !weight::within_limits(k, n, chosen.len(), outputs) {
        return Err(PaymentError::Limits);
    }

    // Outputs in random order; remember where the change went.
    let mut ordered: Vec<(TxOut, bool)> = request
        .recipients
        .iter()
        .map(|r| {
            (
                TxOut {
                    value: Amount::from_sat(r.amount_sat),
                    script_pubkey: r.script.clone(),
                },
                false,
            )
        })
        .collect();
    if has_change {
        ordered.push((
            TxOut {
                value: Amount::from_sat(change_sat),
                script_pubkey: change_script.clone(),
            },
            true,
        ));
    }
    ordered.shuffle(rng);
    let change = ordered
        .iter()
        .position(|(_, is_change)| *is_change)
        .map(|index| vec![(index, change_at)])
        .unwrap_or_default();
    let transaction = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_height(context.height).map_err(|_| PaymentError::Limits)?,
        input: chosen
            .iter()
            .map(|coin| TxIn {
                previous_output: coin.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: SEQUENCE,
                witness: Witness::new(),
            })
            .collect(),
        output: ordered.into_iter().map(|(txout, _)| txout).collect(),
    };
    Ok(BuiltPayment {
        transaction,
        inputs: chosen.iter().map(|coin| coin.at).collect(),
        change,
        fee_sat: fee,
        fee_floor_sat: fee_floor,
        worst_case_weight_wu: worst,
        expected_weight_wu: expected,
    })
}
