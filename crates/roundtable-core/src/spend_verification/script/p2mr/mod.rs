//! The Post-quantum profile's SHRINCS-only P2MR multisig over a formed table.
//!
//! [`P2mrTable`] wraps `roundtable-p2mr` (`docs/p2mr-multisig-spec.md`) for one table: which
//! static key each member uses at an address (spec §2.2), the leaf and address there, the
//! scripts of addresses that already have history, payment review, signature checks and
//! finalizing. Nothing here signs, stores state or sees the chain: callers pass the accepted
//! device records, the addresses with history and the live minimum fee rate in, and decide
//! confirmation status themselves.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use bitcoin::transaction::Version;
use bitcoin::{OutPoint, Script, Transaction, TxOut};
use roundtable_p2mr::keys::check_member_keys;
use roundtable_p2mr::{signing, weight};
use roundtable_p2mr::{
    AddressSecret, Coordinates, DeviceId, DeviceRecord, Keychain, LaneStarts, MultisigLeaf,
    P2mrAddress, P2mrKey, SetupId,
};

use crate::negotiation::selection::recipient_type;
use crate::negotiation::{KeyBinding, P2MR_RULES_VERSION};

#[cfg(test)]
mod tests;

/// Why a table, an address, a payment or a signature was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum P2mrError {
    /// The table's threshold, key bindings or device records are invalid.
    Policy,
    /// Coordinates name a lane beyond the last seat, or a seat is outside the table.
    Coordinates,
    /// A leaf given as an address's history is not one accepted key per seat at the table's
    /// threshold, or differs from the history already recorded there.
    History,
    /// The transaction's `nVersion` is not 2.
    Version,
    /// The numbers of inputs or outputs are beyond the limits, even if every signer signs
    /// statefully or statelessly.
    Limits,
    /// The prevouts do not match the transaction's inputs one for one, or an input repeats.
    Inputs,
    /// An input's prevout is not a table address at its stated coordinates.
    Input {
        /// The input's position.
        input: usize,
    },
    /// A change output is not the table address at its stated coordinates, or is declared
    /// twice or beyond the last output.
    Change {
        /// The output's position.
        output: usize,
    },
    /// A change output is not in the proposer's change lane.
    ChangeLane {
        /// The output's position.
        output: usize,
    },
    /// A payment output's script is not among the table's agreed recipient types.
    Recipient {
        /// The output's position.
        output: usize,
    },
    /// An output is below the node's dust threshold for its script.
    Dust {
        /// The output's position.
        output: usize,
    },
    /// The outputs exceed the inputs, or an amount overflows.
    Amount,
    /// The absolute fee is below the floor for the worst-case weight.
    FeeBelowFloor {
        /// The transaction's fee, in satoshis.
        fee: u64,
        /// The floor, in satoshis.
        floor: u64,
    },
    /// A signature does not verify against the seat's key at the input.
    Signature,
    /// Fewer than the threshold of signatures were given for an input.
    NotEnoughSignatures,
}

impl fmt::Display for P2mrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "P2MR wallet: {self:?}")
    }
}

impl std::error::Error for P2mrError {}

/// One accepted static key of a seat and the positions from which it is used.
#[derive(Clone, Debug)]
struct Epoch {
    key: P2mrKey,
    starts: Vec<LaneStarts>,
}

impl Epoch {
    fn start(&self, at: Coordinates) -> u32 {
        let lane = self.starts[usize::from(at.lane)];
        match at.keychain {
            Keychain::Receive => lane.receive,
            Keychain::Change => lane.change,
        }
    }
}

/// A formed P2MR table: its threshold, every seat's accepted static keys, the address secret,
/// and the scripts of addresses with history.
///
/// Holds no private key. The address secret reveals every address of the table, so the value
/// is handled like an xpub.
#[derive(Clone, Debug)]
pub struct P2mrTable {
    threshold: u8,
    secret: AddressSecret,
    /// Per seat, its static keys in epoch order; epoch 0 is the Offer's and starts at 0.
    seats: Vec<Vec<Epoch>>,
    history: HashMap<Coordinates, MultisigLeaf>,
}

impl P2mrTable {
    /// Builds the table from its threshold, the members' [`KeyBinding::P2mr`] bindings in seat
    /// order, the address secret and every accepted device record.
    ///
    /// The bindings' keys are validated together (spec §1.4). Each seat's records must form one
    /// chain from its Offer: epochs 1, 2, … each accepted after the one before
    /// ([`DeviceRecord::accept_after`]), with device ids never seen before in the table and
    /// static keys that equal no other key. Signature checks ([`DeviceRecord::open`]) and
    /// conflicting records are the caller's: this takes the one accepted chain per seat.
    pub fn new(
        setup_id: SetupId,
        threshold: u8,
        members: &[KeyBinding],
        secret: AddressSecret,
        records: &[DeviceRecord],
    ) -> Result<Self, P2mrError> {
        let n = members.len();
        if !(2..=roundtable_p2mr::address::MAX_KEYS).contains(&n) {
            return Err(P2mrError::Policy);
        }
        let mut pairs = Vec::with_capacity(n);
        let mut offers = Vec::with_capacity(n);
        for (seat, binding) in members.iter().enumerate() {
            let KeyBinding::P2mr {
                rules_version,
                device,
                static_key,
                identity_key,
            } = binding
            else {
                return Err(P2mrError::Policy);
            };
            if *rules_version != P2MR_RULES_VERSION {
                return Err(P2mrError::Policy);
            }
            let static_key = P2mrKey::from_slice(static_key).map_err(|_| P2mrError::Policy)?;
            let identity_key = P2mrKey::from_slice(identity_key).map_err(|_| P2mrError::Policy)?;
            pairs.push((static_key, identity_key));
            offers.push(DeviceRecord {
                setup_id,
                seat: seat as u8,
                epoch: 0,
                device: DeviceId(*device),
                static_key,
                starts: vec![LaneStarts::default(); n],
            });
        }
        check_member_keys(&pairs).map_err(|_| P2mrError::Policy)?;

        let mut keys: BTreeSet<P2mrKey> = pairs.iter().flat_map(|(s, i)| [*s, *i]).collect();
        let mut devices: Vec<DeviceId> = offers.iter().map(|r| r.device).collect();
        if devices.iter().collect::<BTreeSet<_>>().len() != n {
            return Err(P2mrError::Policy);
        }
        let mut sorted: Vec<&DeviceRecord> = records.iter().collect();
        sorted.sort_by_key(|r| (r.seat, r.epoch));
        let mut chains: Vec<Vec<&DeviceRecord>> = offers.iter().map(|r| vec![r]).collect();
        for record in sorted {
            let chain = chains
                .get_mut(usize::from(record.seat))
                .ok_or(P2mrError::Policy)?;
            let previous = chain.last().expect("every chain starts at the Offer");
            record
                .accept_after(previous, &devices)
                .map_err(|_| P2mrError::Policy)?;
            record
                .static_key
                .check_static()
                .map_err(|_| P2mrError::Policy)?;
            if !keys.insert(record.static_key) {
                return Err(P2mrError::Policy);
            }
            devices.push(record.device);
            chain.push(record);
        }
        let seats = chains
            .into_iter()
            .map(|chain| {
                chain
                    .into_iter()
                    .map(|r| Epoch {
                        key: r.static_key,
                        starts: r.starts.clone(),
                    })
                    .collect()
            })
            .collect();
        let table = Self {
            threshold,
            secret,
            seats,
            history: HashMap::new(),
        };
        table
            .leaf(Coordinates {
                keychain: Keychain::Receive,
                lane: 0,
                position: 0,
            })
            .map_err(|_| P2mrError::Policy)?;
        Ok(table)
    }

    /// The threshold k.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The number of seats n.
    pub fn members(&self) -> u8 {
        self.seats.len() as u8
    }

    fn check(&self, at: Coordinates) -> Result<(), P2mrError> {
        if usize::from(at.lane) >= self.seats.len() {
            return Err(P2mrError::Coordinates);
        }
        Ok(())
    }

    /// The index of the epoch in force for `seat` at `at`: the newest whose start position for
    /// the keychain and lane is at or below the position. Epoch 0 starts at 0 everywhere.
    fn epoch_at(&self, seat: usize, at: Coordinates) -> usize {
        self.seats[seat]
            .iter()
            .rposition(|epoch| epoch.start(at) <= at.position)
            .expect("epoch 0 starts at 0")
    }

    fn leaf_of(&self, epochs: &[usize]) -> Result<MultisigLeaf, P2mrError> {
        let keys = self
            .seats
            .iter()
            .zip(epochs)
            .map(|(seat, e)| seat[*e].key)
            .collect();
        MultisigLeaf::new(self.threshold, keys).map_err(|_| P2mrError::Policy)
    }

    /// The static key `seat` uses at `at` (spec §2.2), ignoring history.
    pub fn static_key(&self, seat: u8, at: Coordinates) -> Result<P2mrKey, P2mrError> {
        self.check(at)?;
        let seat = usize::from(seat);
        if seat >= self.seats.len() {
            return Err(P2mrError::Coordinates);
        }
        Ok(self.seats[seat][self.epoch_at(seat, at)].key)
    }

    /// The main leaf at `at` from the keys in force there, ignoring history.
    pub fn leaf(&self, at: Coordinates) -> Result<MultisigLeaf, P2mrError> {
        self.check(at)?;
        let epochs: Vec<usize> = (0..self.seats.len())
            .map(|seat| self.epoch_at(seat, at))
            .collect();
        self.leaf_of(&epochs)
    }

    /// The address at `at`: the script it had when it first received coins, if the caller
    /// recorded that history ([`Self::pin_history`]), else the keys in force there. This is the
    /// address to hand out or send change to.
    pub fn address(&self, at: Coordinates) -> Result<P2mrAddress, P2mrError> {
        self.check(at)?;
        let leaf = match self.history.get(&at) {
            Some(leaf) => leaf.clone(),
            None => self.leaf(at)?,
        };
        Ok(P2mrAddress::new(leaf, &self.secret, at))
    }

    /// The scripts a wallet watches at `at` (spec §2.2, "both candidates"): first the keys in
    /// force, then, for each seat whose key there comes from a device record, the same leaf with
    /// that seat's previous key.
    pub fn candidates(&self, at: Coordinates) -> Result<Vec<P2mrAddress>, P2mrError> {
        self.check(at)?;
        let epochs: Vec<usize> = (0..self.seats.len())
            .map(|seat| self.epoch_at(seat, at))
            .collect();
        let mut out = vec![P2mrAddress::new(self.leaf_of(&epochs)?, &self.secret, at)];
        for seat in 0..epochs.len() {
            if epochs[seat] > 0 {
                let mut previous = epochs.clone();
                previous[seat] -= 1;
                out.push(P2mrAddress::new(self.leaf_of(&previous)?, &self.secret, at));
            }
        }
        Ok(out)
    }

    /// Records that the address at `at` received coins under `leaf`, so its script is kept
    /// whatever later device records say (history wins). The leaf must hold one accepted key of
    /// each seat at the table's threshold. Recording the same leaf again is accepted; a
    /// different one is refused.
    pub fn pin_history(&mut self, at: Coordinates, leaf: MultisigLeaf) -> Result<(), P2mrError> {
        self.check(at)?;
        let one_per_seat = self.seats.iter().all(|seat| {
            leaf.keys()
                .iter()
                .filter(|key| seat.iter().any(|e| e.key == **key))
                .count()
                == 1
        });
        if leaf.threshold() != self.threshold
            || leaf.keys().len() != self.seats.len()
            || !one_per_seat
        {
            return Err(P2mrError::History);
        }
        match self.history.get(&at) {
            Some(pinned) if *pinned != leaf => Err(P2mrError::History),
            _ => {
                self.history.insert(at, leaf);
                Ok(())
            }
        }
    }

    /// The leaf recorded as the history of `at`, if any.
    pub fn history(&self, at: Coordinates) -> Option<&MultisigLeaf> {
        self.history.get(&at)
    }

    /// The table address at `at` whose output script is `script_pubkey`: the recorded history
    /// if it matches, else whichever candidate matches. The salt is always recomputed from the
    /// address secret, never taken from the caller.
    pub fn address_with_history(
        &self,
        at: Coordinates,
        script_pubkey: &Script,
    ) -> Result<P2mrAddress, P2mrError> {
        self.check(at)?;
        if let Some(leaf) = self.history.get(&at) {
            let pinned = P2mrAddress::new(leaf.clone(), &self.secret, at);
            if pinned.script_pubkey().as_script() == script_pubkey {
                return Ok(pinned);
            }
        }
        self.candidates(at)?
            .into_iter()
            .find(|candidate| candidate.script_pubkey().as_script() == script_pubkey)
            .ok_or(P2mrError::History)
    }

    /// The key of `seat` in an address's leaf.
    pub fn seat_key(&self, address: &P2mrAddress, seat: u8) -> Result<P2mrKey, P2mrError> {
        let epochs = self
            .seats
            .get(usize::from(seat))
            .ok_or(P2mrError::Coordinates)?;
        address
            .leaf
            .keys()
            .iter()
            .find(|key| epochs.iter().any(|e| e.key == **key))
            .copied()
            .ok_or(P2mrError::Signature)
    }

    /// Reviews an unsigned spend proposed by `proposer`.
    ///
    /// `inputs` are the prevouts in input order with each one's coordinates; `change` declares
    /// which outputs are change and at which coordinates; every other output pays a recipient
    /// whose type must be in `recipients`, the table's agreed codes. `min_fee_rate_sat_per_kvb`
    /// is the live minimum: the larger of the minimum relay fee and the mempool minimum.
    ///
    /// Checks: `nVersion` 2; the input and output limits; each input a table address at its
    /// coordinates; change at the address in the proposer's change lane; recipient types;
    /// every output at least the node's dust threshold for its script (330 sat for P2MR); and
    /// a fee at least the floor for the worst-case weight. Whether inputs are confirmed is the
    /// caller's to check.
    pub fn review_payment(
        &self,
        tx: &Transaction,
        inputs: &[P2mrInput],
        proposer: u8,
        change: &[(usize, Coordinates)],
        recipients: &[u8],
        min_fee_rate_sat_per_kvb: u64,
    ) -> Result<P2mrPaymentReview, P2mrError> {
        if tx.version != Version::TWO {
            return Err(P2mrError::Version);
        }
        let (k, n) = (self.threshold, self.members());
        if !weight::within_limits(k, n, tx.input.len(), tx.output.len()) {
            return Err(P2mrError::Limits);
        }
        if inputs.len() != tx.input.len()
            || inputs
                .iter()
                .zip(&tx.input)
                .any(|(evidence, txin)| evidence.outpoint != txin.previous_output)
            || tx
                .input
                .iter()
                .map(|txin| txin.previous_output)
                .collect::<BTreeSet<OutPoint>>()
                .len()
                != tx.input.len()
        {
            return Err(P2mrError::Inputs);
        }
        let mut reviewed_inputs = Vec::with_capacity(inputs.len());
        for (index, evidence) in inputs.iter().enumerate() {
            let address = self
                .address_with_history(evidence.at, &evidence.txout.script_pubkey)
                .map_err(|_| P2mrError::Input { input: index })?;
            reviewed_inputs.push(ReviewedInput {
                at: evidence.at,
                address,
            });
        }

        if usize::from(proposer) >= self.seats.len() {
            return Err(P2mrError::Coordinates);
        }
        let mut declared: HashMap<usize, Coordinates> = HashMap::new();
        for (output, at) in change {
            if *output >= tx.output.len() || declared.insert(*output, *at).is_some() {
                return Err(P2mrError::Change { output: *output });
            }
        }
        let mut outputs = Vec::with_capacity(tx.output.len());
        for (index, txout) in tx.output.iter().enumerate() {
            let kind = match declared.get(&index) {
                Some(at) => {
                    if at.keychain != Keychain::Change || at.lane != proposer {
                        return Err(P2mrError::ChangeLane { output: index });
                    }
                    let address = self
                        .address(*at)
                        .map_err(|_| P2mrError::Change { output: index })?;
                    if address.script_pubkey() != txout.script_pubkey {
                        return Err(P2mrError::Change { output: index });
                    }
                    P2mrOutput::Change(*at)
                }
                None => match recipient_type(&txout.script_pubkey) {
                    Some(code) if recipients.contains(&code) => P2mrOutput::Recipient(code),
                    _ => return Err(P2mrError::Recipient { output: index }),
                },
            };
            let dust =
                weight::DUST_THRESHOLD_SAT.max(txout.script_pubkey.minimal_non_dust().to_sat());
            if txout.value.to_sat() < dust {
                return Err(P2mrError::Dust { output: index });
            }
            outputs.push(P2mrOutputReview {
                output_index: index as u32,
                txout: txout.clone(),
                kind,
            });
        }

        let spent = inputs
            .iter()
            .try_fold(0u64, |sum, i| sum.checked_add(i.txout.value.to_sat()))
            .ok_or(P2mrError::Amount)?;
        let paid = tx
            .output
            .iter()
            .try_fold(0u64, |sum, o| sum.checked_add(o.value.to_sat()))
            .ok_or(P2mrError::Amount)?;
        let fee = spent.checked_sub(paid).ok_or(P2mrError::Amount)?;

        let output_weight: u64 = tx
            .output
            .iter()
            .map(|o| {
                let len = o.script_pubkey.len() as u64;
                4 * (8 + weight::compact_size_len(len) + len)
            })
            .sum();
        let base = weight::fixed_weight(tx.input.len(), tx.output.len()) + output_weight;
        let count = tx.input.len() as u64;
        let worst_case_weight_wu = base + count * weight::worst_case_input_weight(k, n);
        let stateful_weight_wu = base + count * weight::stateful_input_weight(k, n);
        let floor = weight::fee_floor(min_fee_rate_sat_per_kvb, worst_case_weight_wu);
        if fee < floor {
            return Err(P2mrError::FeeBelowFloor { fee, floor });
        }
        Ok(P2mrPaymentReview {
            tx: tx.clone(),
            prevouts: inputs.iter().map(|i| i.txout.clone()).collect(),
            inputs: reviewed_inputs,
            outputs,
            fee_sat: fee,
            fee_floor_sat: floor,
            worst_case_weight_wu,
            stateful_weight_wu,
        })
    }

    /// Verifies one member's signature (with its hash type) for an input of a reviewed spend,
    /// against `seat`'s key in that input's leaf. Returns the key.
    pub fn verify_signature(
        &self,
        review: &P2mrPaymentReview,
        input: usize,
        seat: u8,
        signature: &[u8],
    ) -> Result<P2mrKey, P2mrError> {
        let address = &review.inputs.get(input).ok_or(P2mrError::Inputs)?.address;
        let key = self.seat_key(address, seat)?;
        let sighash = review.sighash(input)?;
        if !signing::verify(&key, &sighash, signature) {
            return Err(P2mrError::Signature);
        }
        Ok(key)
    }

    /// Finalizes a reviewed spend: `signatures[i]` holds `(seat, signature)` pairs for input i.
    /// Every signature is verified, and each witness uses exactly k of them, the smallest, ties
    /// broken by key order.
    pub fn finalize(
        &self,
        review: &P2mrPaymentReview,
        signatures: &[Vec<(u8, Vec<u8>)>],
    ) -> Result<Transaction, P2mrError> {
        if signatures.len() != review.inputs.len() {
            return Err(P2mrError::Inputs);
        }
        let mut tx = review.tx.clone();
        for (index, given) in signatures.iter().enumerate() {
            let mut verified = Vec::with_capacity(given.len());
            for (seat, signature) in given {
                let key = self.verify_signature(review, index, *seat, signature)?;
                verified.push((key, signature.clone()));
            }
            tx.input[index].witness = signing::witness(&review.inputs[index].address, &verified)
                .map_err(|_| P2mrError::NotEnoughSignatures)?;
        }
        Ok(tx)
    }
}

/// One input's prevout and the coordinates the wallet holds for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P2mrInput {
    /// The output spent.
    pub outpoint: OutPoint,
    /// Its value and script.
    pub txout: TxOut,
    /// Its coordinates in the table.
    pub at: Coordinates,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ReviewedInput {
    at: Coordinates,
    address: P2mrAddress,
}

/// What an output of a reviewed spend is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum P2mrOutput {
    /// Change at these coordinates in the proposer's change lane.
    Change(Coordinates),
    /// A payment to a recipient of this agreed type.
    Recipient(u8),
}

/// One output of a reviewed spend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P2mrOutputReview {
    output_index: u32,
    txout: TxOut,
    kind: P2mrOutput,
}

impl P2mrOutputReview {
    /// The output's position.
    pub fn output_index(&self) -> u32 {
        self.output_index
    }

    /// Its exact value and script.
    pub fn txout(&self) -> &TxOut {
        &self.txout
    }

    /// Change or a payment.
    pub fn kind(&self) -> P2mrOutput {
        self.kind
    }
}

/// The facts of an unsigned spend that passed [`P2mrTable::review_payment`]. Grants no
/// signing authority: stateful signing still needs the caller's state records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P2mrPaymentReview {
    tx: Transaction,
    prevouts: Vec<TxOut>,
    inputs: Vec<ReviewedInput>,
    outputs: Vec<P2mrOutputReview>,
    fee_sat: u64,
    fee_floor_sat: u64,
    worst_case_weight_wu: u64,
    stateful_weight_wu: u64,
}

impl P2mrPaymentReview {
    /// The unsigned transaction.
    pub fn transaction(&self) -> &Transaction {
        &self.tx
    }

    /// The prevouts in input order.
    pub fn prevouts(&self) -> &[TxOut] {
        &self.prevouts
    }

    /// An input's coordinates.
    pub fn input_coordinates(&self, input: usize) -> Option<Coordinates> {
        self.inputs.get(input).map(|i| i.at)
    }

    /// An input's address, with the leaf its coins were received under.
    pub fn input_address(&self, input: usize) -> Option<&P2mrAddress> {
        self.inputs.get(input).map(|i| &i.address)
    }

    /// The outputs in transaction order.
    pub fn outputs(&self) -> &[P2mrOutputReview] {
        &self.outputs
    }

    /// The absolute fee, in satoshis.
    pub fn fee_sat(&self) -> u64 {
        self.fee_sat
    }

    /// The fee floor it met, in satoshis.
    pub fn fee_floor_sat(&self) -> u64 {
        self.fee_floor_sat
    }

    /// The weight with every signer stateless: the most it can weigh.
    pub fn worst_case_weight_wu(&self) -> u64 {
        self.worst_case_weight_wu
    }

    /// The weight with every signer stateful: the expected size.
    pub fn stateful_weight_wu(&self) -> u64 {
        self.stateful_weight_wu
    }

    /// The P2MR signature hash of an input.
    pub fn sighash(&self, input: usize) -> Result<[u8; 32], P2mrError> {
        let address = &self.inputs.get(input).ok_or(P2mrError::Inputs)?.address;
        signing::sighash(&self.tx, input, &self.prevouts, address).map_err(|_| P2mrError::Inputs)
    }
}
