//! What the wallet core needs from the world.
//!
//! The courier's seams cover the relay. These cover everything else: where the
//! store's three files live, what the wallet knows about its own coins, and
//! what the chain says. Everything above is written against them, so a test
//! supplies a literal and the product supplies the real thing.

use std::path::PathBuf;

use bitcoin::{OutPoint, Transaction, TxOut, Txid};
use roundtable_core::spend_verification::script::Keychain;

/// Where a table's three files live.
///
/// Three named paths rather than one directory, because the log is the fence
/// that catches a rolled-back database and a fence inside what it guards is not
/// one. On a phone that argues for putting the log somewhere the platform's
/// backup and restore does not reach, while the database sits where it does —
/// which is only expressible if the two are named separately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreLayout {
    /// The SQLite database.
    pub database: PathBuf,
    /// The append-only latch log. Its sibling `<log>.ready` initialization
    /// marker must follow the same protection and backup-exclusion policy.
    pub log: PathBuf,
    /// The zero-length file whose lock is the single-writer lease.
    pub lock: PathBuf,
    /// Protected external-signing evidence, covered by the same history lease.
    pub signing: PathBuf,
}

impl StoreLayout {
    /// The conventional layout: three siblings under one directory.
    #[must_use]
    pub fn beside(directory: &std::path::Path, table: &str) -> Self {
        Self {
            database: directory.join(format!("{table}.db")),
            log: directory.join(format!("{table}.latchlog")),
            lock: directory.join(format!("{table}.lease")),
            signing: directory.join(format!("{table}-signing")),
        }
    }
}

/// One input the wallet can account for, with everything a signature needs.
///
/// The derivation fields are not optional detail. A signature commits to the
/// amount and the script, and the script comes from the key at a particular
/// index on a particular keychain — so a wallet that could not say which would
/// be signing over a script it had not derived. That is the whole line between
/// signing a coin and signing a peer's description of one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedInput {
    /// Which coin.
    pub outpoint: OutPoint,
    /// What it is worth, and the script it pays to.
    pub txout: TxOut,
    /// Which keychain derived that script.
    pub keychain: Keychain,
    /// The index on that keychain.
    pub derivation_index: u32,
}

/// What this device knows about its own coins.
///
/// Deliberately narrow. The wallet core needs to turn a proposal's inputs into
/// evidence it derived itself — never evidence a peer supplied — and it needs to
/// refuse to sign an input it cannot account for.
pub trait WalletView {
    /// Resolve one input, or report that this wallet does not own it.
    ///
    /// Returning `None` is what makes a proposal naming a coin this wallet
    /// cannot see unsignable, rather than signable on a peer's say-so.
    fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput>;
    /// Locally indexed descriptor position for an output script. Consumers must
    /// still derive and compare the script under their admitted wallet policy.
    /// Older adapters may omit this evidence; peer metadata is never authority.
    fn output_derivation(&self, _script: &bitcoin::Script) -> Option<(Keychain, u32)> {
        None
    }
}

pub use roundtable_core::chain::{
    input_facts_allow_signed_submission, ChainSnapshot, InputChainObservation, InputChainState,
};

/// What the chain says, and how to tell it something.
pub trait ChainView {
    /// Observe one transaction.
    fn observe(&self, txid: &Txid) -> ChainSnapshot;

    /// Observe a locally proposed transaction and its exact input outpoints.
    ///
    /// A transaction not yet broadcast cannot be looked up by identifier at a
    /// backend. Its inputs let the adapter independently discover conflicts.
    fn observe_inputs(&self, txid: &Txid, _outpoints: &[OutPoint]) -> ChainSnapshot {
        self.observe(txid)
    }

    /// Exact per-input facts with confirming block identity where available.
    /// Legacy adapters supply no facts; they cannot manufacture a confirmed
    /// conflict or clear a durable pause from a transaction's absence alone.
    fn input_observations(
        &self,
        _txid: &Txid,
        outpoints: &[OutPoint],
    ) -> Vec<InputChainObservation> {
        outpoints
            .iter()
            .map(|outpoint| InputChainObservation {
                outpoint: *outpoint,
                state: InputChainState::Unknown,
            })
            .collect()
    }

    /// Independently establish that every named input is currently spendable.
    ///
    /// Signing requires this in addition to a fresh transaction observation:
    /// an absent transaction alone says nothing about whether its coins exist
    /// or were spent by something else. Adapters must fail closed on an unknown
    /// input, an immature coinbase, or a stale backend response.
    fn inputs_actionable(&self, _outpoints: &[OutPoint]) -> bool {
        false
    }

    /// Establish every exact input for an already signed transaction. A
    /// competing mempool transaction may be submitted to the node for its
    /// current replacement policy decision. Confirmed spends, unknown facts,
    /// immature coinbases, our own observed transaction, and stale data refuse.
    ///
    /// The default retains the stricter unspent-input policy. An adapter that
    /// permits mempool competitors must independently establish all of these
    /// facts; `input_facts_allow_signed_submission` checks exact coverage and
    /// spender classification, but does not establish freshness or maturity.
    fn inputs_submittable(&self, _txid: &Txid, outpoints: &[OutPoint]) -> bool {
        self.inputs_actionable(outpoints)
    }

    /// Send a transaction, reporting what came back.
    ///
    /// # Errors
    ///
    /// [`BroadcastOutcome::Unknown`] is not a failure and must never be read as
    /// one: a timeout on a broadcast means the transaction may well be in the
    /// mempool, and treating it as "not sent" is how a wallet signs a second
    /// spend of the same coins.
    fn broadcast(&self, transaction: &Transaction) -> BroadcastOutcome;

    /// The live minimum fee rate, in satoshis per 1,000 vbytes: the larger of the minimum
    /// relay fee and the mempool minimum (Electrum `mempool.get_info`, or
    /// `blockchain.relayfee`). Post-quantum tables price their worst-case size at it. An
    /// adapter without a live value reports the default relay minimum, 1 sat/vB.
    fn minimum_fee_rate_sat_per_kvb(&self) -> u64 {
        1_000
    }

    /// The backend's own copy of a transaction it holds, read back after a broadcast so the
    /// wallet shows the fee rate of what the network actually has. `None` if unknown.
    fn transaction(&self, _txid: &Txid) -> Option<Transaction> {
        None
    }
}

/// What a broadcast attempt told us.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BroadcastOutcome {
    /// The node took it.
    Accepted,
    /// The node refused this attempt. Another observation may change its answer.
    Rejected(BroadcastRejectReason),
    /// No answer. Possibly broadcast.
    Unknown,
}

/// Bounded reason supplied by one Bitcoin backend for one rejected attempt.
/// This is diagnostic, never a consensus fact or permission to replace coins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BroadcastRejectReason {
    /// The node reports that the transaction is not final yet.
    NonFinal,
    /// The node reports that its fee policy rejected this attempt.
    FeePolicy,
    /// The node reports conflicting or missing inputs.
    InputsUnavailable,
    /// A definite protocol refusal with no recognized bounded category.
    Other,
}
