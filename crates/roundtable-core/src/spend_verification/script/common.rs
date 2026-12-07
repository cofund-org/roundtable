//! Vocabulary shared by every script flavor.
//!
//! These types describe what a caller works in, not how a script is encoded:
//! which descriptor branch an output sits on, whether the wallet owns it, what
//! a payment does, and what evidence an input was admitted against. They are
//! identical for every flavor, so they are defined once here rather than three
//! times with three incompatible identities.

use std::collections::btree_map::{BTreeMap, Entry};
use std::fmt;

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::{OutPoint, TxOut};

/// The two standard branches in the ranged descriptor pair.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Keychain {
    /// Receive addresses derived through `/0/*`.
    External,
    /// Change addresses derived through `/1/*`.
    Internal,
}

impl Keychain {
    pub(crate) fn index(self) -> u32 {
        match self {
            Self::External => 0,
            Self::Internal => 1,
        }
    }
}

impl fmt::Display for Keychain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::External => formatter.write_str("external"),
            Self::Internal => formatter.write_str("internal"),
        }
    }
}

/// Public account key and complete BIP32 origin used to construct a policy.
///
/// This is a local in-memory construction value. Portable recovery uses the
/// standard descriptor strings returned by [`super::wsh::RangedP2wsh::descriptor`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cosigner {
    pub(crate) master_fingerprint: Fingerprint,
    pub(crate) account_derivation: DerivationPath,
    pub(crate) account_xpub: Xpub,
}

impl Cosigner {
    /// Construct one public cosigner from rust-bitcoin BIP32 values.
    pub fn new(
        master_fingerprint: Fingerprint,
        account_derivation: DerivationPath,
        account_xpub: Xpub,
    ) -> Self {
        Self {
            master_fingerprint,
            account_derivation,
            account_xpub,
        }
    }

    /// Return the master key fingerprint committed by the descriptor origin.
    pub fn master_fingerprint(&self) -> Fingerprint {
        self.master_fingerprint
    }

    /// Return the account-level derivation path committed by the origin.
    pub fn account_derivation(&self) -> &DerivationPath {
        &self.account_derivation
    }

    /// Return the public account extended key.
    pub fn account_xpub(&self) -> Xpub {
        self.account_xpub
    }
}

/// Why an output is or is not attributable to this descriptor pair.
///
/// Output attribution is a review fact, not an admission decision. An ordinary
/// payment with no ownership metadata is [`Self::Foreign`]. Metadata that
/// claims ownership but cannot prove it is reported distinctly so a wallet can
/// present it before asking for signing consent.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OutputOwnership {
    /// The complete origin roster and script identify one wallet output.
    Owned {
        /// Descriptor branch that owns the output.
        keychain: Keychain,
        /// Unhardened child index on that branch.
        derivation_index: u32,
    },
    /// The output carries no non-Taproot BIP32 derivation metadata.
    Foreign,
    /// Key origins do not describe exactly one unhardened branch and index.
    AmbiguousDerivation {
        /// Number of distinct valid branch/index candidates observed.
        candidates: usize,
    },
    /// One position is claimed, but its complete key-origin roster is wrong.
    KeyOriginMismatch,
    /// The origins match, but the output script or optional script metadata is wrong.
    ScriptMismatch,
}

impl OutputOwnership {
    /// Whether this output is proven to belong to the descriptor pair.
    pub fn is_owned(&self) -> bool {
        matches!(self, Self::Owned { .. })
    }

    /// Whether present ownership metadata failed to prove its claim.
    pub fn is_suspicious(&self) -> bool {
        matches!(
            self,
            Self::AmbiguousDerivation { .. } | Self::KeyOriginMismatch | Self::ScriptMismatch
        )
    }
}

/// Exact transaction output and its descriptor-attribution review.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputReview {
    pub(crate) output_index: u32,
    pub(crate) txout: TxOut,
    pub(crate) ownership: OutputOwnership,
}

impl OutputReview {
    /// Return the zero-based transaction output position.
    pub fn output_index(&self) -> u32 {
        self.output_index
    }

    /// Return the exact value and script in the unsigned transaction.
    pub fn txout(&self) -> &TxOut {
        &self.txout
    }

    /// Return the descriptor-attribution result for this output.
    pub fn ownership(&self) -> &OutputOwnership {
        &self.ownership
    }
}

/// Trusted host-wallet evidence for one PSBT input.
///
/// The caller must supply values in PSBT input order from one coherent wallet
/// and chain view. This crate proves that the outpoint, `TxOut`, branch, child
/// index, descriptor script, witness script, and complete key-origin roster all
/// agree. It does **not** determine whether the output is still unspent, whether
/// a coinbase output is mature, or whether the caller's chain view is fresh.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputEvidence {
    pub(crate) input_index: u32,
    pub(crate) outpoint: OutPoint,
    pub(crate) txout: TxOut,
    pub(crate) keychain: Keychain,
    pub(crate) derivation_index: u32,
}

impl InputEvidence {
    /// Construct exact trusted evidence for one input position.
    pub fn new(
        input_index: u32,
        outpoint: OutPoint,
        txout: TxOut,
        keychain: Keychain,
        derivation_index: u32,
    ) -> Self {
        Self {
            input_index,
            outpoint,
            txout,
            keychain,
            derivation_index,
        }
    }

    /// Return the zero-based PSBT input position.
    pub fn input_index(&self) -> u32 {
        self.input_index
    }

    /// Return the exact output spent by the transaction input.
    pub fn outpoint(&self) -> OutPoint {
        self.outpoint
    }

    /// Return the trusted value and script for the spent output.
    pub fn txout(&self) -> &TxOut {
        &self.txout
    }

    /// Return the descriptor branch that owns the spent output.
    pub fn keychain(&self) -> Keychain {
        self.keychain
    }

    /// Return the unhardened descriptor child index of the spent output.
    pub fn derivation_index(&self) -> u32 {
        self.derivation_index
    }
}

/// Exact pre-signing payment facts derived from an admitted PSBT.
///
/// This report grants no signing authority and applies no application limits.
/// The feerate interval uses a conservative maximum 73-byte
/// signature-with-sighash element for every required signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentReview {
    pub(crate) bitcoin_transaction_version: i32,
    pub(crate) absolute_lock_time: u32,
    pub(crate) absolute_lock_time_enabled: bool,
    pub(crate) explicitly_rbf: bool,
    pub(crate) input_sequences: Vec<u32>,
    pub(crate) relative_timelock_input_indices: Vec<u32>,
    pub(crate) maximum_finalized_weight_wu: u64,
    pub(crate) maximum_finalized_vbytes: u64,
    pub(crate) fee_sat: u64,
    pub(crate) minimum_fee_rate_sat_per_kwu: u64,
    pub(crate) maximum_fee_rate_sat_per_kwu: u64,
    pub(crate) outputs: Vec<OutputReview>,
}

impl PaymentReview {
    /// Equality of independently computed transaction facts. Ownership evidence
    /// may improve without changing the transaction or its trusted input fee.
    pub fn same_transaction_facts(&self, other: &Self) -> bool {
        let without_attribution = |review: &Self| {
            let mut review = review.clone();
            for output in &mut review.outputs {
                output.ownership = OutputOwnership::Foreign;
            }
            review
        };
        without_attribution(self) == without_attribution(other)
    }

    /// Return the Bitcoin transaction version.
    pub fn bitcoin_transaction_version(&self) -> i32 {
        self.bitcoin_transaction_version
    }

    /// Return the raw unsigned transaction `nLockTime`.
    pub fn absolute_lock_time(&self) -> u32 {
        self.absolute_lock_time
    }

    /// Whether any sequence enables the transaction's absolute locktime.
    pub fn absolute_lock_time_enabled(&self) -> bool {
        self.absolute_lock_time_enabled
    }

    /// Whether the transaction explicitly signals BIP125 replacement.
    pub fn explicitly_rbf(&self) -> bool {
        self.explicitly_rbf
    }

    /// Return raw input sequence numbers in PSBT input order.
    pub fn input_sequences(&self) -> &[u32] {
        &self.input_sequences
    }

    /// Return input indices carrying an enabled BIP68 relative timelock.
    pub fn relative_timelock_input_indices(&self) -> &[u32] {
        &self.relative_timelock_input_indices
    }

    /// Return the conservative maximum finalized weight in weight units.
    pub fn maximum_finalized_weight_wu(&self) -> u64 {
        self.maximum_finalized_weight_wu
    }

    /// Return the conservative maximum finalized virtual size, rounded up.
    pub fn maximum_finalized_vbytes(&self) -> u64 {
        self.maximum_finalized_vbytes
    }

    /// Return the exact trusted-input-minus-output fee in satoshis.
    pub fn fee_sat(&self) -> u64 {
        self.fee_sat
    }

    /// Return the conservative lower feerate bound in sat/kwu.
    pub fn minimum_fee_rate_sat_per_kwu(&self) -> u64 {
        self.minimum_fee_rate_sat_per_kwu
    }

    /// Return the conservative upper feerate bound in sat/kwu.
    pub fn maximum_fee_rate_sat_per_kwu(&self) -> u64 {
        self.maximum_fee_rate_sat_per_kwu
    }

    /// Return exact output facts in transaction order.
    pub fn outputs(&self) -> &[OutputReview] {
        &self.outputs
    }
}

/// Record a verified signature for one slot, keeping whichever arrived first.
///
/// Two different signatures can both be valid for one signer on one input:
/// signing picks a nonce, and an external signer need not be deterministic.
/// Both were proved against the same baseline, so both finalize to the same
/// transaction; a second one is a witness variant, not a conflict. Keeping the
/// first makes a merge idempotent and independent of the order signatures
/// arrive in, which is what lets holders forward whatever they happen to hold.
///
/// Returns whether the slot was newly filled. Every flavor merges through this,
/// so the rule is one decision rather than one decision per script type.
pub(crate) fn keep_first_verified<K: Ord, V>(
    signatures: &mut BTreeMap<K, V>,
    slot: K,
    signature: V,
) -> bool {
    match signatures.entry(slot) {
        Entry::Vacant(vacant) => {
            vacant.insert(signature);
            true
        }
        Entry::Occupied(_) => false,
    }
}
