use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::mem;
use std::sync::Arc;

pub use crate::spend_verification::script::common::InputEvidence;
pub use crate::spend_verification::script::common::OutputOwnership;
pub use crate::spend_verification::script::common::OutputReview;
pub use crate::spend_verification::script::common::PaymentReview;

use bitcoin::bip32::KeySource;
use bitcoin::ecdsa;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Output as PsbtOutput;
use bitcoin::secp256k1::{Message, PublicKey as SecpPublicKey, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, OutPoint, Psbt, PublicKey, ScriptBuf, Transaction, TxOut, Weight, Witness};
use miniscript::descriptor::{Descriptor, WshInner};

use crate::spend_verification::script::common::keep_first_verified;
use crate::spend_verification::script::wsh::psbt_diff::{psbt_field_loss, PsbtFieldLoss};
use crate::spend_verification::script::wsh::{Keychain, ProfileError, RangedP2wsh};

/// Maximum deterministically serialized size accepted for any PSBT artifact.
///
/// The byte-oriented API applies the bound before parsing untrusted input. An
/// in-memory value must also serialize within the bound before it is cloned
/// into an admitted wrapper. This is an artifact-size invariant, not a mutable
/// relay or application policy.
pub const MAX_ADMITTED_PSBT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum inputs admitted in one unsigned PSBT.
///
/// This bounds per-input descriptor derivation independently from the byte
/// limit. It is a mechanism resource bound, not a relay-policy claim.
pub const MAX_ADMITTED_INPUTS: usize = 256;

/// Maximum outputs admitted in one unsigned PSBT.
///
/// This conservative software-wallet bound limits output-map and transaction
/// allocations independently from the byte limit. It is a mechanism resource
/// bound, not a relay-policy claim.
pub const MAX_ADMITTED_OUTPUTS: usize = 4_096;

/// Maximum partial PSBT artifacts accepted by one combination call.
///
/// The bound permits one artifact for every possible input/signer cell in the
/// supported profile. Identical overlapping artifacts remain idempotent.
pub const MAX_ADMITTED_PARTIAL_PSBTS: usize = MAX_ADMITTED_INPUTS * crate::spend_verification::script::wsh::MAX_SIGNERS;

/// Exact BIP-143 `SIGHASH_ALL` signing task for one admitted input.
///
/// The task is a public, report-only projection of an [`AdmittedPsbt`]. Pair it
/// with the unsigned transaction in [`AdmittedPsbt::psbt`] to review and
/// independently recompute the message. Its previous output remains
/// caller-supplied wallet evidence, so the task proves neither chain freshness
/// nor that the outpoint remains unspent. It contains no private key, conveys
/// no payment consent or signing authority, and adds no data to the ordinary
/// PSBT. The signer-key vector follows `CHECKMULTISIG` script order; each vector
/// position is therefore the corresponding signer slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigningTask {
    input_index: u32,
    outpoint: OutPoint,
    txout: TxOut,
    keychain: Keychain,
    derivation_index: u32,
    witness_script: ScriptBuf,
    signer_keys: Vec<PublicKey>,
    sighash: [u8; 32],
}

impl SigningTask {
    /// Return the zero-based transaction input position.
    pub fn input_index(&self) -> u32 {
        self.input_index
    }

    /// Return the exact transaction outpoint spent by this input.
    pub fn outpoint(&self) -> OutPoint {
        self.outpoint
    }

    /// Return the trusted previous output used to construct the BIP-143 message.
    ///
    /// Admission rechecked this value against the PSBT and descriptor, but it
    /// remains caller-supplied wallet evidence. The task does not prove that
    /// the output is unspent or that the caller's chain view is fresh.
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

    /// Return the exact policy witness script committed by the message.
    pub fn witness_script(&self) -> &ScriptBuf {
        &self.witness_script
    }

    /// Return every derived policy public key in `CHECKMULTISIG` script order.
    ///
    /// The position of each key in this slice is its deterministic signer slot.
    pub fn signer_keys(&self) -> &[PublicKey] {
        &self.signer_keys
    }

    /// Return the exact MDK-computed 32-byte BIP-143 digest.
    pub fn sighash(&self) -> [u8; 32] {
        self.sighash
    }

    /// Return the exact secp256k1 message represented by [`Self::sighash`].
    pub fn message(&self) -> Message {
        Message::from_digest(self.sighash)
    }

    /// Return the only ECDSA sighash type admitted by this profile.
    pub fn sighash_type(&self) -> EcdsaSighashType {
        EcdsaSighashType::All
    }
}

/// Failure to parse, admit, review, construct tasks, combine, or finalize a
/// native-P2WSH PSBT.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PsbtError {
    /// The byte-oriented API received no PSBT bytes.
    #[error("PSBT bytes are empty")]
    EmptyPsbt,
    /// The deterministic PSBT encoding exceeds [`MAX_ADMITTED_PSBT_BYTES`].
    #[error("PSBT length {actual} exceeds maximum {maximum}")]
    PsbtTooLarge {
        /// Observed byte length.
        actual: usize,
        /// Maximum accepted byte length.
        maximum: usize,
    },
    /// PSBT bytes are not a valid BIP-174 artifact.
    #[error("PSBT bytes are malformed")]
    MalformedPsbt,
    /// Valid PSBT data was followed by bytes outside the artifact.
    #[error("PSBT has {trailing} trailing bytes")]
    TrailingBytes {
        /// Number of unconsumed trailing bytes.
        trailing: usize,
    },
    /// An in-memory PSBT does not serialize and parse back to the same value.
    #[error("in-memory PSBT does not round-trip through its deterministic encoding")]
    NonCanonicalInMemoryPsbt,
    /// A global unknown map entry uses a standard or proprietary key type.
    #[error("global unknown map contains reserved key type {key_type:#x}")]
    ReservedGlobalUnknownKey {
        /// Conflicting raw key type.
        key_type: u8,
    },
    /// An input unknown map entry uses a standard or proprietary key type.
    #[error("input {input_index} unknown map contains reserved key type {key_type:#x}")]
    ReservedInputUnknownKey {
        /// Offending input position.
        input_index: u32,
        /// Conflicting raw key type.
        key_type: u8,
    },
    /// An output unknown map entry uses a standard or proprietary key type.
    #[error("output {output_index} unknown map contains reserved key type {key_type:#x}")]
    ReservedOutputUnknownKey {
        /// Offending output position.
        output_index: u32,
        /// Conflicting raw key type.
        key_type: u8,
    },
    /// The PSBT is not version zero.
    #[error("PSBT version {actual} is not version zero")]
    UnsupportedVersion {
        /// Observed PSBT version.
        actual: u32,
    },
    /// The unsigned transaction's no-witness weight exceeds the consensus maximum.
    #[error("unsigned transaction base weight {actual} exceeds consensus maximum {maximum}")]
    TransactionBaseWeightExceeded {
        /// Observed no-witness transaction weight in weight units.
        actual: u64,
        /// Maximum consensus-valid no-witness transaction weight in weight units.
        maximum: u64,
    },
    /// The profile's deterministic maximum finalized weight exceeds consensus.
    #[error("maximum finalized transaction weight {actual} exceeds consensus maximum {maximum}")]
    MaximumFinalizedWeightExceeded {
        /// Modeled maximum finalized transaction weight in weight units.
        actual: u64,
        /// Maximum consensus-valid transaction weight in weight units.
        maximum: u64,
    },
    /// The unsigned transaction exceeds [`MAX_ADMITTED_INPUTS`].
    #[error("input count {actual} exceeds maximum {maximum}")]
    TooManyInputs {
        /// Observed transaction input count.
        actual: usize,
        /// Maximum admitted input count.
        maximum: usize,
    },
    /// The unsigned transaction exceeds [`MAX_ADMITTED_OUTPUTS`].
    #[error("output count {actual} exceeds maximum {maximum}")]
    TooManyOutputs {
        /// Observed transaction output count.
        actual: usize,
        /// Maximum admitted output count.
        maximum: usize,
    },
    /// A payment has no transaction inputs.
    #[error("payment has no transaction inputs")]
    EmptyInputs,
    /// A payment has no transaction outputs.
    #[error("payment has no transaction outputs")]
    EmptyOutputs,
    /// Transaction inputs, PSBT input maps, and evidence differ in count.
    #[error("transaction input count {transaction_inputs}, PSBT input-map count \
                 {psbt_inputs}, and evidence count {evidence_inputs} differ")]
    InputCountMismatch {
        /// Number of unsigned transaction inputs.
        transaction_inputs: usize,
        /// Number of PSBT input maps.
        psbt_inputs: usize,
        /// Number of trusted evidence entries.
        evidence_inputs: usize,
    },
    /// Transaction outputs and PSBT output maps differ in count.
    #[error("transaction output count {transaction_outputs} and PSBT output-map count \
                 {psbt_outputs} differ")]
    OutputCountMismatch {
        /// Number of unsigned transaction outputs.
        transaction_outputs: usize,
        /// Number of PSBT output maps.
        psbt_outputs: usize,
    },
    /// Trusted evidence is not ordered by PSBT input position.
    #[error("input {input_index} has evidence for input {declared_input_index}")]
    EvidenceOutOfOrder {
        /// Position at which the mismatch was observed.
        input_index: u32,
        /// Input index declared by the evidence.
        declared_input_index: u32,
    },
    /// An unsigned transaction input uses the null outpoint.
    #[error("input {input_index} uses the null outpoint")]
    NullOutpoint {
        /// Offending input position.
        input_index: u32,
    },
    /// An unsigned transaction repeats a previous output.
    #[error("input {input_index} repeats an earlier outpoint")]
    DuplicateOutpoint {
        /// Second input position carrying the repeated outpoint.
        input_index: u32,
    },
    /// An unsigned transaction input contains scriptSig or witness data.
    #[error("unsigned transaction input {input_index} contains script or witness state")]
    UnsignedTransactionInputState {
        /// Offending input position.
        input_index: u32,
    },
    /// An input already contains a partial signature or final script.
    #[error("PSBT input {input_index} is already signed or final")]
    SignedInput {
        /// Offending input position.
        input_index: u32,
    },
    /// The transaction outpoint differs from trusted evidence.
    #[error("input {input_index} outpoint differs from evidence")]
    OutpointMismatch {
        /// Offending input position.
        input_index: u32,
    },
    /// A native SegWit input has no witness UTXO.
    #[error("input {input_index} has no witness UTXO")]
    MissingWitnessUtxo {
        /// Offending input position.
        input_index: u32,
    },
    /// The witness UTXO differs from trusted evidence.
    #[error("input {input_index} witness UTXO differs from evidence")]
    WitnessUtxoMismatch {
        /// Offending input position.
        input_index: u32,
    },
    /// An optional non-witness transaction has the wrong transaction ID.
    #[error("input {input_index} non-witness transaction has the wrong transaction ID")]
    NonWitnessUtxoTxidMismatch {
        /// Offending input position.
        input_index: u32,
    },
    /// An optional non-witness transaction has no output at the claimed vout.
    #[error("input {input_index} non-witness transaction has no claimed output")]
    NonWitnessUtxoOutputMissing {
        /// Offending input position.
        input_index: u32,
    },
    /// An optional non-witness transaction's output differs from trusted evidence.
    #[error("input {input_index} non-witness transaction output differs from evidence")]
    NonWitnessUtxoMismatch {
        /// Offending input position.
        input_index: u32,
    },
    /// The trusted input value exceeds Bitcoin's consensus money range.
    #[error("input {input_index} value exceeds MAX_MONEY")]
    InputValueExceedsMaxMoney {
        /// Offending input position.
        input_index: u32,
    },
    /// Summing trusted inputs exceeds Bitcoin's consensus money range.
    #[error("trusted input total exceeds MAX_MONEY at input {input_index}")]
    InputValueTotalExceedsMaxMoney {
        /// Input position at which the range was exceeded.
        input_index: u32,
    },
    /// A transaction output value exceeds Bitcoin's consensus money range.
    #[error("output {output_index} value exceeds MAX_MONEY")]
    OutputValueExceedsMaxMoney {
        /// Offending output position.
        output_index: u32,
    },
    /// Summing transaction outputs exceeds Bitcoin's consensus money range.
    #[error("transaction output total exceeds MAX_MONEY at output {output_index}")]
    OutputValueTotalExceedsMaxMoney {
        /// Output position at which the range was exceeded.
        output_index: u32,
    },
    /// Total transaction outputs exceed the trusted input value.
    #[error("transaction outputs exceed trusted input value")]
    OutputsExceedInputs,
    /// The trusted output script is not the exact derived native-P2WSH script.
    #[error("input {input_index} evidence is not the derived native-P2WSH script")]
    InputScriptMismatch {
        /// Offending input position.
        input_index: u32,
    },
    /// An input omits the exact `sortedmulti` witness script.
    #[error("input {input_index} has no witness script")]
    MissingWitnessScript {
        /// Offending input position.
        input_index: u32,
    },
    /// An input carries a different witness script.
    #[error("input {input_index} has the wrong witness script")]
    WitnessScriptMismatch {
        /// Offending input position.
        input_index: u32,
    },
    /// A native-P2WSH input unexpectedly contains a redeem script.
    #[error("native-P2WSH input {input_index} contains a redeem script")]
    RedeemScriptPresent {
        /// Offending input position.
        input_index: u32,
    },
    /// A native-P2WSH input contains Taproot-only state.
    #[error("native-P2WSH input {input_index} contains Taproot state")]
    TaprootStatePresent {
        /// Offending input position.
        input_index: u32,
    },
    /// An input requests a sighash other than `SIGHASH_ALL`.
    #[error("input {input_index} requests a sighash other than SIGHASH_ALL")]
    UnsupportedSighash {
        /// Offending input position.
        input_index: u32,
    },
    /// An input's complete public-key origin map differs from the policy roster.
    #[error("input {input_index} key origins differ from the policy roster")]
    KeyOriginRosterMismatch {
        /// Offending input position.
        input_index: u32,
    },
    /// Descriptor derivation failed for trusted input evidence.
    #[error("input {input_index} descriptor derivation failed: {source}")]
    ProfileDerivation {
        /// Input whose branch or child could not be derived.
        input_index: u32,
        /// Underlying profile failure.
        source: ProfileError,
    },
    /// An admitted wrapper no longer reproduces under this policy.
    #[error("admitted PSBT does not reproduce under this policy")]
    AdmittedPsbtMismatch,
    /// An input is absent or its BIP-143 `SIGHASH_ALL` message cannot be constructed.
    #[error("input {input_index} BIP-143 SIGHASH_ALL message cannot be constructed")]
    SighashConstruction {
        /// Requested input position.
        input_index: u32,
    },
    /// A candidate PSBT adds no partial signature to the admitted baseline.
    #[error("partial PSBT adds no signature to the admitted baseline")]
    NoSignatureDelta,
    /// A partial PSBT has a structural mutation not covered by a more precise variant.
    #[error("partial PSBT changes a field outside its partial-signature delta")]
    PartialPsbtMutation,
    /// A partial PSBT changes the unsigned transaction.
    #[error("partial PSBT changes the admitted unsigned transaction")]
    PartialUnsignedTransactionMutation,
    /// A partial PSBT changes a global field other than an extension record.
    #[error("partial PSBT changes an admitted global field")]
    PartialGlobalMutation,
    /// A partial PSBT changes one input outside its admitted signatures.
    #[error("partial PSBT input {input_index} changes the admitted baseline outside signatures")]
    PartialInputMutation {
        /// Offending input position.
        input_index: u32,
    },
    /// A partial PSBT changes one output map.
    #[error("partial PSBT output {output_index} changes the admitted baseline")]
    PartialOutputMutation {
        /// Offending output position.
        output_index: u32,
    },
    /// A partial PSBT changes one exact-baseline extension record.
    #[error("partial PSBT extension field changed: {delta}")]
    PartialExtensionField {
        /// Exact record location, raw key, and change classification.
        delta: PsbtFieldLoss,
    },
    /// A partial signature uses a key outside the derived input roster.
    #[error("input {input_index} has a signature for unknown public key {public_key}")]
    UnknownSignatureKey {
        /// Offending input position.
        input_index: u32,
        /// Public key naming the unexpected signature.
        public_key: PublicKey,
    },
    /// A partial signature uses a sighash other than `SIGHASH_ALL`.
    #[error("input {input_index} signature for public key {public_key} uses unsupported \
                 sighash {actual:?}")]
    UnsupportedSignatureSighash {
        /// Offending input position.
        input_index: u32,
        /// Public key naming the signature.
        public_key: PublicKey,
        /// Sighash type encoded by the signature.
        actual: EcdsaSighashType,
    },
    /// A partial signature does not verify for its input and public key.
    #[error("input {input_index} signature for public key {public_key} does not verify")]
    SignatureVerificationFailed {
        /// Offending input position.
        input_index: u32,
        /// Public key naming the invalid signature.
        public_key: PublicKey,
    },
    /// A partial wrapper was admitted against a different exact baseline.
    #[error("partial PSBT contribution {contribution_index} belongs to a different baseline")]
    PartialPsbtBaselineMismatch {
        /// Position of the mismatched contribution in the combination slice.
        contribution_index: usize,
    },
    /// A combination request exceeds [`MAX_ADMITTED_PARTIAL_PSBTS`].
    #[error("partial PSBT count {actual} exceeds maximum {maximum}")]
    TooManyPartialPsbts {
        /// Observed number of partial PSBTs.
        actual: usize,
        /// Maximum accepted number of partial PSBTs.
        maximum: usize,
    },
    /// One input lacks the policy's distinct-key signature quorum.
    #[error("input {input_index} has {actual} distinct signatures but requires {required}")]
    InsufficientSignatureQuorum {
        /// Input position lacking quorum.
        input_index: u32,
        /// Number of distinct verified signature keys present.
        actual: usize,
        /// Number of distinct signature keys required.
        required: usize,
    },
    /// A terminal PSBT changes its unsigned transaction, global map, or map counts.
    #[error("finalized PSBT changes the unsigned transaction, global map, or map counts")]
    FinalizedPsbtMutation,
    /// A terminal PSBT changes an input field outside the admitted finalization forms.
    #[error("finalized PSBT input {input_index} changes a non-final or extension field")]
    FinalizedInputMutation {
        /// Offending input position.
        input_index: u32,
    },
    /// A terminal PSBT changes an output map from its exact admitted baseline.
    #[error("finalized PSBT output {output_index} differs from the admitted baseline")]
    FinalizedOutputMutation {
        /// Offending output position.
        output_index: u32,
    },
    /// A terminal PSBT changes one exact-baseline extension record.
    #[error("finalized PSBT extension field changed: {delta}")]
    FinalizedExtensionField {
        /// Exact record location, raw key, and change classification.
        delta: PsbtFieldLoss,
    },
    /// A terminal native-P2WSH input has no final witness.
    #[error("finalized PSBT input {input_index} has no final witness")]
    MissingFinalWitness {
        /// Offending input position.
        input_index: u32,
    },
    /// A terminal witness has the wrong dummy, threshold, or witness script.
    #[error("finalized native-P2WSH input {input_index} has the wrong witness shape")]
    InvalidFinalWitnessShape {
        /// Offending input position.
        input_index: u32,
    },
    /// A terminal witness contains a malformed ECDSA signature.
    #[error("finalized input {input_index} signature {signature_index} is malformed")]
    MalformedFinalSignature {
        /// Offending input position.
        input_index: u32,
        /// Zero-based signature position within the witness.
        signature_index: u16,
    },
    /// A terminal witness signature does not use `SIGHASH_ALL`.
    #[error("finalized input {input_index} signature {signature_index} uses unsupported \
                 sighash {actual:?}")]
    UnsupportedFinalSignatureSighash {
        /// Offending input position.
        input_index: u32,
        /// Zero-based signature position within the witness.
        signature_index: u16,
        /// Sighash type encoded by the signature.
        actual: EcdsaSighashType,
    },
    /// A terminal witness signature cannot satisfy the next policy key in order.
    #[error("finalized input {input_index} signature {signature_index} does not satisfy \
                 CHECKMULTISIG key ordering")]
    FinalSignatureVerificationFailed {
        /// Offending input position.
        input_index: u32,
        /// Zero-based signature position within the witness.
        signature_index: u16,
    },
    /// A terminal witness differs from deterministic policy finalization.
    #[error("finalized input {input_index} witness differs from deterministic policy finalization")]
    FinalWitnessMismatch {
        /// Offending input position.
        input_index: u32,
    },
    /// Fee or feerate arithmetic overflowed or encountered zero weight.
    #[error("payment review arithmetic overflow or zero weight")]
    ReviewArithmetic,
}

/// An ordinary unsigned PSBT admitted against one ranged descriptor pair.
///
/// The wrapper is deliberately local and non-serializable. [`Self::psbt`] and
/// [`Self::psbt_bytes`] expose the standard artifact that wallets exchange.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedPsbt {
    input_evidence: Vec<InputEvidence>,
    psbt: Psbt,
    psbt_bytes: Arc<[u8]>,
}

impl AdmittedPsbt {
    /// Return the parsed standard PSBT.
    pub fn psbt(&self) -> &Psbt {
        &self.psbt
    }

    /// Return the deterministic normalized PSBTv0 encoding.
    pub fn psbt_bytes(&self) -> &[u8] {
        &self.psbt_bytes
    }

    /// Return the ordered trusted evidence used for admission.
    pub fn input_evidence(&self) -> &[InputEvidence] {
        &self.input_evidence
    }
}

/// A cryptographically verified partial-signature delta over one admitted PSBT.
///
/// This wrapper is local and non-serializable. Its only portable artifact is
/// the ordinary PSBT returned by [`Self::psbt`] or [`Self::psbt_bytes`].
/// Admission proves each reported signature cell against the exact baseline;
/// it does not imply quorum, signer identity, authorization, or finalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedPartialPsbt {
    psbt: Psbt,
    psbt_bytes: Vec<u8>,
    signature_cells: Vec<(u32, PublicKey)>,
    baseline_binding: Arc<[u8]>,
}

impl AdmittedPartialPsbt {
    /// Return the normalized ordinary partially signed PSBT.
    pub fn psbt(&self) -> &Psbt {
        &self.psbt
    }

    /// Return the deterministic normalized PSBTv0 encoding.
    pub fn psbt_bytes(&self) -> &[u8] {
        &self.psbt_bytes
    }

    /// Return every verified `(input index, public key)` signature cell.
    ///
    /// Cells follow input order and then rust-bitcoin public-key map order.
    pub fn signature_cells(&self) -> &[(u32, PublicKey)] {
        &self.signature_cells
    }
}

/// A signature delta taken from a foreign PSBT that shares one baseline's
/// unsigned transaction but not its serialization.
///
/// A peer gossiping a payment sends whatever signatures it happens to hold, so
/// its artifact will not reproduce the receiver's baseline byte for byte the
/// way [`RangedP2wsh::admit_partial_psbt`] requires. This wrapper reports the
/// cells that verified against the receiver's own derived witness scripts and
/// resolved amounts, and how many cells were discarded because they did not.
/// Discarding a bad cell rather than rejecting the artifact is deliberate: one
/// malformed signature from one peer must not deny the payment its good ones.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForeignSignatureDelta {
    delta: AdmittedPartialPsbt,
    discarded_cells: usize,
}

impl ForeignSignatureDelta {
    /// Return the verified delta, bound to the local baseline.
    pub fn delta(&self) -> &AdmittedPartialPsbt {
        &self.delta
    }

    /// Consume the wrapper and return the verified delta.
    #[must_use]
    pub fn into_delta(self) -> AdmittedPartialPsbt {
        self.delta
    }

    /// Return how many signature cells failed verification and were dropped.
    ///
    /// A non-zero count is worth surfacing: it means a roster member sent
    /// something that did not verify against this wallet's own view.
    pub fn discarded_cells(&self) -> usize {
        self.discarded_cells
    }
}

/// A terminal native-P2WSH PSBT admitted against one exact unsigned baseline.
///
/// This wrapper is local and non-serializable. The portable artifact remains
/// the ordinary PSBT returned by [`Self::psbt`] or [`Self::psbt_bytes`].
/// Admission proves the threshold signatures and their `CHECKMULTISIG` order
/// independently for every input; it does not authenticate their transport
/// sender, authorize the payment, broadcast, or establish chain acceptance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedFinalizedPsbt {
    psbt: Psbt,
    psbt_bytes: Vec<u8>,
    input_signer_keys: Vec<Vec<PublicKey>>,
}

impl AdmittedFinalizedPsbt {
    /// Return the normalized ordinary terminal PSBT.
    pub fn psbt(&self) -> &Psbt {
        &self.psbt
    }

    /// Return the deterministic normalized PSBTv0 encoding.
    pub fn psbt_bytes(&self) -> &[u8] {
        &self.psbt_bytes
    }

    /// Return the verified policy public keys selected for each input.
    ///
    /// The outer vector follows input order. Each inner vector follows witness
    /// order and contains exactly the policy threshold of distinct keys.
    pub fn input_signer_keys(&self) -> &[Vec<PublicKey>] {
        &self.input_signer_keys
    }

    /// Extract the fully signed transaction from this admitted terminal PSBT.
    ///
    /// Terminal admission has already proved the exact final fields and the
    /// baseline admission has already checked Bitcoin's consensus money range
    /// and `outputs <= inputs`. Extraction therefore only copies the admitted
    /// final scriptSig and witness into the unsigned transaction. It
    /// deliberately does not apply rust-bitcoin's separate default maximum
    /// fee-rate policy; applications must authorize [`PaymentReview`] before
    /// signing and independently decide whether to broadcast.
    pub fn extract_transaction(&self) -> Transaction {
        self.psbt.clone().extract_tx_unchecked_fee_rate()
    }
}

struct ExpectedPosition {
    script_pubkey: ScriptBuf,
    witness_script: ScriptBuf,
    key_origins: BTreeMap<SecpPublicKey, KeySource>,
    signer_keys: BTreeSet<PublicKey>,
}

/// Review-local descriptor derivations keyed by the exact claimed position.
///
/// `None` is retained as deliberately as a successful position. Descriptor
/// derivation is deterministic for one validated policy, so retrying a failed
/// child during the same review would only repeat work without changing the
/// output classification.
#[derive(Default)]
struct OutputAttributionCache {
    positions: BTreeMap<(Keychain, u32), Option<ExpectedPosition>>,
    #[cfg(test)]
    derivations: usize,
}

impl OutputAttributionCache {
    fn expected_position(
        &mut self,
        policy: &RangedP2wsh,
        keychain: Keychain,
        derivation_index: u32,
    ) -> Option<&ExpectedPosition> {
        let position = (keychain, derivation_index);
        match self.positions.entry(position) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut().as_ref(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                #[cfg(test)]
                {
                    self.derivations += 1;
                }
                entry
                    .insert(policy.expected_position(keychain, derivation_index).ok())
                    .as_ref()
            }
        }
    }

    #[cfg(test)]
    fn derivations(&self) -> usize {
        self.derivations
    }
}

impl RangedP2wsh {
    /// Admit one ordinary unsigned PSBTv0 against trusted ordered input evidence.
    ///
    /// Admission enforces descriptor and consensus-mechanism invariants only.
    /// It does not query chain state, authorize a fee or destination, apply
    /// relay-policy limits, sign, merge, finalize, or add proprietary records.
    /// Unknown and proprietary fields are preserved in the returned PSBT.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError`] when the PSBT shape, unsigned state, base or
    /// maximum finalized weight, trusted prevouts, scripts, sighash, or
    /// complete key origins do not agree.
    pub fn admit_psbt(
        &self,
        psbt: &Psbt,
        input_evidence: &[InputEvidence],
    ) -> Result<AdmittedPsbt, PsbtError> {
        validate_psbt_shape(psbt, input_evidence)?;
        validate_unsigned_transaction_state(psbt)?;
        validate_transaction_base_weight(&psbt.unsigned_tx)?;
        validate_unknown_key_domains(psbt)?;
        let psbt_bytes = psbt.serialize();
        validate_canonical_in_memory(psbt, &psbt_bytes)?;
        self.validate_psbt(psbt, input_evidence)?;
        validate_maximum_finalized_weight(maximum_finalized_weight(psbt, self.threshold())?)?;
        Ok(AdmittedPsbt {
            input_evidence: input_evidence.to_vec(),
            psbt: psbt.clone(),
            psbt_bytes: Arc::from(psbt_bytes),
        })
    }

    /// Parse and admit one bounded ordinary PSBTv0 byte string.
    ///
    /// Valid map orderings normalize to rust-bitcoin's deterministic
    /// serialization. Unknown and proprietary key-value pairs are retained.
    /// Before parser normalization, every map must use canonical CompactSize
    /// semantic key types and canonical proprietary identifier/subtype fields.
    /// Semantically default PSBTv0 fields, such as an explicitly encoded global
    /// version zero, may normalize in addition to map ordering.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError`] for empty, oversized, malformed, or inadmissible
    /// input.
    pub fn admit_psbt_bytes(
        &self,
        psbt_bytes: &[u8],
        input_evidence: &[InputEvidence],
    ) -> Result<AdmittedPsbt, PsbtError> {
        let psbt = parse_bounded_psbt(psbt_bytes)?;
        self.admit_psbt(&psbt, input_evidence)
    }

    /// Reconstruct an unsigned wallet baseline from independently resolved
    /// inputs and verified descriptor positions. Intended for replicated wallet
    /// artifacts; strict generic PSBT admission remains available separately.
    /// Peer metadata supplies bounded candidate positions, never ownership.
    /// Signatures must subsequently pass `admit_foreign_signature_delta`.
    pub fn reconstruct_psbt_bytes(
        &self,
        bytes: &[u8],
        input_evidence: &[InputEvidence],
        local_outputs: &[Option<(Keychain, u32)>],
    ) -> Result<AdmittedPsbt, PsbtError> {
        let from = parse_bounded_psbt(bytes)?;
        validate_psbt_shape(&from, input_evidence)?;
        validate_unsigned_transaction_state(&from)?;
        validate_unknown_key_domains(&from)?;
        if local_outputs.len() != from.outputs.len() {
            return Err(PsbtError::MalformedPsbt);
        }
        let mut rebuilt = Psbt::from_unsigned_tx(from.unsigned_tx.clone())
            .map_err(|_| PsbtError::MalformedPsbt)?;
        for (position, ((input, original), evidence)) in rebuilt
            .inputs
            .iter_mut()
            .zip(&from.inputs)
            .zip(input_evidence)
            .enumerate()
        {
            let input_index = position_u32(position);
            // An explicit unsupported commitment cannot be silently converted
            // to ALL while rebuilding unrelated metadata.
            if original
                .sighash_type
                .is_some_and(|s| s != EcdsaSighashType::All.into())
            {
                return Err(PsbtError::UnsupportedSighash { input_index });
            }
            if original
                .witness_utxo
                .as_ref()
                .is_some_and(|coin| coin != &evidence.txout)
            {
                return Err(PsbtError::WitnessUtxoMismatch { input_index });
            }
            if let Some(parent) = &original.non_witness_utxo {
                if parent.compute_txid() != evidence.outpoint.txid {
                    return Err(PsbtError::NonWitnessUtxoTxidMismatch { input_index });
                }
                if parent.output.get(evidence.outpoint.vout as usize) != Some(&evidence.txout) {
                    return Err(PsbtError::NonWitnessUtxoMismatch { input_index });
                }
            }
            let expected = self
                .expected_position(evidence.keychain, evidence.derivation_index)
                .map_err(|source| PsbtError::ProfileDerivation {
                    input_index,
                    source,
                })?;
            input.witness_utxo = Some(evidence.txout.clone());
            input.witness_script = Some(expected.witness_script);
            input.bip32_derivation = expected.key_origins;
        }
        for (position, ((output, original), txout)) in rebuilt
            .outputs
            .iter_mut()
            .zip(&from.outputs)
            .zip(&from.unsigned_tx.output)
            .enumerate()
        {
            let local = local_outputs[position];
            let mut candidates = BTreeSet::new();
            // One claimed position across the hint roster is enough to test.
            // Many conflicting paths do not amplify expensive derivation work.
            for (_, path) in original.bip32_derivation.values() {
                let path = path.as_ref();
                if path.len() < 2 {
                    continue;
                }
                let branch = u32::from(path[path.len() - 2]);
                let index = u32::from(path[path.len() - 1]);
                if branch <= 1 && index < 1 << 31 {
                    candidates.insert((branch, index));
                }
                if candidates.len() > 1 {
                    break;
                }
            }
            let hinted = (candidates.len() == 1)
                .then(|| *candidates.first().expect("one candidate"))
                .map(|(branch, index)| {
                    (
                        if branch == 0 {
                            Keychain::External
                        } else {
                            Keychain::Internal
                        },
                        index,
                    )
                });
            for (keychain, index) in local.into_iter().chain(hinted) {
                let Ok(expected) = self.expected_position(keychain, index) else {
                    continue;
                };
                if expected.script_pubkey != txout.script_pubkey {
                    continue;
                }
                output.witness_script = Some(expected.witness_script);
                output.bip32_derivation = expected.key_origins;
                break;
            }
        }
        self.admit_psbt(&rebuilt, input_evidence)
    }

    /// Produce the exact BIP-143 `SIGHASH_ALL` task for one admitted input.
    ///
    /// The admitted wrapper is revalidated against this policy before the task
    /// is derived. The returned value reports the policy key slots, witness
    /// script, descriptor position, trusted previous output, and message; it
    /// grants no authority and performs no signing.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError::AdmittedPsbtMismatch`] if the wrapper does not
    /// reproduce under this descriptor pair, or
    /// [`PsbtError::SighashConstruction`] if the input is absent or its message
    /// cannot be constructed.
    pub fn signing_task(
        &self,
        admitted: &AdmittedPsbt,
        input_index: u32,
    ) -> Result<SigningTask, PsbtError> {
        self.validate_admitted_wrapper(admitted)?;
        let position = usize::try_from(input_index)
            .map_err(|_| PsbtError::SighashConstruction { input_index })?;
        if position >= admitted.input_evidence.len() {
            return Err(PsbtError::SighashConstruction { input_index });
        }
        let mut sighash_cache = SighashCache::new(&admitted.psbt.unsigned_tx);
        self.build_signing_task(admitted, position, &mut sighash_cache)
    }

    /// Produce exact BIP-143 `SIGHASH_ALL` tasks for every admitted input.
    ///
    /// Tasks follow transaction input order and contain the full policy-key
    /// roster in `CHECKMULTISIG` script order. The wrapper is revalidated once
    /// before any task is returned.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError::AdmittedPsbtMismatch`] if the wrapper does not
    /// reproduce under this descriptor pair, or a derivation/message failure
    /// identifying the affected input.
    pub fn signing_tasks(&self, admitted: &AdmittedPsbt) -> Result<Vec<SigningTask>, PsbtError> {
        self.validate_admitted_wrapper(admitted)?;
        let mut sighash_cache = SighashCache::new(&admitted.psbt.unsigned_tx);
        (0..admitted.input_evidence.len())
            .map(|position| self.build_signing_task(admitted, position, &mut sighash_cache))
            .collect()
    }

    /// Validate a signature-only PSBT delta over an admitted baseline.
    ///
    /// The candidate must preserve the unsigned transaction and every global,
    /// input, and output record exactly while adding a nonempty set of
    /// policy-key ECDSA `SIGHASH_ALL` partial signatures. Different inputs may
    /// carry different signer subsets. Admission verifies signatures but does
    /// not require quorum, authenticate a signer, or finalize the PSBT.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError`] if the baseline no longer reproduces under this
    /// policy, the candidate is oversized or noncanonical in memory, any field
    /// outside `partial_sigs` changes, or any signature key, sighash, or
    /// cryptographic proof is invalid.
    pub fn admit_partial_psbt(
        &self,
        admitted: &AdmittedPsbt,
        partial_psbt: &Psbt,
    ) -> Result<AdmittedPartialPsbt, PsbtError> {
        let partial_psbt_bytes = partial_psbt.serialize();
        self.admit_partial_psbt_parts(admitted, partial_psbt.clone(), partial_psbt_bytes)
    }

    /// Admit the signature cells of a foreign PSBT over this exact baseline.
    ///
    /// [`Self::admit_partial_psbt`] requires the sender's artifact,
    /// minus its signatures, to reproduce the baseline byte for byte. That is
    /// the right rule for a delta minted against a known baseline, and the
    /// wrong one for gossip, where every holder forwards the combination it
    /// currently has. This entry point requires only that the unsigned
    /// transaction match, which is what actually binds a signature: the
    /// SIGHASH_ALL digest commits to that transaction, so a cell cannot be
    /// moved to any other payment.
    ///
    /// Every cell is verified against this policy's own derived witness script
    /// and its own resolved input amount, never against a field the sender
    /// supplied. Cells that fail are counted and dropped; the returned delta
    /// carries only cells this wallet proved for itself, and no field of the
    /// foreign artifact other than its signatures is ever adopted.
    ///
    /// A delta with no new cells is a normal outcome, not an error: a peer
    /// echoing back signatures already held returns an empty delta.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError`] for empty, oversized, malformed, or non-version-0
    /// input, for reserved unknown key domains, and for an artifact whose
    /// unsigned transaction is not the baseline's.
    pub fn admit_foreign_signature_delta(
        &self,
        admitted: &AdmittedPsbt,
        foreign_psbt_bytes: &[u8],
    ) -> Result<ForeignSignatureDelta, PsbtError> {
        let foreign = parse_bounded_psbt(foreign_psbt_bytes)?;
        validate_artifact_size(&foreign.serialize())?;
        if foreign.version != 0 {
            return Err(PsbtError::UnsupportedVersion {
                actual: foreign.version,
            });
        }
        validate_unknown_key_domains(&foreign)?;
        self.validate_admitted_wrapper(admitted)?;
        if foreign.unsigned_tx != admitted.psbt.unsigned_tx
            || foreign.inputs.len() != admitted.input_evidence.len()
        {
            return Err(PsbtError::PartialUnsignedTransactionMutation);
        }

        let secp = Secp256k1::verification_only();
        let mut sighash_cache = SighashCache::new(&admitted.psbt.unsigned_tx);
        let mut merged = admitted.psbt.clone();
        let mut signature_cells = Vec::new();
        let mut discarded_cells = 0_usize;

        for (position, (input, evidence)) in foreign
            .inputs
            .iter()
            .zip(&admitted.input_evidence)
            .enumerate()
        {
            let input_index = position_u32(position);
            let expected = self
                .expected_position(evidence.keychain, evidence.derivation_index)
                .map_err(|source| PsbtError::ProfileDerivation {
                    input_index,
                    source,
                })?;
            for (public_key, signature) in &input.partial_sigs {
                if !expected.signer_keys.contains(public_key)
                    || signature.sighash_type != EcdsaSighashType::All
                {
                    discarded_cells = discarded_cells.saturating_add(1);
                    continue;
                }
                let Ok(sighash) = sighash_cache.p2wsh_signature_hash(
                    position,
                    &expected.witness_script,
                    evidence.txout.value,
                    EcdsaSighashType::All,
                ) else {
                    discarded_cells = discarded_cells.saturating_add(1);
                    continue;
                };
                let message = Message::from_digest(sighash.to_byte_array());
                if secp
                    .verify_ecdsa(&message, &signature.signature, &public_key.inner)
                    .is_err()
                {
                    discarded_cells = discarded_cells.saturating_add(1);
                    continue;
                }
                let target = merged
                    .inputs
                    .get_mut(position)
                    .ok_or(PsbtError::PartialUnsignedTransactionMutation)?;
                if keep_first_verified(&mut target.partial_sigs, *public_key, *signature) {
                    signature_cells.push((input_index, *public_key));
                }
            }
        }

        let psbt_bytes = merged.serialize();
        validate_artifact_size(&psbt_bytes)?;
        Ok(ForeignSignatureDelta {
            delta: AdmittedPartialPsbt {
                psbt: merged,
                psbt_bytes,
                signature_cells,
                baseline_binding: Arc::clone(&admitted.psbt_bytes),
            },
            discarded_cells,
        })
    }

    /// Merge verified partial PSBTs without requiring a threshold.
    ///
    /// While signature collection is in progress, a holder merges the verified
    /// cells it has received so far. A table where members sign when they see a
    /// payment rather than in turn produces exactly that -- two holders sign
    /// independently, each ends up with one cell, and neither can reach the
    /// threshold unless the two can be added together first.
    ///
    /// Cells are merged in argument order. Passing the stored contribution
    /// first preserves its verified signatures when a new contribution arrives.
    ///
    /// The result asserts nothing about quorum. It does not need to: every
    /// finalize path checks the threshold itself, so a merge that is short of
    /// it cannot be finalized whether it is passed as this wrapper or unwrapped
    /// through [`AdmittedPartialPsbt::psbt`].
    ///
    /// An empty slice returns the empty delta over the baseline, which is what
    /// a holder that has seen no signatures yet is holding.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError`] if the artifact count exceeds
    /// [`MAX_ADMITTED_PARTIAL_PSBTS`], the baseline no longer reproduces, a
    /// wrapper belongs to another baseline, or the merged PSBT exceeds the
    /// artifact-size bound.
    pub fn merge_partial_psbts(
        &self,
        admitted: &AdmittedPsbt,
        partial_psbts: &[AdmittedPartialPsbt],
    ) -> Result<AdmittedPartialPsbt, PsbtError> {
        let merged = self.merge_parts(admitted, partial_psbts)?;
        let psbt_bytes = merged.serialize();
        validate_artifact_size(&psbt_bytes)?;
        if strip_partial_signatures(&merged).serialize() != admitted.psbt_bytes.as_ref() {
            return Err(PsbtError::PartialPsbtMutation);
        }

        // Read back off the merged artifact rather than accumulated as cells
        // were inserted, so the reported order is the documented one -- input
        // order, then public-key map order -- however the contributions
        // arrived.
        //
        // This makes the reported cells order-independent. It does not make the
        // bytes so: where two contributions carry different valid signatures
        // for one slot, keep-first retains whichever came first, so holders
        // that saw them in opposite orders hold the same cells and different
        // bytes. That is the same payment either way, and is why a table agrees
        // on a transaction identifier rather than on an artifact.
        let mut signature_cells = Vec::new();
        for (position, input) in merged.inputs.iter().enumerate() {
            for public_key in input.partial_sigs.keys() {
                signature_cells.push((position_u32(position), *public_key));
            }
        }

        Ok(AdmittedPartialPsbt {
            psbt: merged,
            psbt_bytes,
            signature_cells,
            baseline_binding: Arc::clone(&admitted.psbt_bytes),
        })
    }

    /// Insert every contribution's cells into a clone of the baseline.
    ///
    /// The shared half of combination and merging: everything both do before
    /// they differ on whether a threshold is required.
    fn merge_parts(
        &self,
        admitted: &AdmittedPsbt,
        partial_psbts: &[AdmittedPartialPsbt],
    ) -> Result<Psbt, PsbtError> {
        if partial_psbts.len() > MAX_ADMITTED_PARTIAL_PSBTS {
            return Err(PsbtError::TooManyPartialPsbts {
                actual: partial_psbts.len(),
                maximum: MAX_ADMITTED_PARTIAL_PSBTS,
            });
        }
        self.validate_admitted_wrapper(admitted)?;

        let mut combined = admitted.psbt.clone();
        for (contribution_index, partial) in partial_psbts.iter().enumerate() {
            if partial.baseline_binding.as_ref() != admitted.psbt_bytes.as_ref() {
                return Err(PsbtError::PartialPsbtBaselineMismatch { contribution_index });
            }
            for (input_index, public_key) in &partial.signature_cells {
                let position = usize::try_from(*input_index)
                    .map_err(|_| PsbtError::PartialPsbtBaselineMismatch { contribution_index })?;
                let signature = partial
                    .psbt
                    .inputs
                    .get(position)
                    .and_then(|input| input.partial_sigs.get(public_key))
                    .ok_or(PsbtError::PartialPsbtBaselineMismatch { contribution_index })?;
                let target = combined
                    .inputs
                    .get_mut(position)
                    .ok_or(PsbtError::PartialPsbtBaselineMismatch { contribution_index })?;
                keep_first_verified(&mut target.partial_sigs, *public_key, *signature);
            }
        }
        Ok(combined)
    }

    /// Revalidate and deterministically finalize one combined partial PSBT.
    ///
    /// The candidate must be an exact, nonempty, cryptographically verified
    /// signature-only delta over `admitted`, and every input must independently
    /// reach the policy threshold. Each witness uses the first threshold
    /// signatures in sortedmulti script order. Input UTXOs, unknown and
    /// proprietary records, and all output maps are preserved.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError`] if the candidate is not an exact signature-only
    /// delta, any signature is invalid, an input lacks quorum, the terminal
    /// PSBT exceeds [`MAX_ADMITTED_PSBT_BYTES`], or the deterministic result
    /// cannot be admitted as the exact terminal form.
    pub fn finalize_combined_psbt(
        &self,
        admitted: &AdmittedPsbt,
        combined: &Psbt,
    ) -> Result<AdmittedFinalizedPsbt, PsbtError> {
        let finalized = self.deterministic_finalized_psbt(admitted, combined)?;
        let finalized_bytes = finalized.serialize();
        self.admit_finalized_psbt_parts(admitted, finalized, finalized_bytes)
    }

    fn deterministic_finalized_psbt(
        &self,
        admitted: &AdmittedPsbt,
        combined: &Psbt,
    ) -> Result<Psbt, PsbtError> {
        let verified = self.admit_partial_psbt(admitted, combined)?;
        let required = usize::from(self.threshold());
        let mut finalized = admitted.psbt.clone();

        for (position, ((input, evidence), target)) in verified
            .psbt
            .inputs
            .iter()
            .zip(&admitted.input_evidence)
            .zip(&mut finalized.inputs)
            .enumerate()
        {
            let input_index = position_u32(position);
            let expected = self
                .expected_position(evidence.keychain, evidence.derivation_index)
                .map_err(|source| PsbtError::ProfileDerivation {
                    input_index,
                    source,
                })?;
            let mut ordered_keys = expected.signer_keys.into_iter().collect::<Vec<_>>();
            ordered_keys.sort_unstable_by_key(|public_key| public_key.inner.serialize());
            let selected = ordered_keys
                .iter()
                .filter_map(|public_key| {
                    input
                        .partial_sigs
                        .get(public_key)
                        .map(|signature| (*public_key, *signature))
                })
                .take(required)
                .collect::<Vec<_>>();
            if selected.len() < required {
                return Err(PsbtError::InsufficientSignatureQuorum {
                    input_index,
                    actual: input.partial_sigs.len(),
                    required,
                });
            }

            let mut witness_items = Vec::with_capacity(required + 2);
            witness_items.push(Vec::new());
            witness_items.extend(selected.iter().map(|(_, signature)| signature.to_vec()));
            witness_items.push(expected.witness_script.as_bytes().to_vec());

            let original = mem::take(target);
            target.non_witness_utxo = original.non_witness_utxo;
            target.witness_utxo = original.witness_utxo;
            target.final_script_witness = Some(Witness::from_slice(&witness_items));
            target.proprietary = original.proprietary;
            target.unknown = original.unknown;
        }
        let finalized_bytes = finalized.serialize();
        if finalized_bytes.len() > MAX_ADMITTED_PSBT_BYTES {
            return Err(PsbtError::PsbtTooLarge {
                actual: finalized_bytes.len(),
                maximum: MAX_ADMITTED_PSBT_BYTES,
            });
        }
        Ok(finalized)
    }

    /// Derive exact pre-signing facts from an admitted payment.
    ///
    /// The admitted value is revalidated against this policy, which also
    /// prevents using a wrapper admitted under another descriptor pair. The
    /// result reports fee, weight, locktime, RBF, sequence, relative-lock, and
    /// output-attribution facts without granting signing authority.
    ///
    /// # Errors
    ///
    /// Returns [`PsbtError`] if the wrapper does not reproduce under this
    /// policy or review arithmetic fails.
    pub fn review_payment(&self, admitted: &AdmittedPsbt) -> Result<PaymentReview, PsbtError> {
        let reproduced = self.admit_psbt(&admitted.psbt, &admitted.input_evidence)?;
        if reproduced.psbt_bytes != admitted.psbt_bytes {
            return Err(PsbtError::AdmittedPsbtMismatch);
        }

        let transaction = &admitted.psbt.unsigned_tx;
        let total_input_sat =
            admitted
                .input_evidence
                .iter()
                .try_fold(0_u64, |total, evidence| {
                    total
                        .checked_add(evidence.txout.value.to_sat())
                        .ok_or(PsbtError::ReviewArithmetic)
                })?;
        let total_output_sat = transaction.output.iter().try_fold(0_u64, |total, output| {
            total
                .checked_add(output.value.to_sat())
                .ok_or(PsbtError::ReviewArithmetic)
        })?;
        let fee_sat = total_input_sat
            .checked_sub(total_output_sat)
            .ok_or(PsbtError::ReviewArithmetic)?;
        let maximum_finalized_weight = maximum_finalized_weight(&admitted.psbt, self.threshold())?;
        validate_maximum_finalized_weight(maximum_finalized_weight)?;
        let unsigned_weight = transaction.weight();
        let minimum_fee_rate_sat_per_kwu = fee_rate_floor(fee_sat, maximum_finalized_weight)?;
        let maximum_fee_rate_sat_per_kwu = fee_rate_ceil(fee_sat, unsigned_weight)?;
        let input_sequences = transaction
            .input
            .iter()
            .map(|input| input.sequence.0)
            .collect::<Vec<_>>();
        let relative_timelock_input_indices = (transaction.version.0 >= 2)
            .then(|| {
                transaction
                    .input
                    .iter()
                    .enumerate()
                    .filter_map(|(input_index, input)| {
                        input
                            .sequence
                            .is_relative_lock_time()
                            .then_some(position_u32(input_index))
                    })
                    .collect()
            })
            .unwrap_or_default();
        // One admitted artifact is bounded by 2 MiB, 4,096 outputs, and a
        // 20-signer roster. Cache exact claimed positions for this review so
        // repeated change claims do not repeat full descriptor derivation.
        let mut output_attribution_cache = OutputAttributionCache::default();
        let outputs = transaction
            .output
            .iter()
            .zip(&admitted.psbt.outputs)
            .enumerate()
            .map(|(output_index, (txout, psbt_output))| OutputReview {
                output_index: position_u32(output_index),
                txout: txout.clone(),
                ownership: self.classify_output(txout, psbt_output, &mut output_attribution_cache),
            })
            .collect();

        Ok(PaymentReview {
            bitcoin_transaction_version: transaction.version.0,
            absolute_lock_time: transaction.lock_time.to_consensus_u32(),
            absolute_lock_time_enabled: transaction.is_lock_time_enabled(),
            explicitly_rbf: transaction.is_explicitly_rbf(),
            input_sequences,
            relative_timelock_input_indices,
            maximum_finalized_weight_wu: maximum_finalized_weight.to_wu(),
            maximum_finalized_vbytes: maximum_finalized_weight.to_vbytes_ceil(),
            fee_sat,
            minimum_fee_rate_sat_per_kwu,
            maximum_fee_rate_sat_per_kwu,
            outputs,
        })
    }

    fn admit_partial_psbt_parts(
        &self,
        admitted: &AdmittedPsbt,
        partial_psbt: Psbt,
        partial_psbt_bytes: Vec<u8>,
    ) -> Result<AdmittedPartialPsbt, PsbtError> {
        validate_artifact_size(&partial_psbt_bytes)?;
        if partial_psbt.version != 0 {
            return Err(PsbtError::UnsupportedVersion {
                actual: partial_psbt.version,
            });
        }
        validate_unknown_key_domains(&partial_psbt)?;
        validate_canonical_in_memory(&partial_psbt, &partial_psbt_bytes)?;
        self.validate_admitted_wrapper(admitted)?;

        let stripped = strip_partial_signatures(&partial_psbt);
        if stripped.serialize() != admitted.psbt_bytes.as_ref() {
            return Err(classify_partial_mutation(&admitted.psbt, &stripped));
        }

        let secp = Secp256k1::verification_only();
        let mut sighash_cache = SighashCache::new(&admitted.psbt.unsigned_tx);
        let mut signature_cells = Vec::new();
        for (position, (input, evidence)) in partial_psbt
            .inputs
            .iter()
            .zip(&admitted.input_evidence)
            .enumerate()
        {
            let input_index = position_u32(position);
            let expected = self
                .expected_position(evidence.keychain, evidence.derivation_index)
                .map_err(|source| PsbtError::ProfileDerivation {
                    input_index,
                    source,
                })?;
            for (public_key, signature) in &input.partial_sigs {
                if !expected.signer_keys.contains(public_key) {
                    return Err(PsbtError::UnknownSignatureKey {
                        input_index,
                        public_key: *public_key,
                    });
                }
                if signature.sighash_type != EcdsaSighashType::All {
                    return Err(PsbtError::UnsupportedSignatureSighash {
                        input_index,
                        public_key: *public_key,
                        actual: signature.sighash_type,
                    });
                }
                let sighash = sighash_cache
                    .p2wsh_signature_hash(
                        position,
                        &expected.witness_script,
                        evidence.txout.value,
                        EcdsaSighashType::All,
                    )
                    .map_err(|_| PsbtError::SignatureVerificationFailed {
                        input_index,
                        public_key: *public_key,
                    })?;
                let message = Message::from_digest(sighash.to_byte_array());
                secp.verify_ecdsa(&message, &signature.signature, &public_key.inner)
                    .map_err(|_| PsbtError::SignatureVerificationFailed {
                        input_index,
                        public_key: *public_key,
                    })?;
                signature_cells.push((input_index, *public_key));
            }
        }
        if signature_cells.is_empty() {
            return Err(PsbtError::NoSignatureDelta);
        }

        Ok(AdmittedPartialPsbt {
            psbt: partial_psbt,
            psbt_bytes: partial_psbt_bytes,
            signature_cells,
            baseline_binding: Arc::clone(&admitted.psbt_bytes),
        })
    }

    fn admit_finalized_psbt_parts(
        &self,
        admitted: &AdmittedPsbt,
        mut finalized_psbt: Psbt,
        finalized_psbt_bytes: Vec<u8>,
    ) -> Result<AdmittedFinalizedPsbt, PsbtError> {
        validate_artifact_size(&finalized_psbt_bytes)?;
        if finalized_psbt.version != 0 {
            return Err(PsbtError::UnsupportedVersion {
                actual: finalized_psbt.version,
            });
        }
        validate_unknown_key_domains(&finalized_psbt)?;
        validate_canonical_in_memory(&finalized_psbt, &finalized_psbt_bytes)?;
        self.validate_admitted_wrapper(admitted)?;

        for input in &mut finalized_psbt.inputs {
            if input
                .final_script_sig
                .as_ref()
                .is_some_and(|script| script.is_empty())
            {
                input.final_script_sig = None;
            }
        }
        let finalized_psbt_bytes = finalized_psbt.serialize();
        if finalized_psbt.inputs.len() != admitted.psbt.inputs.len()
            || finalized_psbt.outputs.len() != admitted.psbt.outputs.len()
        {
            return Err(PsbtError::FinalizedPsbtMutation);
        }
        if let Some(delta) = psbt_field_loss(&admitted.psbt, &finalized_psbt)
            .into_iter()
            .next()
        {
            return Err(PsbtError::FinalizedExtensionField { delta });
        }

        let mut baseline_scoped_candidate = finalized_psbt.clone();
        baseline_scoped_candidate.inputs = admitted.psbt.inputs.clone();
        baseline_scoped_candidate.outputs = admitted.psbt.outputs.clone();
        if baseline_scoped_candidate.serialize() != admitted.psbt_bytes.as_ref() {
            return Err(PsbtError::FinalizedPsbtMutation);
        }

        for (position, (baseline_output, finalized_output)) in admitted
            .psbt
            .outputs
            .iter()
            .zip(&finalized_psbt.outputs)
            .enumerate()
        {
            let output_index = position_u32(position);
            if finalized_output != baseline_output {
                return Err(PsbtError::FinalizedOutputMutation { output_index });
            }
        }

        let secp = Secp256k1::verification_only();
        let mut sighash_cache = SighashCache::new(&admitted.psbt.unsigned_tx);
        let mut reconstructed = admitted.psbt.clone();
        let mut input_signer_keys = Vec::with_capacity(finalized_psbt.inputs.len());
        for (position, ((baseline_input, finalized_input), evidence)) in admitted
            .psbt
            .inputs
            .iter()
            .zip(&finalized_psbt.inputs)
            .zip(&admitted.input_evidence)
            .enumerate()
        {
            let input_index = position_u32(position);
            let final_witness = finalized_input
                .final_script_witness
                .as_ref()
                .ok_or(PsbtError::MissingFinalWitness { input_index })?;
            if finalized_input.non_witness_utxo != baseline_input.non_witness_utxo
                || finalized_input.witness_utxo != baseline_input.witness_utxo
                || !finalized_input.partial_sigs.is_empty()
                || finalized_input.final_script_sig.is_some()
                || finalized_input.tap_key_sig.is_some()
                || !finalized_input.tap_script_sigs.is_empty()
                || !finalized_input.tap_scripts.is_empty()
                || !finalized_input.tap_key_origins.is_empty()
                || finalized_input.tap_internal_key.is_some()
                || finalized_input.tap_merkle_root.is_some()
                || finalized_input.proprietary != baseline_input.proprietary
                || finalized_input.unknown != baseline_input.unknown
            {
                return Err(PsbtError::FinalizedInputMutation { input_index });
            }
            if (finalized_input.sighash_type.is_some()
                && finalized_input.sighash_type != baseline_input.sighash_type)
                || (finalized_input.redeem_script.is_some()
                    && finalized_input.redeem_script != baseline_input.redeem_script)
                || (finalized_input.witness_script.is_some()
                    && finalized_input.witness_script != baseline_input.witness_script)
                || (!finalized_input.bip32_derivation.is_empty()
                    && finalized_input.bip32_derivation != baseline_input.bip32_derivation)
                || (!finalized_input.ripemd160_preimages.is_empty()
                    && finalized_input.ripemd160_preimages != baseline_input.ripemd160_preimages)
                || (!finalized_input.sha256_preimages.is_empty()
                    && finalized_input.sha256_preimages != baseline_input.sha256_preimages)
                || (!finalized_input.hash160_preimages.is_empty()
                    && finalized_input.hash160_preimages != baseline_input.hash160_preimages)
                || (!finalized_input.hash256_preimages.is_empty()
                    && finalized_input.hash256_preimages != baseline_input.hash256_preimages)
            {
                return Err(PsbtError::FinalizedInputMutation { input_index });
            }

            let expected = self
                .expected_position(evidence.keychain, evidence.derivation_index)
                .map_err(|source| PsbtError::ProfileDerivation {
                    input_index,
                    source,
                })?;
            let witness_items = final_witness.iter().collect::<Vec<_>>();
            if witness_items.len() != usize::from(self.threshold()) + 2
                || !witness_items[0].is_empty()
                || witness_items.last().copied() != Some(expected.witness_script.as_bytes())
            {
                return Err(PsbtError::InvalidFinalWitnessShape { input_index });
            }
            let sighash = sighash_cache
                .p2wsh_signature_hash(
                    position,
                    &expected.witness_script,
                    evidence.txout.value,
                    EcdsaSighashType::All,
                )
                .map_err(|_| PsbtError::FinalSignatureVerificationFailed {
                    input_index,
                    signature_index: 0,
                })?;
            let message = Message::from_digest(sighash.to_byte_array());
            let mut ordered_keys = expected.signer_keys.into_iter().collect::<Vec<_>>();
            ordered_keys.sort_unstable_by_key(|public_key| public_key.inner.serialize());
            let mut next_key_index = 0_usize;
            let mut signer_keys = Vec::with_capacity(usize::from(self.threshold()));
            for (signature_position, signature_bytes) in
                witness_items[1..witness_items.len() - 1].iter().enumerate()
            {
                let signature_index = u16::try_from(signature_position).unwrap_or(u16::MAX);
                let signature = ecdsa::Signature::from_slice(signature_bytes).map_err(|_| {
                    PsbtError::MalformedFinalSignature {
                        input_index,
                        signature_index,
                    }
                })?;
                if signature.sighash_type != EcdsaSighashType::All {
                    return Err(PsbtError::UnsupportedFinalSignatureSighash {
                        input_index,
                        signature_index,
                        actual: signature.sighash_type,
                    });
                }

                let mut matched = None;
                while let Some(public_key) = ordered_keys.get(next_key_index) {
                    next_key_index += 1;
                    if secp
                        .verify_ecdsa(&message, &signature.signature, &public_key.inner)
                        .is_ok()
                    {
                        matched = Some(*public_key);
                        break;
                    }
                }
                let public_key = matched.ok_or(PsbtError::FinalSignatureVerificationFailed {
                    input_index,
                    signature_index,
                })?;
                reconstructed.inputs[position]
                    .partial_sigs
                    .insert(public_key, signature);
                signer_keys.push(public_key);
            }
            input_signer_keys.push(signer_keys);
        }

        let deterministic = self.deterministic_finalized_psbt(admitted, &reconstructed)?;
        for (position, (expected, actual)) in deterministic
            .inputs
            .iter()
            .zip(&finalized_psbt.inputs)
            .enumerate()
        {
            if expected.final_script_sig != actual.final_script_sig
                || expected.final_script_witness != actual.final_script_witness
            {
                return Err(PsbtError::FinalWitnessMismatch {
                    input_index: position_u32(position),
                });
            }
        }

        Ok(AdmittedFinalizedPsbt {
            psbt: finalized_psbt,
            psbt_bytes: finalized_psbt_bytes,
            input_signer_keys,
        })
    }

    fn validate_admitted_wrapper(&self, admitted: &AdmittedPsbt) -> Result<(), PsbtError> {
        let reproduced = self
            .admit_psbt(&admitted.psbt, &admitted.input_evidence)
            .map_err(|_| PsbtError::AdmittedPsbtMismatch)?;
        if reproduced.psbt != admitted.psbt || reproduced.psbt_bytes != admitted.psbt_bytes {
            return Err(PsbtError::AdmittedPsbtMismatch);
        }
        Ok(())
    }

    fn build_signing_task(
        &self,
        admitted: &AdmittedPsbt,
        position: usize,
        sighash_cache: &mut SighashCache<&Transaction>,
    ) -> Result<SigningTask, PsbtError> {
        let input_index = position_u32(position);
        let evidence = admitted
            .input_evidence
            .get(position)
            .ok_or(PsbtError::SighashConstruction { input_index })?;
        let expected = self
            .expected_position(evidence.keychain, evidence.derivation_index)
            .map_err(|source| PsbtError::ProfileDerivation {
                input_index,
                source,
            })?;
        let sighash = sighash_cache
            .p2wsh_signature_hash(
                position,
                &expected.witness_script,
                evidence.txout.value,
                EcdsaSighashType::All,
            )
            .map_err(|_| PsbtError::SighashConstruction { input_index })?
            .to_byte_array();
        let mut signer_keys = expected.signer_keys.into_iter().collect::<Vec<_>>();
        signer_keys.sort_unstable_by_key(|public_key| public_key.inner.serialize());
        Ok(SigningTask {
            input_index,
            outpoint: evidence.outpoint,
            txout: evidence.txout.clone(),
            keychain: evidence.keychain,
            derivation_index: evidence.derivation_index,
            witness_script: expected.witness_script,
            signer_keys,
            sighash,
        })
    }

    fn validate_psbt(
        &self,
        psbt: &Psbt,
        input_evidence: &[InputEvidence],
    ) -> Result<(), PsbtError> {
        validate_psbt_shape(psbt, input_evidence)?;

        let mut outpoints = BTreeSet::new();
        let mut total_input_sat = 0_u64;
        for (position, ((transaction_input, psbt_input), evidence)) in psbt
            .unsigned_tx
            .input
            .iter()
            .zip(&psbt.inputs)
            .zip(input_evidence)
            .enumerate()
        {
            let input_index = position_u32(position);
            if evidence.input_index != input_index {
                return Err(PsbtError::EvidenceOutOfOrder {
                    input_index,
                    declared_input_index: evidence.input_index,
                });
            }
            if transaction_input.previous_output.is_null() {
                return Err(PsbtError::NullOutpoint { input_index });
            }
            if !outpoints.insert(transaction_input.previous_output) {
                return Err(PsbtError::DuplicateOutpoint { input_index });
            }
            if !psbt_input.partial_sigs.is_empty()
                || psbt_input.final_script_sig.is_some()
                || psbt_input.final_script_witness.is_some()
            {
                return Err(PsbtError::SignedInput { input_index });
            }
            if transaction_input.previous_output != evidence.outpoint {
                return Err(PsbtError::OutpointMismatch { input_index });
            }
            let witness_utxo = psbt_input
                .witness_utxo
                .as_ref()
                .ok_or(PsbtError::MissingWitnessUtxo { input_index })?;
            if witness_utxo != &evidence.txout {
                return Err(PsbtError::WitnessUtxoMismatch { input_index });
            }
            if let Some(non_witness_utxo) = &psbt_input.non_witness_utxo {
                if non_witness_utxo.compute_txid() != evidence.outpoint.txid {
                    return Err(PsbtError::NonWitnessUtxoTxidMismatch { input_index });
                }
                let non_witness_output = non_witness_utxo
                    .output
                    .get(evidence.outpoint.vout as usize)
                    .ok_or(PsbtError::NonWitnessUtxoOutputMissing { input_index })?;
                if non_witness_output != &evidence.txout {
                    return Err(PsbtError::NonWitnessUtxoMismatch { input_index });
                }
            }
            if evidence.txout.value > Amount::MAX_MONEY {
                return Err(PsbtError::InputValueExceedsMaxMoney { input_index });
            }
            total_input_sat = total_input_sat
                .checked_add(evidence.txout.value.to_sat())
                .filter(|total| *total <= Amount::MAX_MONEY.to_sat())
                .ok_or(PsbtError::InputValueTotalExceedsMaxMoney { input_index })?;

            let expected = self
                .expected_position(evidence.keychain, evidence.derivation_index)
                .map_err(|source| PsbtError::ProfileDerivation {
                    input_index,
                    source,
                })?;
            if evidence.txout.script_pubkey != expected.script_pubkey {
                return Err(PsbtError::InputScriptMismatch { input_index });
            }
            match &psbt_input.witness_script {
                None => return Err(PsbtError::MissingWitnessScript { input_index }),
                Some(actual) if actual != &expected.witness_script => {
                    return Err(PsbtError::WitnessScriptMismatch { input_index });
                }
                Some(_) => {}
            }
            if psbt_input.redeem_script.is_some() {
                return Err(PsbtError::RedeemScriptPresent { input_index });
            }
            if psbt_input.tap_key_sig.is_some()
                || !psbt_input.tap_script_sigs.is_empty()
                || !psbt_input.tap_scripts.is_empty()
                || !psbt_input.tap_key_origins.is_empty()
                || psbt_input.tap_internal_key.is_some()
                || psbt_input.tap_merkle_root.is_some()
            {
                return Err(PsbtError::TaprootStatePresent { input_index });
            }
            if psbt_input
                .sighash_type
                .is_some_and(|sighash| sighash != EcdsaSighashType::All.into())
            {
                return Err(PsbtError::UnsupportedSighash { input_index });
            }
            if psbt_input.bip32_derivation != expected.key_origins {
                return Err(PsbtError::KeyOriginRosterMismatch { input_index });
            }
        }

        let mut total_output_sat = 0_u64;
        for (position, output) in psbt.unsigned_tx.output.iter().enumerate() {
            let output_index = position_u32(position);
            if output.value > Amount::MAX_MONEY {
                return Err(PsbtError::OutputValueExceedsMaxMoney { output_index });
            }
            total_output_sat = total_output_sat
                .checked_add(output.value.to_sat())
                .filter(|total| *total <= Amount::MAX_MONEY.to_sat())
                .ok_or(PsbtError::OutputValueTotalExceedsMaxMoney { output_index })?;
        }
        if total_output_sat > total_input_sat {
            return Err(PsbtError::OutputsExceedInputs);
        }
        Ok(())
    }

    fn expected_position(
        &self,
        keychain: Keychain,
        derivation_index: u32,
    ) -> Result<ExpectedPosition, ProfileError> {
        let descriptor = self.derived_descriptor(keychain, derivation_index)?;
        let script_pubkey = descriptor.script_pubkey();
        let witness_script = descriptor
            .explicit_script()
            .map_err(|_| ProfileError::DescriptorDerivation)?;
        let Descriptor::Wsh(wsh) = &descriptor else {
            return Err(ProfileError::DescriptorDerivation);
        };
        let WshInner::SortedMulti(sorted) = wsh.as_inner() else {
            return Err(ProfileError::DescriptorDerivation);
        };
        let secp = Secp256k1::verification_only();
        let mut key_origins = BTreeMap::new();
        let mut signer_keys = BTreeSet::new();
        for key in sorted.pks() {
            let public_key = key
                .derive_public_key(&secp)
                .map_err(|_| ProfileError::DescriptorDerivation)?;
            let derivation_path = key
                .full_derivation_path()
                .ok_or(ProfileError::DescriptorDerivation)?;
            if key_origins
                .insert(
                    public_key.inner,
                    (key.master_fingerprint(), derivation_path),
                )
                .is_some()
                || !signer_keys.insert(public_key)
            {
                return Err(ProfileError::DescriptorDerivation);
            }
        }
        Ok(ExpectedPosition {
            script_pubkey,
            witness_script,
            key_origins,
            signer_keys,
        })
    }

    fn classify_output(
        &self,
        txout: &TxOut,
        output: &PsbtOutput,
        cache: &mut OutputAttributionCache,
    ) -> OutputOwnership {
        if output.bip32_derivation.is_empty() {
            return OutputOwnership::Foreign;
        }
        let mut candidates = BTreeSet::new();
        let mut invalid = false;
        for (_, path) in output.bip32_derivation.values() {
            let children = path.as_ref();
            let Some((branch, index)) = children
                .len()
                .checked_sub(2)
                .map(|start| (children[start], children[start + 1]))
            else {
                invalid = true;
                continue;
            };
            let branch = u32::from(branch);
            let index = u32::from(index);
            if (branch | index) & (1 << 31) != 0 {
                invalid = true;
                continue;
            }
            candidates.insert((branch, index));
        }
        if invalid || candidates.len() != 1 {
            return OutputOwnership::AmbiguousDerivation {
                candidates: candidates.len(),
            };
        }
        let Some(&(branch, derivation_index)) = candidates.first() else {
            return OutputOwnership::AmbiguousDerivation { candidates: 0 };
        };
        let keychain = match branch {
            0 => Keychain::External,
            1 => Keychain::Internal,
            _ => return OutputOwnership::KeyOriginMismatch,
        };

        // A partial roster cannot prove ownership. Classify it before deriving
        // every policy key so a single origin cannot amplify work by naming an
        // arbitrary child of a maximum-signer policy.
        if output.bip32_derivation.len() != self.signer_count() {
            return OutputOwnership::KeyOriginMismatch;
        }
        let Some(expected) = cache.expected_position(self, keychain, derivation_index) else {
            return OutputOwnership::KeyOriginMismatch;
        };
        if output.bip32_derivation != expected.key_origins {
            return OutputOwnership::KeyOriginMismatch;
        }
        if txout.script_pubkey != expected.script_pubkey
            || output.redeem_script.is_some()
            || output
                .witness_script
                .as_ref()
                .is_some_and(|script| script != &expected.witness_script)
            || output.tap_internal_key.is_some()
            || output.tap_tree.is_some()
            || !output.tap_key_origins.is_empty()
        {
            return OutputOwnership::ScriptMismatch;
        }
        OutputOwnership::Owned {
            keychain,
            derivation_index,
        }
    }
}

fn validate_psbt_shape(psbt: &Psbt, input_evidence: &[InputEvidence]) -> Result<(), PsbtError> {
    if psbt.version != 0 {
        return Err(PsbtError::UnsupportedVersion {
            actual: psbt.version,
        });
    }
    if psbt.unsigned_tx.input.is_empty() {
        return Err(PsbtError::EmptyInputs);
    }
    if psbt.unsigned_tx.input.len() > MAX_ADMITTED_INPUTS {
        return Err(PsbtError::TooManyInputs {
            actual: psbt.unsigned_tx.input.len(),
            maximum: MAX_ADMITTED_INPUTS,
        });
    }
    if psbt.unsigned_tx.output.is_empty() {
        return Err(PsbtError::EmptyOutputs);
    }
    if psbt.unsigned_tx.output.len() > MAX_ADMITTED_OUTPUTS {
        return Err(PsbtError::TooManyOutputs {
            actual: psbt.unsigned_tx.output.len(),
            maximum: MAX_ADMITTED_OUTPUTS,
        });
    }
    if psbt.unsigned_tx.input.len() != psbt.inputs.len()
        || psbt.inputs.len() != input_evidence.len()
    {
        return Err(PsbtError::InputCountMismatch {
            transaction_inputs: psbt.unsigned_tx.input.len(),
            psbt_inputs: psbt.inputs.len(),
            evidence_inputs: input_evidence.len(),
        });
    }
    if psbt.unsigned_tx.output.len() != psbt.outputs.len() {
        return Err(PsbtError::OutputCountMismatch {
            transaction_outputs: psbt.unsigned_tx.output.len(),
            psbt_outputs: psbt.outputs.len(),
        });
    }
    Ok(())
}

fn validate_unsigned_transaction_state(psbt: &Psbt) -> Result<(), PsbtError> {
    for (input_index, input) in psbt.unsigned_tx.input.iter().enumerate() {
        if !input.script_sig.is_empty() || !input.witness.is_empty() {
            return Err(PsbtError::UnsignedTransactionInputState {
                input_index: position_u32(input_index),
            });
        }
    }
    Ok(())
}

fn validate_transaction_base_weight(transaction: &Transaction) -> Result<(), PsbtError> {
    let actual = Weight::from_non_witness_data_size(transaction.base_size() as u64);
    let maximum = Weight::MAX_BLOCK;
    if actual > maximum {
        return Err(PsbtError::TransactionBaseWeightExceeded {
            actual: actual.to_wu(),
            maximum: maximum.to_wu(),
        });
    }
    Ok(())
}

fn validate_unknown_key_domains(psbt: &Psbt) -> Result<(), PsbtError> {
    for key in psbt.unknown.keys() {
        if matches!(key.type_value, 0x00..=0x09 | 0xfb | 0xfc) {
            return Err(PsbtError::ReservedGlobalUnknownKey {
                key_type: key.type_value,
            });
        }
    }
    for (input_index, input) in psbt.inputs.iter().enumerate() {
        for key in input.unknown.keys() {
            if matches!(key.type_value, 0x00..=0x18 | 0x1a..=0x20 | 0xfc) {
                return Err(PsbtError::ReservedInputUnknownKey {
                    input_index: position_u32(input_index),
                    key_type: key.type_value,
                });
            }
        }
    }
    for (output_index, output) in psbt.outputs.iter().enumerate() {
        for key in output.unknown.keys() {
            if matches!(key.type_value, 0x00..=0x0a | 0x35 | 0xfc) {
                return Err(PsbtError::ReservedOutputUnknownKey {
                    output_index: position_u32(output_index),
                    key_type: key.type_value,
                });
            }
        }
    }
    Ok(())
}

fn validate_canonical_in_memory(psbt: &Psbt, bytes: &[u8]) -> Result<(), PsbtError> {
    validate_artifact_size(bytes)?;
    let (input_maps, output_maps) =
        preflight_psbt_v0(bytes).map_err(|_| PsbtError::NonCanonicalInMemoryPsbt)?;
    if input_maps != psbt.inputs.len() || output_maps != psbt.outputs.len() {
        return Err(PsbtError::NonCanonicalInMemoryPsbt);
    }
    let reparsed = parse_psbt_exact(bytes).map_err(|_| PsbtError::NonCanonicalInMemoryPsbt)?;
    if reparsed != *psbt {
        return Err(PsbtError::NonCanonicalInMemoryPsbt);
    }
    Ok(())
}

fn validate_artifact_size(bytes: &[u8]) -> Result<(), PsbtError> {
    if bytes.len() > MAX_ADMITTED_PSBT_BYTES {
        return Err(PsbtError::PsbtTooLarge {
            actual: bytes.len(),
            maximum: MAX_ADMITTED_PSBT_BYTES,
        });
    }
    Ok(())
}

fn parse_bounded_psbt(bytes: &[u8]) -> Result<Psbt, PsbtError> {
    if bytes.is_empty() {
        return Err(PsbtError::EmptyPsbt);
    }
    validate_artifact_size(bytes)?;
    let (input_maps, output_maps) = match preflight_psbt_v0(bytes) {
        Ok(counts) => counts,
        Err(ExactParseError::Malformed) => return Err(PsbtError::MalformedPsbt),
        Err(ExactParseError::Trailing { trailing }) => {
            return Err(PsbtError::TrailingBytes { trailing });
        }
        Err(ExactParseError::TooManyInputs { actual }) => {
            return Err(PsbtError::TooManyInputs {
                actual,
                maximum: MAX_ADMITTED_INPUTS,
            });
        }
        Err(ExactParseError::TooManyOutputs { actual }) => {
            return Err(PsbtError::TooManyOutputs {
                actual,
                maximum: MAX_ADMITTED_OUTPUTS,
            });
        }
    };
    match parse_psbt_exact(bytes) {
        Ok(psbt) => {
            if psbt.inputs.len() != input_maps || psbt.outputs.len() != output_maps {
                return Err(PsbtError::MalformedPsbt);
            }
            Ok(psbt)
        }
        Err(ExactParseError::Malformed) => Err(PsbtError::MalformedPsbt),
        Err(ExactParseError::Trailing { trailing }) => Err(PsbtError::TrailingBytes { trailing }),
        Err(ExactParseError::TooManyInputs { .. } | ExactParseError::TooManyOutputs { .. }) => {
            Err(PsbtError::MalformedPsbt)
        }
    }
}

/// Validate the BIP-174 wire grammar before rust-bitcoin's raw-key model can
/// split the semantic CompactSize key type into one `u8` plus opaque key data.
///
/// The global unsigned transaction supplies the exact number of input and
/// output maps before rust-bitcoin can allocate its typed vectors. Every map
/// is walked from the magic bytes through its canonical separator.
fn preflight_psbt_v0(bytes: &[u8]) -> Result<(usize, usize), ExactParseError> {
    if bytes.get(..5) != Some(b"psbt\xff") {
        return Err(ExactParseError::Malformed);
    }
    let mut cursor = 5;
    let unsigned_transaction =
        preflight_map_key_types(bytes, &mut cursor, true)?.ok_or(ExactParseError::Malformed)?;
    let (input_maps, output_maps) = preflight_unsigned_transaction(
        unsigned_transaction,
        MAX_ADMITTED_INPUTS,
        MAX_ADMITTED_OUTPUTS,
    )?;
    for _ in 0..input_maps {
        preflight_map_key_types(bytes, &mut cursor, false)?;
    }
    for _ in 0..output_maps {
        preflight_map_key_types(bytes, &mut cursor, false)?;
    }
    if cursor != bytes.len() {
        return Err(ExactParseError::Trailing {
            trailing: bytes.len() - cursor,
        });
    }
    Ok((input_maps, output_maps))
}

fn preflight_map_key_types<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    capture_unsigned_transaction: bool,
) -> Result<Option<&'a [u8]>, ExactParseError> {
    let mut seen = BTreeSet::new();
    let mut unsigned_transaction = None;
    loop {
        let key_len = read_canonical_compact_size(bytes, cursor)?;
        if key_len == 0 {
            return Ok(unsigned_transaction);
        }
        let key_len = usize::try_from(key_len).map_err(|_| ExactParseError::Malformed)?;
        let key_end = cursor
            .checked_add(key_len)
            .filter(|end| *end <= bytes.len())
            .ok_or(ExactParseError::Malformed)?;
        let mut key_type_cursor = *cursor;
        let key_type = read_canonical_compact_size(&bytes[..key_end], &mut key_type_cursor)?;
        let key_data = bytes[key_type_cursor..key_end].to_vec();
        if key_type == 0xfc {
            validate_proprietary_key_data(&key_data)?;
        }
        if !seen.insert((key_type, key_data)) {
            return Err(ExactParseError::Malformed);
        }
        *cursor = key_end;

        let value_len = read_canonical_compact_size(bytes, cursor)?;
        let value_len = usize::try_from(value_len).map_err(|_| ExactParseError::Malformed)?;
        let value_end = cursor
            .checked_add(value_len)
            .filter(|end| *end <= bytes.len())
            .ok_or(ExactParseError::Malformed)?;
        if capture_unsigned_transaction && key_type == 0 && key_end == key_type_cursor {
            unsigned_transaction = Some(&bytes[*cursor..value_end]);
        }
        *cursor = value_end;
    }
}

fn preflight_unsigned_transaction(
    bytes: &[u8],
    max_inputs: usize,
    max_outputs: usize,
) -> Result<(usize, usize), ExactParseError> {
    let mut cursor = 0;
    skip_bytes(bytes, &mut cursor, 4)?;
    let input_count = read_canonical_compact_size(bytes, &mut cursor)?;
    if input_count == 0 {
        // A generic transaction decoder treats zero as the SegWit marker and
        // reads the following byte as a flag, which can hide a second, much
        // larger input count from a legacy-layout preflight.
        return Err(ExactParseError::Malformed);
    }
    if count_exceeds(input_count, max_inputs) {
        return Err(ExactParseError::TooManyInputs {
            actual: count_for_error(input_count),
        });
    }
    let input_count = usize::try_from(input_count).map_err(|_| ExactParseError::Malformed)?;
    for _ in 0..input_count {
        skip_bytes(bytes, &mut cursor, 36)?;
        let script_len = read_canonical_compact_size(bytes, &mut cursor)?;
        if script_len != 0 {
            return Err(ExactParseError::Malformed);
        }
        skip_bytes(bytes, &mut cursor, 4)?;
    }

    let output_count = read_canonical_compact_size(bytes, &mut cursor)?;
    if count_exceeds(output_count, max_outputs) {
        return Err(ExactParseError::TooManyOutputs {
            actual: count_for_error(output_count),
        });
    }
    let output_count = usize::try_from(output_count).map_err(|_| ExactParseError::Malformed)?;
    for _ in 0..output_count {
        skip_bytes(bytes, &mut cursor, 8)?;
        let script_len = read_canonical_compact_size(bytes, &mut cursor)?;
        let script_len = usize::try_from(script_len).map_err(|_| ExactParseError::Malformed)?;
        skip_bytes(bytes, &mut cursor, script_len)?;
    }
    skip_bytes(bytes, &mut cursor, 4)?;
    if cursor != bytes.len() {
        return Err(ExactParseError::Malformed);
    }
    Ok((input_count, output_count))
}

fn count_exceeds(count: u64, maximum: usize) -> bool {
    count > u64::try_from(maximum).unwrap_or(u64::MAX)
}

fn count_for_error(count: u64) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

fn skip_bytes(bytes: &[u8], cursor: &mut usize, count: usize) -> Result<(), ExactParseError> {
    *cursor = cursor
        .checked_add(count)
        .filter(|end| *end <= bytes.len())
        .ok_or(ExactParseError::Malformed)?;
    Ok(())
}

fn validate_proprietary_key_data(key_data: &[u8]) -> Result<(), ExactParseError> {
    let mut cursor = 0;
    let identifier_len = read_canonical_compact_size(key_data, &mut cursor)?;
    let identifier_len = usize::try_from(identifier_len).map_err(|_| ExactParseError::Malformed)?;
    cursor = cursor
        .checked_add(identifier_len)
        .filter(|end| *end <= key_data.len())
        .ok_or(ExactParseError::Malformed)?;
    read_canonical_compact_size(key_data, &mut cursor)?;
    Ok(())
}

fn read_canonical_compact_size(bytes: &[u8], cursor: &mut usize) -> Result<u64, ExactParseError> {
    let first = *bytes.get(*cursor).ok_or(ExactParseError::Malformed)?;
    *cursor += 1;
    match first {
        0x00..=0xfc => Ok(u64::from(first)),
        0xfd => {
            let value = read_compact_size_le(bytes, cursor, 2)?;
            (value >= 0xfd)
                .then_some(value)
                .ok_or(ExactParseError::Malformed)
        }
        0xfe => {
            let value = read_compact_size_le(bytes, cursor, 4)?;
            (value >= 0x1_0000)
                .then_some(value)
                .ok_or(ExactParseError::Malformed)
        }
        0xff => {
            let value = read_compact_size_le(bytes, cursor, 8)?;
            (value >= 0x1_0000_0000)
                .then_some(value)
                .ok_or(ExactParseError::Malformed)
        }
    }
}

fn read_compact_size_le(
    bytes: &[u8],
    cursor: &mut usize,
    width: usize,
) -> Result<u64, ExactParseError> {
    let end = cursor
        .checked_add(width)
        .filter(|end| *end <= bytes.len())
        .ok_or(ExactParseError::Malformed)?;
    let mut value = 0_u64;
    for (shift, byte) in bytes[*cursor..end].iter().enumerate() {
        value |= u64::from(*byte) << (shift * 8);
    }
    *cursor = end;
    Ok(value)
}

enum ExactParseError {
    Malformed,
    Trailing { trailing: usize },
    TooManyInputs { actual: usize },
    TooManyOutputs { actual: usize },
}

fn parse_psbt_exact(bytes: &[u8]) -> Result<Psbt, ExactParseError> {
    let mut reader = Cursor::new(bytes);
    let psbt =
        Psbt::deserialize_from_reader(&mut reader).map_err(|_| ExactParseError::Malformed)?;
    let consumed = usize::try_from(reader.position()).map_err(|_| ExactParseError::Malformed)?;
    if consumed != bytes.len() {
        return Err(ExactParseError::Trailing {
            trailing: bytes.len() - consumed,
        });
    }
    Ok(psbt)
}

fn strip_partial_signatures(psbt: &Psbt) -> Psbt {
    let mut stripped = psbt.clone();
    for input in &mut stripped.inputs {
        input.partial_sigs.clear();
    }
    stripped
}

fn classify_partial_mutation(baseline: &Psbt, candidate: &Psbt) -> PsbtError {
    if candidate.unsigned_tx != baseline.unsigned_tx {
        return PsbtError::PartialUnsignedTransactionMutation;
    }
    if let Some(delta) = psbt_field_loss(baseline, candidate).into_iter().next() {
        return PsbtError::PartialExtensionField { delta };
    }
    if candidate.version != baseline.version || candidate.xpub != baseline.xpub {
        return PsbtError::PartialGlobalMutation;
    }
    if candidate.inputs.len() != baseline.inputs.len()
        || candidate.outputs.len() != baseline.outputs.len()
    {
        return PsbtError::PartialPsbtMutation;
    }
    for (position, (baseline_input, candidate_input)) in
        baseline.inputs.iter().zip(&candidate.inputs).enumerate()
    {
        if candidate_input != baseline_input {
            return PsbtError::PartialInputMutation {
                input_index: position_u32(position),
            };
        }
    }
    for (position, (baseline_output, candidate_output)) in
        baseline.outputs.iter().zip(&candidate.outputs).enumerate()
    {
        if candidate_output != baseline_output {
            return PsbtError::PartialOutputMutation {
                output_index: position_u32(position),
            };
        }
    }
    PsbtError::PartialPsbtMutation
}

fn position_u32(position: usize) -> u32 {
    u32::try_from(position).unwrap_or(u32::MAX)
}

fn maximum_finalized_witness(witness_script: &ScriptBuf, threshold: u16) -> Witness {
    const MAX_ECDSA_SIGNATURE_WITH_SIGHASH_BYTES: usize = 73;

    let mut elements = Vec::with_capacity(usize::from(threshold) + 2);
    elements.push(Vec::new());
    elements.extend((0..threshold).map(|_| vec![0_u8; MAX_ECDSA_SIGNATURE_WITH_SIGHASH_BYTES]));
    elements.push(witness_script.as_bytes().to_vec());
    Witness::from_slice(&elements)
}

fn maximum_finalized_weight(psbt: &Psbt, threshold: u16) -> Result<Weight, PsbtError> {
    let mut transaction: Transaction = psbt.unsigned_tx.clone();
    for (transaction_input, psbt_input) in transaction.input.iter_mut().zip(&psbt.inputs) {
        let witness_script = psbt_input
            .witness_script
            .as_ref()
            .ok_or(PsbtError::ReviewArithmetic)?;
        transaction_input.witness = maximum_finalized_witness(witness_script, threshold);
    }
    Ok(transaction.weight())
}

fn validate_maximum_finalized_weight(weight: Weight) -> Result<(), PsbtError> {
    if weight > Weight::MAX_BLOCK {
        return Err(PsbtError::MaximumFinalizedWeightExceeded {
            actual: weight.to_wu(),
            maximum: Weight::MAX_BLOCK.to_wu(),
        });
    }
    Ok(())
}

fn fee_rate_floor(fee_sat: u64, weight: Weight) -> Result<u64, PsbtError> {
    fee_sat
        .checked_mul(1_000)
        .and_then(|scaled| scaled.checked_div(weight.to_wu()))
        .ok_or(PsbtError::ReviewArithmetic)
}

fn fee_rate_ceil(fee_sat: u64, weight: Weight) -> Result<u64, PsbtError> {
    let weight_wu = weight.to_wu();
    if weight_wu == 0 {
        return Err(PsbtError::ReviewArithmetic);
    }
    fee_sat
        .checked_mul(1_000)
        .map(|scaled| scaled.div_ceil(weight_wu))
        .ok_or(PsbtError::ReviewArithmetic)
}

#[cfg(test)]
mod output_attribution_resource_tests {
    use super::*;
    use std::str::FromStr;

    use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpriv, Xpub};
    use bitcoin::Network;

    use crate::spend_verification::script::wsh::{Cosigner, MAX_SIGNERS};

    fn maximum_signer_policy() -> RangedP2wsh {
        let secp = Secp256k1::new();
        let account_path = DerivationPath::from_str("m/48'/1'/0'/2'").expect("valid account path");
        let cosigners = (0..MAX_SIGNERS)
            .map(|signer_index| {
                let master = Xpriv::new_master(
                    Network::Regtest,
                    &[u8::try_from(signer_index + 1).expect("bounded signer index"); 32],
                )
                .expect("valid deterministic master");
                let account = master
                    .derive_priv(&secp, &account_path)
                    .expect("valid account derivation");
                Cosigner::new(
                    master.fingerprint(&secp),
                    account_path.clone(),
                    Xpub::from_priv(&secp, &account),
                )
            })
            .collect();
        RangedP2wsh::new(Network::Regtest, MAX_SIGNERS as u16, cosigners)
            .expect("maximum-signer policy")
    }

    fn full_claim(
        policy: &RangedP2wsh,
        keychain: Keychain,
        derivation_index: u32,
    ) -> (TxOut, PsbtOutput) {
        let expected = policy
            .expected_position(keychain, derivation_index)
            .expect("valid expected position");
        (
            TxOut {
                value: Amount::from_sat(1),
                script_pubkey: expected.script_pubkey,
            },
            PsbtOutput {
                witness_script: Some(expected.witness_script),
                bip32_derivation: expected.key_origins,
                ..Default::default()
            },
        )
    }

    #[test]
    fn repeated_maximum_roster_claims_derive_one_expected_position() {
        let policy = maximum_signer_policy();
        let (txout, output) = full_claim(&policy, Keychain::Internal, 7);
        assert_eq!(output.bip32_derivation.len(), MAX_SIGNERS);

        let mut cache = OutputAttributionCache::default();
        for _ in 0..MAX_ADMITTED_OUTPUTS {
            assert_eq!(
                policy.classify_output(&txout, &output, &mut cache),
                OutputOwnership::Owned {
                    keychain: Keychain::Internal,
                    derivation_index: 7,
                }
            );
        }
        assert_eq!(cache.derivations(), 1);
    }

    #[test]
    fn maximum_signer_partial_rosters_never_derive_claimed_children() {
        let policy = maximum_signer_policy();
        let (txout, mut output) = full_claim(&policy, Keychain::External, 19);
        output.bip32_derivation.pop_first();
        assert_eq!(output.bip32_derivation.len(), MAX_SIGNERS - 1);

        let mut cache = OutputAttributionCache::default();
        for _ in 0..MAX_ADMITTED_OUTPUTS {
            assert_eq!(
                policy.classify_output(&txout, &output, &mut cache),
                OutputOwnership::KeyOriginMismatch
            );
        }
        assert_eq!(cache.derivations(), 0);
    }

    #[test]
    fn mixed_claims_preserve_precedence_and_cache_successes_and_failures() {
        let policy = maximum_signer_policy();
        let (txout, output) = full_claim(&policy, Keychain::Internal, 7);
        let mut cache = OutputAttributionCache::default();

        assert_eq!(
            policy.classify_output(&txout, &PsbtOutput::default(), &mut cache),
            OutputOwnership::Foreign
        );

        let mut malformed = output.clone();
        malformed
            .bip32_derivation
            .first_entry()
            .expect("full roster")
            .into_mut()
            .1 = DerivationPath::from(vec![ChildNumber::from_normal_idx(7).expect("normal child")]);
        assert_eq!(
            policy.classify_output(&txout, &malformed, &mut cache),
            OutputOwnership::AmbiguousDerivation { candidates: 1 }
        );

        let mut conflicting = output.clone();
        let path = &mut conflicting
            .bip32_derivation
            .first_entry()
            .expect("full roster")
            .into_mut()
            .1;
        let mut children = path.as_ref().to_vec();
        let last = children.len() - 1;
        children[last] = ChildNumber::from_normal_idx(8).expect("normal child");
        *path = DerivationPath::from(children);
        assert_eq!(
            policy.classify_output(&txout, &conflicting, &mut cache),
            OutputOwnership::AmbiguousDerivation { candidates: 2 }
        );

        let mut unsupported_branch = output.clone();
        for (_, path) in unsupported_branch.bip32_derivation.values_mut() {
            let mut children = path.as_ref().to_vec();
            let branch = children.len() - 2;
            children[branch] = ChildNumber::from_normal_idx(2).expect("normal child");
            *path = DerivationPath::from(children);
        }
        assert_eq!(
            policy.classify_output(&txout, &unsupported_branch, &mut cache),
            OutputOwnership::KeyOriginMismatch
        );

        let mut partial = output.clone();
        partial.bip32_derivation.pop_first();
        assert_eq!(
            policy.classify_output(&txout, &partial, &mut cache),
            OutputOwnership::KeyOriginMismatch
        );
        assert_eq!(cache.derivations(), 0);

        let mut wrong_roster = output.clone();
        wrong_roster
            .bip32_derivation
            .first_entry()
            .expect("full roster")
            .into_mut()
            .0 = Fingerprint::from([0xa5; 4]);
        assert_eq!(
            policy.classify_output(&txout, &wrong_roster, &mut cache),
            OutputOwnership::KeyOriginMismatch
        );
        assert_eq!(cache.derivations(), 1);

        let wrong_script = TxOut {
            value: txout.value,
            script_pubkey: ScriptBuf::new(),
        };
        assert_eq!(
            policy.classify_output(&wrong_script, &output, &mut cache),
            OutputOwnership::ScriptMismatch
        );
        assert_eq!(
            policy.classify_output(&txout, &output, &mut cache),
            OutputOwnership::Owned {
                keychain: Keychain::Internal,
                derivation_index: 7,
            }
        );
        assert_eq!(cache.derivations(), 1);

        let mut failed_cache = OutputAttributionCache::default();
        for _ in 0..2 {
            assert!(failed_cache
                .expected_position(&policy, Keychain::External, u32::MAX)
                .is_none());
        }
        assert_eq!(failed_cache.derivations(), 1);
    }
}

#[cfg(test)]
mod preparse_resource_tests {
    use super::*;

    fn push_compact_size(bytes: &mut Vec<u8>, value: u64) {
        match value {
            0..=0xfc => bytes.push(value as u8),
            0xfd..=0xffff => {
                bytes.push(0xfd);
                bytes.extend_from_slice(&(value as u16).to_le_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                bytes.push(0xfe);
                bytes.extend_from_slice(&(value as u32).to_le_bytes());
            }
            _ => {
                bytes.push(0xff);
                bytes.extend_from_slice(&value.to_le_bytes());
            }
        }
    }

    fn raw_psbt(unsigned_transaction: &[u8], input_maps: usize, output_maps: usize) -> Vec<u8> {
        let mut bytes = b"psbt\xff".to_vec();
        bytes.extend_from_slice(&[1, 0]);
        push_compact_size(&mut bytes, unsigned_transaction.len() as u64);
        bytes.extend_from_slice(unsigned_transaction);
        bytes.push(0);
        bytes.extend(std::iter::repeat_n(0, input_maps + output_maps));
        bytes
    }

    fn over_limit_input_transaction(count: u64) -> Vec<u8> {
        let mut transaction = 2_i32.to_le_bytes().to_vec();
        push_compact_size(&mut transaction, count);
        transaction
    }

    fn over_limit_output_transaction(count: u64) -> Vec<u8> {
        let mut transaction = 2_i32.to_le_bytes().to_vec();
        transaction.push(1);
        transaction.extend_from_slice(&[0; 36]);
        transaction.push(0);
        transaction.extend_from_slice(&u32::MAX.to_le_bytes());
        push_compact_size(&mut transaction, count);
        transaction
    }

    fn maximum_bound_psbt() -> Psbt {
        let input = bitcoin::TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: Witness::new(),
        };
        let output = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        };
        Psbt::from_unsigned_tx(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![input; MAX_ADMITTED_INPUTS],
            output: vec![output; MAX_ADMITTED_OUTPUTS],
        })
        .expect("maximum-bound unsigned transaction is a PSBT")
    }

    #[test]
    fn preparse_reports_input_limit_before_typed_malformed() {
        let bytes = raw_psbt(
            &over_limit_input_transaction((MAX_ADMITTED_INPUTS + 1) as u64),
            0,
            0,
        );
        assert!(matches!(
            parse_psbt_exact(&bytes),
            Err(ExactParseError::Malformed)
        ));
        assert!(matches!(
            parse_bounded_psbt(&bytes),
            Err(PsbtError::TooManyInputs { actual, maximum })
                if actual == MAX_ADMITTED_INPUTS + 1 && maximum == MAX_ADMITTED_INPUTS
        ));

        let huge = raw_psbt(&over_limit_input_transaction(u64::MAX), 0, 0);
        assert!(matches!(
            parse_bounded_psbt(&huge),
            Err(PsbtError::TooManyInputs { actual, maximum })
                if actual == usize::MAX && maximum == MAX_ADMITTED_INPUTS
        ));
    }

    #[test]
    fn preparse_reports_output_limit_before_typed_malformed() {
        let bytes = raw_psbt(
            &over_limit_output_transaction((MAX_ADMITTED_OUTPUTS + 1) as u64),
            0,
            0,
        );
        assert!(matches!(
            parse_psbt_exact(&bytes),
            Err(ExactParseError::Malformed)
        ));
        assert!(matches!(
            parse_bounded_psbt(&bytes),
            Err(PsbtError::TooManyOutputs { actual, maximum })
                if actual == MAX_ADMITTED_OUTPUTS + 1 && maximum == MAX_ADMITTED_OUTPUTS
        ));
    }

    #[test]
    fn zero_input_marker_guard_precedes_apparent_output_limit() {
        let transaction = [
            0x02, 0x00, 0x00, 0x00, // version
            0x00, // legacy input count / SegWit marker
            0x01, // legacy output count / SegWit flag
            0xfd, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, // amount / hidden 257 inputs
            0x00, // output script length
            0x00, 0x00, 0x00, 0x00, // lock time
        ];
        assert!(matches!(
            preflight_unsigned_transaction(&transaction, 1, 0),
            Err(ExactParseError::Malformed)
        ));
        let bytes = raw_psbt(&transaction, 0, 1);
        assert!(matches!(
            parse_bounded_psbt(&bytes),
            Err(PsbtError::MalformedPsbt)
        ));
    }

    #[test]
    fn exact_input_and_output_limits_parse_normally() {
        let fixture = maximum_bound_psbt();
        let parsed = parse_bounded_psbt(&fixture.serialize()).expect("maximum bounds are admitted");
        assert_eq!(parsed.inputs.len(), MAX_ADMITTED_INPUTS);
        assert_eq!(parsed.outputs.len(), MAX_ADMITTED_OUTPUTS);
    }
}
