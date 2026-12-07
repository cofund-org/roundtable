//! The one form of a key-path PSBT a device keeps (MuSig2 and FROST).
//!
//! Any member may re-send a payment, and the copy can carry any metadata. So a
//! device never keeps a copy as it arrived: it rebuilds the PSBT from facts it
//! has checked itself. Another copy can then add a signature or prove an
//! output is the wallet's own, and nothing else.

use crate::table::seams::WalletView;
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::Signature as TapSignature;
use bitcoin::{Psbt, ScriptBuf, Transaction, TxOut, Txid};
use roundtable_core::spend_verification::script::wsh::PsbtError;
use roundtable_core::spend_verification::script::{
    InputEvidence, Keychain, OutputOwnership, PaymentReview,
};
use std::collections::BTreeMap;

use crate::motion::merge::MergeRefusal;

/// The authenticated public policy of a threshold key-path wallet.
#[derive(Clone, Debug)]
pub(crate) enum KeyPathPolicy {
    Musig2(roundtable_core::spend_verification::script::musig2::RangedMusig2),
    Frost(roundtable_core::spend_verification::script::frost::RangedFrost),
}

impl KeyPathPolicy {
    pub(crate) fn scheme(&self) -> super::nonce_window::Scheme {
        match self {
            Self::Musig2(_) => super::nonce_window::Scheme::Musig2,
            Self::Frost(_) => super::nonce_window::Scheme::Frost,
        }
    }

    pub(crate) fn threshold(&self) -> u16 {
        match self {
            Self::Musig2(p) => p.threshold(),
            Self::Frost(p) => p.threshold(),
        }
    }

    pub(crate) fn hold(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        bytes: &[u8],
        txid: &Txid,
    ) -> Result<HeldKeyPath, MergeRefusal> {
        match self {
            Self::Musig2(p) => super::musig2::hold(p, wallet, bytes, txid),
            Self::Frost(p) => super::frost::hold(p, wallet, bytes, txid),
        }
    }
}

/// A Taproot key-path transaction reviewed against this wallet's public policy and coins.
#[derive(Clone, Debug)]
pub struct HeldKeyPath {
    /// Normalized PSBT with locally resolved witness outputs.
    pub psbt: Psbt,
    /// Verified input evidence in transaction order.
    pub evidence: Vec<InputEvidence>,
    /// Locally derived recipient and change facts.
    pub payment: PaymentReview,
}

impl HeldKeyPath {
    /// Serialize the reviewed PSBT.
    pub fn psbt_bytes(&self) -> Vec<u8> {
        self.psbt.serialize()
    }

    /// Whether each input has an admitted key-path signature.
    pub fn complete(&self) -> bool {
        !self.psbt.inputs.is_empty() && self.psbt.inputs.iter().all(|i| i.tap_key_sig.is_some())
    }
}

/// Rebuild a held PSBT from the unsigned transaction, this device's input
/// facts (already written into `psbt` by `hold`), the signatures that
/// verified, and one derivation hint for each output the payment review proved
/// is this wallet's. Anything else a copy carried is dropped, not refused.
pub(crate) fn canonical(
    psbt: &Psbt,
    payment: &PaymentReview,
    internal_key: impl Fn(Keychain, u32) -> Option<XOnlyPublicKey>,
) -> Result<Psbt, MergeRefusal> {
    let malformed = || MergeRefusal::NotOurs(PsbtError::MalformedPsbt);
    let mut out = Psbt::from_unsigned_tx(psbt.unsigned_tx.clone()).map_err(|_| malformed())?;
    for (input, from) in out.inputs.iter_mut().zip(&psbt.inputs) {
        input.witness_utxo.clone_from(&from.witness_utxo);
        input.tap_internal_key = from.tap_internal_key;
        input.tap_key_sig = from.tap_key_sig;
    }
    for review in payment.outputs() {
        let OutputOwnership::Owned {
            keychain,
            derivation_index,
        } = *review.ownership()
        else {
            continue;
        };
        let key = internal_key(keychain, derivation_index).ok_or_else(malformed)?;
        let branch = match keychain {
            Keychain::External => 0,
            Keychain::Internal => 1,
        };
        let path = DerivationPath::from(vec![
            ChildNumber::from_normal_idx(branch).map_err(|_| malformed())?,
            ChildNumber::from_normal_idx(derivation_index).map_err(|_| malformed())?,
        ]);
        let output = out
            .outputs
            .get_mut(review.output_index() as usize)
            .ok_or_else(malformed)?;
        output.tap_internal_key = Some(key);
        // Readers take the branch and index from the path's last two steps and
        // re-derive the script; the fingerprint is never read.
        output
            .tap_key_origins
            .insert(key, (Vec::new(), (Fingerprint::default(), path)));
    }
    Ok(out)
}

/// What an approval of a key-path payment is bound to: the transaction and
/// this device's facts about each coin it spends. PSBT metadata is left out,
/// so an output proven the wallet's own after approval changes nothing.
pub(crate) fn baseline_commitment(tx: &Transaction, evidence: &[InputEvidence]) -> [u8; 32] {
    let mut bytes = bitcoin::consensus::serialize(tx);
    for e in evidence {
        bytes.extend(bitcoin::consensus::serialize(e.txout()));
        bytes.push(match e.keychain() {
            Keychain::External => 0,
            Keychain::Internal => 1,
        });
        bytes.extend(e.derivation_index().to_be_bytes());
    }
    crate::table::invitation::tagged(b"MDK/RoundtableKeyPathBaseline/v1", &bytes)
}

/// One current held payment supplies all messages to either signing scheme.
/// The portable helper retains its hash cache only during this calculation.
pub(crate) fn signature_messages(
    tx: &Transaction,
    evidence: &[InputEvidence],
) -> Result<Vec<[u8; 32]>, MergeRefusal> {
    let prevouts = evidence
        .iter()
        .map(|input| input.txout().clone())
        .collect::<Vec<_>>();
    roundtable_core::motion::key_path::signature_messages(tx, &prevouts)
        .map_err(|_| MergeRefusal::IdentityMismatch)
}

/// Check the transaction and every input against wallet-owned coins before reviewing outputs.
/// The policy supplies the three operations that depend on how the table derives its keys.
pub(super) fn admit<E>(
    wallet: &impl WalletView,
    psbt_bytes: &[u8],
    claimed_txid: &Txid,
    script_pubkey: impl Fn(Keychain, u32) -> Result<ScriptBuf, E>,
    internal_key: impl Fn(Keychain, u32) -> Result<XOnlyPublicKey, E>,
    review_payment: impl Fn(
        &Psbt,
        &[InputEvidence],
        &BTreeMap<ScriptBuf, (Keychain, u32)>,
    ) -> Result<PaymentReview, E>,
) -> Result<HeldKeyPath, MergeRefusal> {
    let mut psbt = Psbt::deserialize(psbt_bytes).map_err(|_| MergeRefusal::IdentityMismatch)?;
    if psbt.unsigned_tx.compute_txid() != *claimed_txid {
        return Err(MergeRefusal::IdentityMismatch);
    }
    if psbt.inputs.len() != psbt.unsigned_tx.input.len() || psbt.inputs.is_empty() {
        return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
    }
    let unique: std::collections::BTreeSet<_> = psbt
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    if unique.len() != psbt.inputs.len() || psbt.inputs.len() > 32 {
        return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
    }
    let mut evidence = Vec::with_capacity(psbt.inputs.len());
    let mut prevouts = Vec::with_capacity(psbt.inputs.len());
    for (index, txin) in psbt.unsigned_tx.input.iter().enumerate() {
        let resolved = wallet
            .resolve(&txin.previous_output)
            .ok_or(MergeRefusal::UnknownInput)?;
        let expected = script_pubkey(resolved.keychain, resolved.derivation_index)
            .map_err(|_| MergeRefusal::NotOurs(PsbtError::MalformedPsbt))?;
        if expected != resolved.txout.script_pubkey {
            return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
        }
        let input = psbt
            .inputs
            .get_mut(index)
            .ok_or(MergeRefusal::IdentityMismatch)?;
        if input
            .sighash_type
            .is_some_and(|t| t.taproot_hash_ty() != Ok(TapSighashType::Default))
            || input
                .tap_key_sig
                .is_some_and(|s| s.sighash_type != TapSighashType::Default)
        {
            return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
        }
        input.witness_utxo = Some(resolved.txout.clone());
        input.tap_internal_key = Some(
            internal_key(resolved.keychain, resolved.derivation_index)
                .map_err(|_| MergeRefusal::NotOurs(PsbtError::MalformedPsbt))?,
        );
        prevouts.push(resolved.txout.clone());
        evidence.push(InputEvidence::new(
            index as u32,
            resolved.outpoint,
            resolved.txout,
            resolved.keychain,
            resolved.derivation_index,
        ));
    }
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    for (index, input) in psbt.inputs.iter().enumerate() {
        if let Some(sig) = input.tap_key_sig {
            let message = key_path_message(&mut cache, index, &prevouts)?;
            verify_key_path(&prevouts[index].script_pubkey, &sig, message)?;
        }
    }
    let positions = psbt
        .unsigned_tx
        .output
        .iter()
        .filter_map(|out| {
            wallet
                .output_derivation(&out.script_pubkey)
                .map(|position| (out.script_pubkey.clone(), position))
        })
        .collect();
    let review = |psbt: &Psbt| {
        review_payment(psbt, &evidence, &positions)
            .map_err(|_| MergeRefusal::NotOurs(PsbtError::MalformedPsbt))
    };
    // Keep only what this device proved; the payment is then reviewed from
    // that alone, so every copy of one transaction reads the same (FR10).
    let psbt = canonical(&psbt, &review(&psbt)?, |keychain, index| {
        internal_key(keychain, index).ok()
    })?;
    let payment = review(&psbt)?;
    Ok(HeldKeyPath {
        psbt,
        evidence,
        payment,
    })
}

impl HeldKeyPath {
    /// Compute the default key-path sighash against this wallet's input evidence.
    pub fn sighash_for(&self, input_index: usize) -> Result<[u8; 32], MergeRefusal> {
        let prevouts: Vec<_> = self.evidence.iter().map(|e| e.txout().clone()).collect();
        key_path_message(
            &mut SighashCache::new(&self.psbt.unsigned_tx),
            input_index,
            &prevouts,
        )
    }
}

fn key_path_message(
    cache: &mut SighashCache<&Transaction>,
    input_index: usize,
    prevouts: &[TxOut],
) -> Result<[u8; 32], MergeRefusal> {
    if prevouts.len() != cache.transaction().input.len() {
        return Err(MergeRefusal::IdentityMismatch);
    }
    let hash = cache
        .taproot_key_spend_signature_hash(
            input_index,
            &Prevouts::All(prevouts),
            TapSighashType::Default,
        )
        .map_err(|_| MergeRefusal::IdentityMismatch)?;
    Ok(hash.to_byte_array())
}

fn verify_key_path(
    script: &bitcoin::ScriptBuf,
    signature: &TapSignature,
    message: [u8; 32],
) -> Result<(), MergeRefusal> {
    use bitcoin::secp256k1::Message;
    if signature.sighash_type != TapSighashType::Default {
        return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
    }
    let program = script.as_bytes();
    if program.len() != 34 || program[0] != 0x51 || program[1] != 0x20 {
        return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
    }
    let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&program[2..])
        .map_err(|_| MergeRefusal::NotOurs(PsbtError::MalformedPsbt))?;
    crate::crypto::verifier()
        .verify_schnorr(&signature.signature, &Message::from_digest(message), &key)
        .map_err(|_| MergeRefusal::NotOurs(PsbtError::MalformedPsbt))
}

impl HeldKeyPath {
    /// Check the extracted transaction's DEFAULT-only witnesses against the reviewed inputs.
    pub fn verify_final_transaction(&self, tx: &Transaction) -> Result<(), MergeRefusal> {
        if tx.compute_txid() != self.psbt.unsigned_tx.compute_txid()
            || tx.input.len() != self.evidence.len()
        {
            return Err(MergeRefusal::IdentityMismatch);
        }
        let mut cache = SighashCache::new(tx);
        let prevouts: Vec<_> = self.evidence.iter().map(|e| e.txout().clone()).collect();
        for (index, input) in tx.input.iter().enumerate() {
            if !input.script_sig.is_empty() || input.witness.len() != 1 {
                return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
            }
            let raw = input
                .witness
                .iter()
                .next()
                .ok_or(MergeRefusal::IdentityMismatch)?;
            if raw.len() != 64 {
                return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
            }
            let sig = TapSignature::from_slice(raw)
                .map_err(|_| MergeRefusal::NotOurs(PsbtError::MalformedPsbt))?;
            verify_key_path(
                &prevouts[index].script_pubkey,
                &sig,
                key_path_message(&mut cache, index, &prevouts)?,
            )?;
        }
        Ok(())
    }
}
