//! n-of-n Taproot key-path policy: BIP-327 / BIP-328 / BIP-390 `musig()`.
//!
//! rust-miniscript 12 cannot parse `musig()`, so the portable watch descriptor
//! is the BIP-328 aggregate `tr(xpub/0/*)` / `tr(xpub/1/*)`. Participant keys
//! stay on the table; this type recomputes the same aggregate from them.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};

use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::{hmac, sha512, Hash as _, HashEngine};
use bitcoin::key::TweakedPublicKey;
use bitcoin::psbt::Output as PsbtOutput;
use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{Address, Network, NetworkKind, Psbt, ScriptBuf, Weight};
use miniscript::descriptor::checksum::desc_checksum;
use musig2::{aggregate_partial_signatures, sign_partial, verify_partial, AggNonce, KeyAggContext};
pub use musig2::{PartialSignature, PubNonce};
#[cfg(any(test, feature="test-support"))]
pub use musig2::SecNonce;

mod public_derivation_cache;
use public_derivation_cache::PublicDerivations;

mod session;
pub use session::Session;

use crate::spend_verification::script::common::{Cosigner, Keychain};

/// BIP-328 synthetic chain code for a MuSig2 aggregate xpub.
pub const BIP328_CHAIN_CODE: [u8; 32] = [
    0x86, 0x80, 0x87, 0xca, 0x02, 0xa6, 0xf9, 0x74, 0xc4, 0x59, 0x89, 0x24, 0xc3, 0x6b, 0x57, 0x76,
    0x2d, 0x32, 0xcb, 0x45, 0x71, 0x71, 0x67, 0xe3, 0x00, 0x62, 0x2c, 0x71, 0x67, 0xe3, 0x89, 0x65,
];

/// Catalog bound: same as negotiated table size.
pub const MAX_SIGNERS: usize = 20;

/// How far a script-only change lookup may walk. Matches BDK's default gap
/// plus indexes burned by `reveal_next_address` on failed prepares.
const SCRIPT_INDEX_LIMIT: u32 = 256;

/// Failure to build or derive a MuSig2 key-path policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Musig2Error {
    /// Fewer than two or more than [`MAX_SIGNERS`] accounts.
    SignerCount,
    /// Two seats share an x-only account authority.
    Overlap,
    /// Network, origin, or BIP32 child is unusable.
    Invalid,
    /// Key aggregation or a tweak produced the point at infinity.
    Aggregation,
    /// A nonce, partial, or aggregate signature did not verify.
    Session,
}

impl fmt::Display for Musig2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignerCount => write!(f, "musig2 signer count is outside 2..={MAX_SIGNERS}"),
            Self::Overlap => write!(f, "musig2 participant keys are not distinct"),
            Self::Invalid => write!(f, "musig2 policy material is invalid"),
            Self::Aggregation => write!(f, "musig2 key aggregation failed"),
            Self::Session => write!(f, "musig2 signing session failed"),
        }
    }
}

impl std::error::Error for Musig2Error {}

/// All-HD n-of-n Taproot key-path wallet, one aggregate xpub, no script leaf.
/// Clones share bounded successful public derivations under this immutable
/// policy. No coins, nonces, messages, or signing permission are cached.
#[derive(Clone)]
pub struct RangedMusig2 {
    network: Network,
    cosigners: Vec<Cosigner>,
    sorted_keys: Vec<PublicKey>,
    key_aggregation: Arc<KeyAggContext>,
    public_derivations: Arc<PublicDerivations>,
    aggregate_xpub: Xpub,
    external_text: String,
    internal_text: String,
    /// Reverse map filled as scripts are derived. Shared across clones so a
    /// later `hold()` does not repeat KeyAgg for the same change script.
    scripts: Arc<Mutex<HashMap<ScriptBuf, (Keychain, u32)>>>,
}

impl PartialEq for RangedMusig2 {
    fn eq(&self, other: &Self) -> bool {
        self.network == other.network
            && self.cosigners == other.cosigners
            && self.sorted_keys == other.sorted_keys
            && self.aggregate_xpub == other.aggregate_xpub
            && self.external_text == other.external_text
            && self.internal_text == other.internal_text
    }
}

impl Eq for RangedMusig2 {}

impl fmt::Debug for RangedMusig2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RangedMusig2")
            .field("network", &self.network)
            .field("cosigners", &self.cosigners)
            .field("aggregate_xpub", &self.aggregate_xpub)
            .finish_non_exhaustive()
    }
}

impl RangedMusig2 {
    /// Aggregate the account keys after BIP-390 `KeySort`.
    pub fn new(network: Network, cosigners: Vec<Cosigner>) -> Result<Self, Musig2Error> {
        if !(2..=MAX_SIGNERS).contains(&cosigners.len()) {
            return Err(Musig2Error::SignerCount);
        }
        let expected = NetworkKind::from(network);
        let mut seen = std::collections::BTreeSet::new();
        for c in &cosigners {
            if c.account_xpub().network != expected {
                return Err(Musig2Error::Invalid);
            }
            if !seen.insert(c.account_xpub().public_key.x_only_public_key().0) {
                return Err(Musig2Error::Overlap);
            }
        }
        let mut sorted_keys: Vec<PublicKey> = cosigners
            .iter()
            .map(|c| c.account_xpub().public_key)
            .collect();
        sorted_keys.sort();
        let ctx = KeyAggContext::new(sorted_keys.iter().copied())
            .map_err(|_| Musig2Error::Aggregation)?;
        let aggregate: PublicKey = ctx.aggregated_pubkey();
        let aggregate_xpub = Xpub {
            network: expected,
            depth: 0,
            parent_fingerprint: Fingerprint::default(),
            child_number: ChildNumber::from_normal_idx(0).map_err(|_| Musig2Error::Invalid)?,
            chain_code: ChainCode::from(BIP328_CHAIN_CODE),
            public_key: aggregate,
        };
        let external_text = watch_descriptor(&aggregate_xpub, 0)?;
        let internal_text = watch_descriptor(&aggregate_xpub, 1)?;
        let out = Self {
            network,
            cosigners,
            sorted_keys,
            key_aggregation: Arc::new(ctx),
            public_derivations: Default::default(),
            aggregate_xpub,
            external_text,
            internal_text,
            scripts: Arc::new(Mutex::new(HashMap::new())),
        };
        out.script_pubkey(Keychain::External, 0)?;
        out.script_pubkey(Keychain::Internal, 0)?;
        Ok(out)
    }

    /// Bitcoin network used for addresses.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Always `n`; MuSig2 has no threshold below the roster.
    pub fn threshold(&self) -> u16 {
        self.cosigners.len() as u16
    }

    /// Number of seats.
    pub fn signer_count(&self) -> usize {
        self.cosigners.len()
    }

    /// Seat-order account keys.
    pub fn account_cosigners(&self) -> &[Cosigner] {
        &self.cosigners
    }

    /// BIP-328 aggregate xpub (untweaked KeyAgg output).
    pub fn aggregate_xpub(&self) -> Xpub {
        self.aggregate_xpub
    }

    /// BDK-parseable `tr(agg/0/*)` or `tr(agg/1/*)` including checksum.
    pub fn descriptor(&self, keychain: Keychain) -> &str {
        match keychain {
            Keychain::External => &self.external_text,
            Keychain::Internal => &self.internal_text,
        }
    }

    /// Output script at one unhardened index.
    pub fn script_pubkey(&self, keychain: Keychain, index: u32) -> Result<ScriptBuf, Musig2Error> {
        let script = ScriptBuf::new_p2tr_tweaked(self.output_key(keychain, index)?);
        self.remember_script(&script, keychain, index);
        Ok(script)
    }

    /// Address at one unhardened index.
    pub fn address(&self, keychain: Keychain, index: u32) -> Result<Address, Musig2Error> {
        Address::from_script(&self.script_pubkey(keychain, index)?, self.network)
            .map_err(|_| Musig2Error::Invalid)
    }

    /// Internal key after BIP-328 `/branch/index`, before the TapTweak.
    pub fn internal_key(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<bitcoin::secp256k1::XOnlyPublicKey, Musig2Error> {
        let ctx = self.bip32_context(keychain, index)?;
        let pk: PublicKey = ctx.aggregated_pubkey();
        Ok(pk.x_only_public_key().0)
    }

    /// Signing context: KeyAgg + BIP-32 tweaks + unspendable TapTweak.
    pub fn signing_context(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<KeyAggContext, Musig2Error> {
        if index >= 1 << 31 {
            return Err(Musig2Error::Invalid);
        }
        if let Some(context) = self.public_derivations.signing(keychain, index)? {
            return Ok(context);
        }
        let context = self
            .bip32_context(keychain, index)?
            .with_unspendable_taproot_tweak()
            .map_err(|_| Musig2Error::Aggregation)?;
        self.public_derivations
            .record_signing(keychain, index, context.clone())?;
        Ok(context)
    }

    /// Sorted KeyAgg participant keys (account level).
    pub fn sorted_participant_keys(&self) -> &[PublicKey] {
        &self.sorted_keys
    }

    /// Seat index of an account public key, if it sits at this table.
    pub fn seat_of(&self, key: &PublicKey) -> Option<usize> {
        self.cosigners
            .iter()
            .position(|c| c.account_xpub().public_key == *key)
    }

    fn output_key(&self, keychain: Keychain, index: u32) -> Result<TweakedPublicKey, Musig2Error> {
        let ctx = self.signing_context(keychain, index)?;
        let pk: PublicKey = ctx.aggregated_pubkey();
        Ok(TweakedPublicKey::dangerous_assume_tweaked(
            pk.x_only_public_key().0,
        ))
    }

    /// Independently derived payment facts for an unsigned key-path PSBT.
    pub fn review_payment_with_output_positions(
        &self,
        psbt: &Psbt,
        evidence: &[crate::spend_verification::script::InputEvidence],
        positions: &std::collections::BTreeMap<ScriptBuf, (Keychain, u32)>,
    ) -> Result<crate::spend_verification::script::PaymentReview, Musig2Error> {
        let mut review = self.review_payment(psbt, evidence)?;
        for output in &mut review.outputs {
            if let Some(&(keychain, derivation_index)) = positions.get(&output.txout.script_pubkey)
            {
                if self
                    .script_pubkey(keychain, derivation_index)
                    .is_ok_and(|script| script == output.txout.script_pubkey)
                {
                    output.ownership = crate::spend_verification::script::OutputOwnership::Owned {
                        keychain,
                        derivation_index,
                    };
                }
            }
        }
        Ok(review)
    }

    /// Independently derived payment facts for an unsigned key-path PSBT.
    pub fn review_payment(
        &self,
        psbt: &Psbt,
        evidence: &[crate::spend_verification::script::InputEvidence],
    ) -> Result<crate::spend_verification::script::PaymentReview, Musig2Error> {
        if evidence.is_empty()
            || evidence.len() != psbt.unsigned_tx.input.len()
            || evidence.len() != psbt.inputs.len()
            || psbt.outputs.len() != psbt.unsigned_tx.output.len()
            || psbt.unsigned_tx.output.is_empty()
            || psbt
                .unsigned_tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .collect::<BTreeSet<_>>()
                .len()
                != evidence.len()
        {
            return Err(Musig2Error::Invalid);
        }
        let mut total_in = 0u64;
        for (index, item) in evidence.iter().enumerate() {
            if item.input_index() as usize != index
                || item.outpoint() != psbt.unsigned_tx.input[index].previous_output
                || self.script_pubkey(item.keychain(), item.derivation_index())?
                    != item.txout().script_pubkey
            {
                return Err(Musig2Error::Invalid);
            }
            total_in = total_in
                .checked_add(item.txout.value.to_sat())
                .ok_or(Musig2Error::Invalid)?;
        }
        let transaction = &psbt.unsigned_tx;
        let total_out = transaction
            .output
            .iter()
            .try_fold(0u64, |n, o| n.checked_add(o.value.to_sat()))
            .ok_or(Musig2Error::Invalid)?;
        let fee_sat = total_in
            .checked_sub(total_out)
            .ok_or(Musig2Error::Invalid)?;
        // Marker + flag, then one stack-count byte, one length byte and a
        // 64-byte DEFAULT Schnorr signature per native key-path input.
        let extra = Weight::from_wu(2 + 66 * evidence.len() as u64);
        let maximum = transaction.weight() + extra;
        let unsigned = transaction.weight();
        let min_rate = if maximum.to_wu() == 0 {
            0
        } else {
            fee_sat.saturating_mul(1000) / maximum.to_wu()
        };
        let max_rate = if unsigned.to_wu() == 0 {
            0
        } else {
            fee_sat
                .saturating_mul(1000)
                .saturating_add(unsigned.to_wu() - 1)
                / unsigned.to_wu()
        };
        let outputs = transaction
            .output
            .iter()
            .zip(&psbt.outputs)
            .enumerate()
            .map(|(output_index, (txout, psbt_output))| crate::spend_verification::script::OutputReview {
                output_index: output_index as u32,
                txout: txout.clone(),
                ownership: self.classify_output(txout, psbt_output),
            })
            .collect();
        Ok(crate::spend_verification::script::PaymentReview {
            bitcoin_transaction_version: transaction.version.0,
            absolute_lock_time: transaction.lock_time.to_consensus_u32(),
            absolute_lock_time_enabled: transaction.is_lock_time_enabled(),
            explicitly_rbf: transaction.is_explicitly_rbf(),
            input_sequences: transaction.input.iter().map(|i| i.sequence.0).collect(),
            relative_timelock_input_indices: (transaction.version.0 >= 2)
                .then(|| {
                    transaction
                        .input
                        .iter()
                        .enumerate()
                        .filter_map(|(i, input)| {
                            input.sequence.is_relative_lock_time().then_some(i as u32)
                        })
                        .collect()
                })
                .unwrap_or_default(),
            maximum_finalized_weight_wu: maximum.to_wu(),
            maximum_finalized_vbytes: maximum.to_vbytes_ceil(),
            fee_sat,
            minimum_fee_rate_sat_per_kwu: min_rate,
            maximum_fee_rate_sat_per_kwu: max_rate,
            outputs,
        })
    }

    fn classify_output(
        &self,
        txout: &bitcoin::TxOut,
        psbt_output: &PsbtOutput,
    ) -> crate::spend_verification::script::OutputOwnership {
        // BDK `tr(agg/1/*)` may omit BIP-371 `tap_internal_key`, or set it to a
        // derived key that does not match this policy's KeyAgg internal key.
        // The output script is the proof. PSBT derivation is only a hint: we
        // derive that one index and compare scripts. A script map absorbs the
        // no-metadata case without walking 0..256 on every later hold().
        if !txout.script_pubkey.is_p2tr() {
            return if claims_taproot_ownership(psbt_output) {
                crate::spend_verification::script::OutputOwnership::ScriptMismatch
            } else {
                crate::spend_verification::script::OutputOwnership::Foreign
            };
        }
        if let Some((keychain, derivation_index)) = derivation_hint(psbt_output) {
            if let Ok(script) = self.script_pubkey(keychain, derivation_index) {
                if script == txout.script_pubkey {
                    return crate::spend_verification::script::OutputOwnership::Owned {
                        keychain,
                        derivation_index,
                    };
                }
            }
        }
        if let Some((keychain, derivation_index)) = self.owned_script(&txout.script_pubkey) {
            return crate::spend_verification::script::OutputOwnership::Owned {
                keychain,
                derivation_index,
            };
        }
        if claims_taproot_ownership(psbt_output) {
            crate::spend_verification::script::OutputOwnership::ScriptMismatch
        } else {
            crate::spend_verification::script::OutputOwnership::Foreign
        }
    }

    fn remember_script(&self, script: &ScriptBuf, keychain: Keychain, index: u32) {
        self.scripts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(script.clone(), (keychain, index));
    }

    fn owned_script(&self, script: &ScriptBuf) -> Option<(Keychain, u32)> {
        {
            let cache = self
                .scripts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(&found) = cache.get(script) {
                return Some(found);
            }
            if cache.len() >= (SCRIPT_INDEX_LIMIT as usize).saturating_mul(2) {
                return None;
            }
        }
        for keychain in [Keychain::External, Keychain::Internal] {
            for index in 0..SCRIPT_INDEX_LIMIT {
                {
                    let cache = self
                        .scripts
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    if let Some(&found) = cache.get(script) {
                        return Some(found);
                    }
                    if cache.values().any(|&pair| pair == (keychain, index)) {
                        continue;
                    }
                }
                let derived = match self.output_key(keychain, index) {
                    Ok(key) => ScriptBuf::new_p2tr_tweaked(key),
                    Err(_) => continue,
                };
                let mut cache = self
                    .scripts
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                cache.insert(derived.clone(), (keychain, index));
                if &derived == script {
                    return Some((keychain, index));
                }
            }
        }
        None
    }

    fn bip32_context(&self, keychain: Keychain, index: u32) -> Result<KeyAggContext, Musig2Error> {
        if index >= 1 << 31 {
            return Err(Musig2Error::Invalid);
        }
        if let Some(context) = self.public_derivations.bip32(keychain, index)? {
            return Ok(context);
        }
        let context = self.bip32_context_uncached(keychain, index)?;
        self.public_derivations
            .record_bip32(keychain, index, context.clone())?;
        Ok(context)
    }

    fn bip32_context_uncached(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<KeyAggContext, Musig2Error> {
        if index >= 1 << 31 {
            return Err(Musig2Error::Invalid);
        }
        let mut ctx = (*self.key_aggregation).clone();
        let branch = keychain.index();
        let (t0, chain_code) = bip32_tweak(&self.aggregate_xpub, branch)?;
        ctx = apply_plain_tweak(ctx, t0)?;
        // Derive the child chain code even when IL is zero. Zero is a valid
        // identity plain tweak, although the MuSig adapter accepts only
        // nonzero SecretKey values. This does not apply to x-only tweaks.
        let mid = Xpub {
            network: self.aggregate_xpub.network,
            depth: 1,
            parent_fingerprint: self.aggregate_xpub.fingerprint(),
            child_number: ChildNumber::from_normal_idx(branch).map_err(|_| Musig2Error::Invalid)?,
            public_key: ctx.aggregated_pubkey(),
            chain_code,
        };
        let (t1, _) = bip32_tweak(&mid, index)?;
        apply_plain_tweak(ctx, t1)
    }
}

fn claims_taproot_ownership(output: &PsbtOutput) -> bool {
    output.tap_internal_key.is_some()
        || !output.tap_key_origins.is_empty()
        || !output.bip32_derivation.is_empty()
        || output.tap_tree.is_some()
}

fn derivation_hint(output: &PsbtOutput) -> Option<(Keychain, u32)> {
    let mut candidates = BTreeSet::new();
    for (_, path) in output.bip32_derivation.values() {
        if let Some(candidate) = branch_and_index(path) {
            candidates.insert(candidate);
        }
    }
    for (_, (_, path)) in output.tap_key_origins.values() {
        if let Some(candidate) = branch_and_index(path) {
            candidates.insert(candidate);
        }
    }
    if candidates.len() != 1 {
        return None;
    }
    candidates.into_iter().next()
}

fn branch_and_index(path: &DerivationPath) -> Option<(Keychain, u32)> {
    let children = path.as_ref();
    let (branch, index) = match children {
        [.., branch, index] => (u32::from(*branch), u32::from(*index)),
        _ => return None,
    };
    if (branch | index) & (1 << 31) != 0 {
        return None;
    }
    let keychain = match branch {
        0 => Keychain::External,
        1 => Keychain::Internal,
        _ => return None,
    };
    Some((keychain, index))
}



/// Parse a 66-byte BIP-327 pubnonce.
pub fn parse_pubnonce(bytes: &[u8]) -> Result<PubNonce, Musig2Error> {
    let raw: [u8; 66] = bytes.try_into().map_err(|_| Musig2Error::Session)?;
    PubNonce::try_from(raw).map_err(|_| Musig2Error::Session)
}

/// Sum published nonces in seat order.
pub fn aggregate_nonces(nonces: &[PubNonce]) -> Result<AggNonce, Musig2Error> {
    if nonces.len() < 2 {
        return Err(Musig2Error::Session);
    }
    Ok(AggNonce::sum(nonces.iter().cloned()))
}



/// Verify a peer partial against this wallet's frozen nonce-set.
pub fn check_partial(
    ctx: &KeyAggContext,
    partial: &[u8],
    pubkey: PublicKey,
    pubnonce: &PubNonce,
    aggregated_nonce: &AggNonce,
    message: [u8; 32],
) -> Result<(), Musig2Error> {
    let raw: [u8; 32] = partial.try_into().map_err(|_| Musig2Error::Session)?;
    let sig = PartialSignature::try_from(raw).map_err(|_| Musig2Error::Session)?;
    verify_partial(ctx, sig, aggregated_nonce, pubkey, pubnonce, message)
        .map_err(|_| Musig2Error::Session)
}

/// Aggregate verified partials into a BIP-340 signature.
pub fn finalize_signature(
    ctx: &KeyAggContext,
    aggregated_nonce: &AggNonce,
    partials: &[[u8; 32]],
    message: [u8; 32],
) -> Result<bitcoin::secp256k1::schnorr::Signature, Musig2Error> {
    let parsed = partials
        .iter()
        .map(|p| PartialSignature::try_from(*p).map_err(|_| Musig2Error::Session))
        .collect::<Result<Vec<_>, _>>()?;
    aggregate_partial_signatures(ctx, aggregated_nonce, parsed, message)
        .map_err(|_| Musig2Error::Session)
}









fn watch_descriptor(xpub: &Xpub, branch: u32) -> Result<String, Musig2Error> {
    let raw = format!("tr({xpub}/{branch}/*)");
    let checksum = desc_checksum(&raw).map_err(|_| Musig2Error::Invalid)?;
    Ok(format!("{raw}#{checksum}"))
}

fn apply_plain_tweak(
    ctx: KeyAggContext,
    tweak: Option<SecretKey>,
) -> Result<KeyAggContext, Musig2Error> {
    match tweak {
        Some(tweak) => ctx
            .with_plain_tweak(tweak)
            .map_err(|_| Musig2Error::Aggregation),
        None => Ok(ctx),
    }
}

fn bip32_tweak(parent: &Xpub, index: u32) -> Result<(Option<SecretKey>, ChainCode), Musig2Error> {
    if index >= 1 << 31 {
        return Err(Musig2Error::Invalid);
    }
    let mut engine = hmac::HmacEngine::<sha512::Hash>::new(parent.chain_code.as_bytes());
    engine.input(&parent.public_key.serialize());
    engine.input(&index.to_be_bytes());
    let hmac = hmac::Hmac::<sha512::Hash>::from_engine(engine);
    parse_bip32_tweak(hmac.as_byte_array())
}

fn parse_bip32_tweak(hmac: &[u8; 64]) -> Result<(Option<SecretKey>, ChainCode), Musig2Error> {
    let il: [u8; 32] = hmac[..32].try_into().expect("32-byte left half");
    let chain: [u8; 32] = hmac[32..].try_into().expect("32-byte right half");
    let tweak = if il == [0; 32] {
        None
    } else {
        Some(SecretKey::from_slice(&il).map_err(|_| Musig2Error::Invalid)?)
    };
    Ok((tweak, ChainCode::from(chain)))
}

#[cfg(test)]
mod zero_tweak_tests {
    use super::*;

    #[test]
    fn plain_zero_keeps_the_group_key_and_advances_the_chain_code() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let a = SecretKey::from_slice(&[1; 32]).unwrap();
        let b = SecretKey::from_slice(&[2; 32]).unwrap();
        let ctx = KeyAggContext::new([
            PublicKey::from_secret_key(&secp, &a),
            PublicKey::from_secret_key(&secp, &b),
        ])
        .unwrap();
        let before: PublicKey = ctx.aggregated_pubkey();
        let mut hmac = [0; 64];
        hmac[32..].fill(7);
        let (tweak, chain) = parse_bip32_tweak(&hmac).unwrap();
        assert!(tweak.is_none());
        assert_eq!(chain.to_bytes(), [7; 32]);
        let after: PublicKey = apply_plain_tweak(ctx, tweak).unwrap().aggregated_pubkey();
        assert_eq!(before, after);
        hmac[..32].fill(255);
        assert!(parse_bip32_tweak(&hmac).is_err());
    }
}

#[cfg(any(test, feature="test-support"))]
#[path="../../../../tests/support/musig_nonce.rs"]
mod musig_nonce;
#[cfg(any(test, feature="test-support"))]
pub use musig_nonce::{public_nonce,create_partial,generate_secnonce,pooled_secnonce,parse_secnonce,serialize_secnonce};
