//! BIP445 key-path threshold wallet with an explicitly versioned group HD rule.
//!
//! The group key is ChillDKG's output, including its native safety tweak. The
//! original shares are never changed by address derivation: BIP445 receives the
//! two plain BIP32 offsets and one x-only TapTweak at signing time.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use bitcoin::bip32::{ChainCode, ChildNumber, Fingerprint, Xpub};
use bitcoin::hashes::{hmac, sha256, sha512, Hash, HashEngine};
use bitcoin::key::TweakedPublicKey;
use bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::taproot::TapTweakHash;
use bitcoin::{Address, Network, NetworkKind, Psbt, ScriptBuf, Weight};
use crate::spend_verification::frost::{ThresholdInfo, Tweak};
use miniscript::descriptor::checksum::desc_checksum;

use crate::spend_verification::script::{InputEvidence, Keychain, OutputOwnership, OutputReview, PaymentReview};

mod public_derivation_cache;
use public_derivation_cache::PublicDerivations;

/// Application HD domain; this is not a BIP445 or BIP328 chain-code convention.
pub const HD_CHAIN_DOMAIN: &str = "Roundtable/FROST/BIP445/HDChain/v1";
/// Maximum inputs and outputs in the reference-wallet profile.
pub const MAX_TRANSACTION_ITEMS: usize = 32;

/// Invalid threshold material, address derivation, or payment review.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrostError {
    /// Public threshold material or supported quorum is invalid.
    Policy,
    /// The exact child or tweak cannot be represented by this wallet backend.
    Derivation,
    /// Transaction evidence or the key-path-only profile does not match.
    Payment,
}
impl fmt::Display for FrostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FROST wallet: {self:?}")
    }
}
impl std::error::Error for FrostError {}

/// An already validated threshold key and its two public BDK descriptors.
/// Clones share bounded reuse of successful public derivations under this
/// immutable policy. No wallet coins, nonces or signing permission are retained.
#[derive(Clone)]
pub struct RangedFrost {
    network: Network,
    threshold: ThresholdInfo,
    group_xpub: Xpub,
    descriptors: [String; 2],
    public_derivations: std::sync::Arc<PublicDerivations>,
}
// Equality and diagnostics describe the original public policy, independent of
// which pure calculations have run. The cache cannot change or cross its scope.
impl PartialEq for RangedFrost {
    fn eq(&self, other: &Self) -> bool {
        self.network == other.network
            && self.threshold == other.threshold
            && self.group_xpub == other.group_xpub
            && self.descriptors == other.descriptors
    }
}
impl Eq for RangedFrost {}
impl fmt::Debug for RangedFrost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RangedFrost")
            .field("network", &self.network)
            .field("threshold", &self.threshold)
            .field("group_xpub", &self.group_xpub)
            .field("descriptors", &self.descriptors)
            .finish()
    }
}
impl RangedFrost {
    /// Construct a supported 2-of-2, 2-of-3, or 3-of-5 wallet from certified DKG output.
    /// Certification and authenticated roster binding remain the caller's job.
    pub fn new(network: Network, threshold: ThresholdInfo) -> Result<Self, FrostError> {
        if !matches!(
            (threshold.threshold(), threshold.public_shares().len()),
            (2, 2) | (2, 3) | (3, 5)
        ) {
            return Err(FrostError::Policy);
        }
        let root = threshold.root();
        let group_xpub = Xpub {
            network: NetworkKind::from(network),
            depth: 0,
            parent_fingerprint: Fingerprint::default(),
            child_number: ChildNumber::from_normal_idx(0).map_err(|_| FrostError::Derivation)?,
            chain_code: ChainCode::from(tagged_hash(HD_CHAIN_DOMAIN.as_bytes(), &root)),
            public_key: PublicKey::from_slice(&root).map_err(|_| FrostError::Policy)?,
        };
        let descriptors = [
            watch_descriptor(&group_xpub, 0)?,
            watch_descriptor(&group_xpub, 1)?,
        ];
        let result = Self {
            network,
            threshold,
            group_xpub,
            descriptors,
            public_derivations: Default::default(),
        };
        result.script_pubkey(Keychain::External, 0)?;
        result.script_pubkey(Keychain::Internal, 0)?;
        Ok(result)
    }
    /// Address network.
    pub fn network(&self) -> Network {
        self.network
    }
    /// Original validated threshold information, before address-level tweaks.
    pub fn threshold_info(&self) -> &ThresholdInfo {
        &self.threshold
    }
    /// Required number of selected signers.
    pub fn threshold(&self) -> u16 {
        self.threshold.threshold() as u16
    }
    /// Complete authenticated roster size.
    pub fn signer_count(&self) -> usize {
        self.threshold.public_shares().len()
    }
    /// Synthetic depth-zero group xpub with the Roundtable HD chain code.
    pub fn group_xpub(&self) -> Xpub {
        self.group_xpub
    }
    /// Checksummed BDK-compatible key-path-only descriptor.
    pub fn descriptor(&self, keychain: Keychain) -> &str {
        &self.descriptors[keychain.index() as usize]
    }
    /// Exact internal key after the two unhardened BIP32 children.
    pub fn internal_key(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<XOnlyPublicKey, FrostError> {
        Ok(self
            .derive_children(keychain, index)?
            .0
            .public_key
            .x_only_public_key()
            .0)
    }
    /// Original-share signing tweaks: plain branch, plain index, x-only TapTweak.
    pub fn signing_tweaks(&self, keychain: Keychain, index: u32) -> Result<Vec<Tweak>, FrostError> {
        self.signing_tweaks_and_key(keychain, index)
            .map(|(tweaks, _)| tweaks)
    }
    /// Original-share tweaks and their full compressed signing key.
    /// The key is independently checked against rust-bitcoin's derivation.
    /// Returning both preserves parity and avoids repeating curve operations
    /// when a caller needs to bind the complete public signing context.
    pub fn signing_tweaks_and_key(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<(Vec<Tweak>, [u8; 33]), FrostError> {
        if let Some(signing) = self.public_derivations.signing(keychain, index)? {
            return Ok(signing);
        }
        let (child, mut tweaks) = self.derive_children(keychain, index)?;
        let internal = child.public_key.x_only_public_key().0;
        let tweak = TapTweakHash::from_key_and_tweak(internal, None).to_byte_array();
        Scalar::from_be_bytes(tweak).map_err(|_| FrostError::Derivation)?;
        tweaks.push(Tweak {
            scalar: tweak,
            xonly: true,
        });
        let actual = crate::spend_verification::frost::tweaked_key(self.threshold.root(), &tweaks)
            .map_err(|_| FrostError::Derivation)?;
        let (expected, parity) = internal
            .add_tweak(
                &Secp256k1::verification_only(),
                &Scalar::from_be_bytes(tweak).map_err(|_| FrostError::Derivation)?,
            )
            .map_err(|_| FrostError::Derivation)?;
        if actual != expected.public_key(parity).serialize() {
            return Err(FrostError::Derivation);
        }
        self.public_derivations
            .record_signing(keychain, index, (tweaks.clone(), actual))?;
        Ok((tweaks, actual))
    }
    /// Final BIP341 output key independently derived through rust-bitcoin.
    pub fn output_key(&self, keychain: Keychain, index: u32) -> Result<XOnlyPublicKey, FrostError> {
        if let Some(key) = self.public_derivations.output(keychain, index)? {
            return Ok(key);
        }
        let internal = self.internal_key(keychain, index)?;
        let tweak =
            Scalar::from_be_bytes(TapTweakHash::from_key_and_tweak(internal, None).to_byte_array())
                .map_err(|_| FrostError::Derivation)?;
        let (key, _) = internal
            .add_tweak(&Secp256k1::verification_only(), &tweak)
            .map_err(|_| FrostError::Derivation)?;
        self.public_derivations
            .record_output(keychain, index, key)?;
        Ok(key)
    }
    /// Output script at exactly this branch/index; no silent child substitution.
    pub fn script_pubkey(&self, keychain: Keychain, index: u32) -> Result<ScriptBuf, FrostError> {
        Ok(ScriptBuf::new_p2tr_tweaked(
            TweakedPublicKey::dangerous_assume_tweaked(self.output_key(keychain, index)?),
        ))
    }
    /// Address for an exact supported branch/index.
    pub fn address(&self, keychain: Keychain, index: u32) -> Result<Address, FrostError> {
        Address::from_script(&self.script_pubkey(keychain, index)?, self.network)
            .map_err(|_| FrostError::Derivation)
    }
    fn derive_children(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<(Xpub, Vec<Tweak>), FrostError> {
        if index >= (1 << 31) {
            return Err(FrostError::Derivation);
        }
        if let Some(children) = self.public_derivations.children(keychain, index)? {
            return Ok(children);
        }
        // Curve work and independent derivation checks never hold a cache lock.
        let children = self.derive_children_uncached(keychain, index)?;
        self.public_derivations
            .record_children(keychain, index, children.clone())?;
        Ok(children)
    }
    fn derive_children_uncached(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<(Xpub, Vec<Tweak>), FrostError> {
        if index >= (1 << 31) {
            return Err(FrostError::Derivation);
        }
        let (branch, first) = child_with_tweak(self.group_xpub, keychain.index())?;
        let (child, second) = child_with_tweak(branch, index)?;
        Ok((
            child,
            vec![
                Tweak {
                    scalar: first,
                    xonly: false,
                },
                Tweak {
                    scalar: second,
                    xonly: false,
                },
            ],
        ))
    }
    /// Review trusted prevouts and exact outputs. Output hints are always checked
    /// against this policy; no search limit or peer origin claim establishes ownership.
    pub fn review_payment(
        &self,
        psbt: &Psbt,
        evidence: &[InputEvidence],
        output_derivations: &BTreeMap<ScriptBuf, (Keychain, u32)>,
    ) -> Result<PaymentReview, FrostError> {
        let tx = &psbt.unsigned_tx;
        if evidence.is_empty()
            || evidence.len() > MAX_TRANSACTION_ITEMS
            || evidence.len() != tx.input.len()
            || evidence.len() != psbt.inputs.len()
            || tx.output.is_empty()
            || tx.output.len() > MAX_TRANSACTION_ITEMS
            || psbt.outputs.len() != tx.output.len()
            || tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .collect::<BTreeSet<_>>()
                .len()
                != tx.input.len()
            || tx
                .input
                .iter()
                .any(|i| !i.script_sig.is_empty() || !i.witness.is_empty())
        {
            return Err(FrostError::Payment);
        }
        let mut total_in = 0u64;
        for (index, item) in evidence.iter().enumerate() {
            if item.input_index() as usize != index
                || item.outpoint() != tx.input[index].previous_output
                || self.script_pubkey(item.keychain(), item.derivation_index())?
                    != item.txout().script_pubkey
            {
                return Err(FrostError::Payment);
            }
            let input = &psbt.inputs[index];
            if input.sighash_type.is_some_and(|s| {
                s.taproot_hash_ty() != Ok(bitcoin::sighash::TapSighashType::Default)
            }) || input
                .tap_key_sig
                .is_some_and(|s| s.sighash_type != bitcoin::sighash::TapSighashType::Default)
                || !input.tap_scripts.is_empty()
                || !input.tap_script_sigs.is_empty()
                || input.tap_merkle_root.is_some()
                || input.redeem_script.is_some()
                || input.witness_script.is_some()
                || !input.partial_sigs.is_empty()
                || input
                    .tap_key_origins
                    .values()
                    .any(|(leaves, _)| !leaves.is_empty())
                || input
                    .final_script_sig
                    .as_ref()
                    .is_some_and(|s| !s.is_empty())
                || input
                    .final_script_witness
                    .as_ref()
                    .is_some_and(|w| w.len() != 1 || w.iter().next().is_none_or(|s| s.len() != 64))
            {
                return Err(FrostError::Payment);
            }
            total_in = total_in
                .checked_add(item.txout().value.to_sat())
                .ok_or(FrostError::Payment)?;
        }
        let total_out = tx
            .output
            .iter()
            .try_fold(0u64, |n, o| n.checked_add(o.value.to_sat()))
            .ok_or(FrostError::Payment)?;
        let fee_sat = total_in.checked_sub(total_out).ok_or(FrostError::Payment)?;
        let maximum = tx.weight() + Weight::from_wu(2 + 66 * evidence.len() as u64);
        let unsigned = tx.weight().to_wu();
        let outputs = tx
            .output
            .iter()
            .zip(&psbt.outputs)
            .enumerate()
            .map(|(index, (out, meta))| {
                let hints = output_hints(meta, output_derivations.get(&out.script_pubkey).copied());
                let mut matches = hints.iter().filter_map(|&(branch, child)| {
                    self.script_pubkey(branch, child)
                        .ok()
                        .filter(|s| *s == out.script_pubkey)
                        .map(|_| (branch, child))
                });
                let ownership = if let Some((keychain, derivation_index)) = matches.next() {
                    if matches.next().is_some() {
                        OutputOwnership::AmbiguousDerivation {
                            candidates: hints.len(),
                        }
                    } else {
                        OutputOwnership::Owned {
                            keychain,
                            derivation_index,
                        }
                    }
                } else if !hints.is_empty()
                    || meta.tap_internal_key.is_some()
                    || !meta.tap_key_origins.is_empty()
                    || !meta.bip32_derivation.is_empty()
                    || meta.tap_tree.is_some()
                {
                    OutputOwnership::ScriptMismatch
                } else {
                    OutputOwnership::Foreign
                };
                OutputReview {
                    output_index: index as u32,
                    txout: out.clone(),
                    ownership,
                }
            })
            .collect();
        Ok(PaymentReview {
            bitcoin_transaction_version: tx.version.0,
            absolute_lock_time: tx.lock_time.to_consensus_u32(),
            absolute_lock_time_enabled: tx.is_lock_time_enabled(),
            explicitly_rbf: tx.is_explicitly_rbf(),
            input_sequences: tx.input.iter().map(|i| i.sequence.0).collect(),
            relative_timelock_input_indices: tx
                .input
                .iter()
                .enumerate()
                .filter_map(|(i, input)| {
                    (tx.version.0 >= 2 && input.sequence.is_relative_lock_time())
                        .then_some(i as u32)
                })
                .collect(),
            maximum_finalized_weight_wu: maximum.to_wu(),
            maximum_finalized_vbytes: maximum.to_vbytes_ceil(),
            fee_sat,
            minimum_fee_rate_sat_per_kwu: fee_sat.saturating_mul(1000) / maximum.to_wu(),
            maximum_fee_rate_sat_per_kwu: fee_sat.saturating_mul(1000).saturating_add(unsigned - 1)
                / unsigned,
            outputs,
        })
    }
}
fn tagged_hash(tag: &[u8], value: &[u8]) -> [u8; 32] {
    let tag = sha256::Hash::hash(tag).to_byte_array();
    let mut engine = sha256::Hash::engine();
    engine.input(&tag);
    engine.input(&tag);
    engine.input(value);
    sha256::Hash::from_engine(engine).to_byte_array()
}
fn watch_descriptor(xpub: &Xpub, branch: u32) -> Result<String, FrostError> {
    let body = format!("tr({xpub}/{branch}/*)");
    let checksum = desc_checksum(&body).map_err(|_| FrostError::Policy)?;
    Ok(format!("{body}#{checksum}"))
}
fn child_with_tweak(parent: Xpub, index: u32) -> Result<(Xpub, [u8; 32]), FrostError> {
    let child_number = ChildNumber::from_normal_idx(index).map_err(|_| FrostError::Derivation)?;
    let mut hmac = hmac::HmacEngine::<sha512::Hash>::new(parent.chain_code.as_bytes());
    hmac.input(&parent.public_key.serialize());
    hmac.input(&index.to_be_bytes());
    let digest = hmac::Hmac::from_engine(hmac).to_byte_array();
    let offset: [u8; 32] = digest[..32]
        .try_into()
        .map_err(|_| FrostError::Derivation)?;
    // The pinned rust-bitcoin CKDpub backend rejects zero IL. Surface the same
    // exceptional limitation here, rather than deriving another address index.
    SecretKey::from_slice(&offset).map_err(|_| FrostError::Derivation)?;
    let child = parent
        .derive_pub(&Secp256k1::verification_only(), &[child_number])
        .map_err(|_| FrostError::Derivation)?;
    Ok((child, offset))
}
fn output_hints(
    meta: &bitcoin::psbt::Output,
    trusted: Option<(Keychain, u32)>,
) -> BTreeSet<(Keychain, u32)> {
    let mut out = BTreeSet::new();
    out.extend(trusted);
    let paths = meta
        .bip32_derivation
        .values()
        .map(|(_, p)| p)
        .chain(meta.tap_key_origins.values().map(|(_, (_, p))| p));
    for path in paths {
        if let [.., branch, index] = path.as_ref() {
            let (branch, index) = (u32::from(*branch), u32::from(*index));
            if index < (1 << 31) {
                match branch {
                    0 => {
                        out.insert((Keychain::External, index));
                    }
                    1 => {
                        out.insert((Keychain::Internal, index));
                    }
                    _ => {}
                }
            }
        }
    }
    out
}
