//! The P2MR signature hash, signing, verification and witnesses (spec §2.4).

use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighash, TapSighashType};
use bitcoin::{Transaction, TxOut, Witness};
use roundtable_shrincs::{self as shrincs, SignatureKind};

use crate::address::P2mrAddress;
use crate::keys::{P2mrKey, StaticKey, KEY_TYPE_SHRINCS, STATIC_CAPACITY};
use crate::Error;

/// The only hash type this wallet signs with: `SIGHASH_ALL`.
pub const HASH_TYPE: u8 = 0x01;
/// Byte size of a stateful signature of a static key, with its hash type.
pub const STATEFUL_SIGNATURE_SIZE: usize = 789 + 1;
/// Byte size of a stateless signature, with its hash type.
pub const STATELESS_SIGNATURE_SIZE: usize = shrincs::STATELESS_SIGNATURE_SIZE + 1;

const NO_CODESEPARATOR: u32 = 0xFFFF_FFFF;

/// The signature hash of input `input` for the main leaf of `address`: BIP 341's with
/// `ext_flag = 1`, the leaf hash, `key_version = 0x01` (the SHRINCS key type) and hash type
/// `SIGHASH_ALL`, as the Shrincsnet node computes it.
pub fn sighash(
    tx: &Transaction,
    input: usize,
    prevouts: &[TxOut],
    address: &P2mrAddress,
) -> Result<[u8; 32], Error> {
    let leaf_hash = address.leaf.leaf_hash();
    let mut data = Vec::with_capacity(256);
    SighashCache::new(tx)
        .taproot_encode_signing_data_to(
            &mut data,
            input,
            &Prevouts::All(prevouts),
            None,
            Some((leaf_hash, NO_CODESEPARATOR)),
            TapSighashType::All,
        )
        .map_err(|_| Error::Sighash)?;
    // The encoding ends with the leaf hash, the key version and the code separator position.
    // `bitcoin` writes key version 0, as BIP 342 does; the P2MR post-quantum leaf commits to the
    // key's type byte instead.
    let at = data.len() - 5;
    debug_assert_eq!(data[at], 0);
    data[at] = KEY_TYPE_SHRINCS;
    Ok(TapSighash::hash(&data).to_byte_array())
}

/// How a member signs one input.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SigningPath {
    /// With the position its state records reserved.
    Stateful {
        /// The position: the number of stateful signatures the key issued before.
        position: u64,
    },
    /// Without state.
    Stateless,
}

/// Signs a signature hash with a static key, verifies the result, and appends the hash type.
/// The caller must have reserved `position` in all its state records first.
pub fn sign(key: &StaticKey, sighash: &[u8; 32], path: SigningPath) -> Result<Vec<u8>, Error> {
    let counter = match path {
        SigningPath::Stateful { position } if position < STATIC_CAPACITY => Some(position),
        SigningPath::Stateful { .. } => return Err(Error::Exhausted),
        SigningPath::Stateless => None,
    };
    let mut sig = match (counter, key.cache()) {
        (_, Some(cache)) => {
            shrincs::sign_with_cache(sighash, b"", key.secret(), counter, None, cache)
        }
        (None, None) => shrincs::sign(sighash, b"", key.secret(), None, None),
        // A key rebuilt without its tree signs statelessly only.
        (Some(_), None) => return Err(Error::CacheMismatch),
    }
    .map_err(|_| Error::Signing)?;
    if !shrincs::verify(sighash, &sig, b"", &key.key().shrincs()) {
        return Err(Error::Signing);
    }
    sig.push(HASH_TYPE);
    Ok(sig)
}

/// Verifies a signature with its hash type, as the node would for this wallet's spends.
pub fn verify(key: &P2mrKey, sighash: &[u8; 32], signature: &[u8]) -> bool {
    match signature.split_last() {
        Some((&HASH_TYPE, sig)) => shrincs::verify(sighash, sig, b"", &key.shrincs()),
        _ => false,
    }
}

/// The position of a stateful signature (with its hash type), or `None` for a stateless or
/// malformed one. Two different signatures at one position under one key mean the key's
/// one-time key was reused.
pub fn signature_position(signature: &[u8]) -> Option<u64> {
    let sig = signature.split_last()?.1;
    match shrincs::signature_kind(sig)? {
        SignatureKind::Stateful { leaf_index, .. } => Some(leaf_index),
        SignatureKind::Stateless => None,
    }
}

/// Builds the witness of an input: exactly `k` of the given verified signatures, the smallest
/// (ties broken by key order), an empty item for every other key, then the leaf and the
/// control block.
pub fn witness(address: &P2mrAddress, signatures: &[(P2mrKey, Vec<u8>)]) -> Result<Witness, Error> {
    let keys = address.leaf.keys();
    let k = usize::from(address.leaf.threshold());
    // The smallest signature of each key of the leaf.
    let mut best: Vec<Option<&Vec<u8>>> = vec![None; keys.len()];
    for (key, sig) in signatures {
        if let Some(i) = keys.iter().position(|k| k == key) {
            if best[i].is_none_or(|b| sig.len() < b.len()) {
                best[i] = Some(sig);
            }
        }
    }
    let mut chosen: Vec<(usize, &Vec<u8>)> = best
        .iter()
        .enumerate()
        .filter_map(|(i, sig)| sig.map(|s| (i, s)))
        .collect();
    chosen.sort_by_key(|(i, sig)| (sig.len(), *i));
    if chosen.len() < k {
        return Err(Error::NotEnoughSignatures);
    }
    chosen.truncate(k);
    let mut items: Vec<&[u8]> = vec![&[]; keys.len()];
    for (i, sig) in &chosen {
        items[*i] = sig;
    }
    let mut witness = Witness::new();
    for item in items.iter().rev() {
        witness.push(item);
    }
    witness.push(address.leaf.script().as_bytes());
    witness.push(address.control_block());
    Ok(witness)
}
