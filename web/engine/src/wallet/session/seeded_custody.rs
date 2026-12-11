//! Per-table BIP-39 custody and signature-derived seal material.
//!
//! Bitcoin account keys stay on the existing BDK path: BIP-39 seed →
//! `Xpriv::new_master` → `m/48'/1'/0'/2'` → `wallet_for`. This module only
//! replaces the HMAC synthetic master with a real seed and derives the seal
//! from one RFC 6979 (no low-*r* grind) signature of a fixed message.

use super::{invalid, CUSTODY_BYTES};
use crate::wallet::BrowserError;
use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv};
use bdk_wallet::bitcoin::hashes::{hmac, sha256, Hash, HashEngine};
use bdk_wallet::bitcoin::secp256k1::{Message, Secp256k1};
use bdk_wallet::bitcoin::sign_message::signed_msg_hash;
use bdk_wallet::keys::bip39::{Language, Mnemonic};
use std::str::FromStr;
use zeroize::Zeroizing;

const MAGIC_SEED: &[u8; 8] = b"RTBLSEED";

const VERSION: u8 = 1;
const ENT_LEN: u8 = 0x10;

const KDF_PREFIX: &[u8] = b"Roundtable/Seed/v1/";
const IDENTITY_MESSAGE: &str = "RoundTable identity v1";
const IDENTITY_PATH: &str = "m/48'/1'/0'/3'";
const ACCOUNT_NETWORK: bdk_wallet::bitcoin::Network = bdk_wallet::bitcoin::Network::Regtest;

pub(super) fn parse(bytes: &[u8; CUSTODY_BYTES]) -> Result<(), BrowserError> {
    record(bytes).map(|_| ())
}

pub(super) fn derive(bytes: &[u8; CUSTODY_BYTES], domain: &[u8]) -> [u8; 32] {
    let entropy = record(bytes).expect("custody record was accepted");
    kdf(&software_signature(entropy), 0, entropy, domain)
}

pub(super) fn hmac_store_key(bytes: &[u8; CUSTODY_BYTES]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(derive(bytes, b"mac-root").to_vec())
}

pub(super) fn account_master_seed(
    bytes: &[u8; CUSTODY_BYTES],
) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    let seed = mnemonic_from_entropy(record(bytes)?)?.to_seed("");
    Ok(Zeroizing::new(seed.to_vec()))
}

pub(super) fn encode_software(
    entropy: &[u8; 16],
) -> Result<Zeroizing<[u8; CUSTODY_BYTES]>, BrowserError> {
    mnemonic_from_entropy(entropy)?;
    let mut blob = Zeroizing::new([0_u8; CUSTODY_BYTES]);
    blob[..8].copy_from_slice(MAGIC_SEED);
    blob[8] = VERSION;
    blob[9] = ENT_LEN;
    blob[16..32].copy_from_slice(entropy);
    Ok(blob)
}

/// A Post-quantum seat's SHRINCS custody: the account key `m/360'/1'/0'` of the table's
/// recovery words (`docs/p2mr-multisig-spec.md` §1.1). Only the twelve-word software record.
pub(super) fn p2mr_custody(
    bytes: &[u8; CUSTODY_BYTES],
) -> Result<crate::wallet::signers::p2mr::P2mrSeedCustody, BrowserError> {
    let seed = account_master_seed(bytes)?;
    let seed: &[u8; 64] = seed
        .as_slice()
        .try_into()
        .map_err(|_| invalid("the recovery words give no 64-byte seed"))?;
    Ok(crate::wallet::signers::p2mr::P2mrSeedCustody::from_bip39_seed(seed))
}

/// FROST only accepts the existing twelve-word software record. Its DKG host
/// key has its own derivation domain and never depends on a threshold share.

pub(super) fn frost_host(
    bytes: &[u8; CUSTODY_BYTES],
    chain: &roundtable::table::negotiation::Chain,
    table_id: [u8; 32],
) -> Result<crate::wallet::signers::frost_dkg::Host, BrowserError> {
    let entropy = record(bytes)?;
    let seed = Zeroizing::new(mnemonic_from_entropy(entropy)?.to_seed(""));
    let prk = Zeroizing::new(roundtable::crypto::hkdf::extract(
        b"MDK/FROST/ChillHost/v1",
        seed.as_ref(),
    ));
    for counter in 0..=u32::MAX {
        let mut info = minicbor::Encoder::new(Vec::new());
        info.array(4)
            .and_then(|e| e.u8(1))
            .and_then(|e| e.array(3))
            .and_then(|e| e.u8(chain.network))
            .and_then(|e| e.bytes(&chain.genesis))
            .and_then(|e| e.bytes(&chain.signet_challenge))
            .and_then(|e| e.bytes(&table_id))
            .and_then(|e| e.u32(counter))
            .map_err(|_| invalid("FROST host derivation failed"))?;
        let mut candidate = Zeroizing::new([0; 32]);
        roundtable::crypto::hkdf::expand(&prk, &info.into_writer(), candidate.as_mut());
        if let Ok(host) = bdk_wallet::bitcoin::secp256k1::SecretKey::from_slice(candidate.as_ref())
        {
            return Ok(crate::wallet::signers::frost_dkg::Host(host));
        }
    }
    Err(invalid("FROST host derivation failed"))
}

pub(super) fn mint_software() -> Result<(Zeroizing<[u8; CUSTODY_BYTES]>, Vec<String>), BrowserError>
{
    mint_software_from(roundtable::entropy::fill)
}

fn mint_software_from(
    source: impl FnOnce(&mut [u8]) -> Result<(), roundtable::entropy::EntropyUnavailable>,
) -> Result<(Zeroizing<[u8; CUSTODY_BYTES]>, Vec<String>), BrowserError> {
    let mut entropy = Zeroizing::new([0_u8; 16]);
    source(entropy.as_mut()).map_err(|_| invalid("system entropy is unavailable"))?;
    let blob = encode_software(&entropy)?;
    Ok((blob, words_from_entropy(&entropy)?))
}

pub(super) fn blob_from_words(
    words: &[String],
) -> Result<Zeroizing<[u8; CUSTODY_BYTES]>, BrowserError> {
    let phrase = words
        .iter()
        .map(|word| word.trim().to_ascii_lowercase())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>();
    let mnemonic = Mnemonic::parse_in(Language::English, &phrase.join(" "))
        .map_err(|_| invalid("the recovery phrase is not a valid BIP-39 mnemonic"))?;
    if mnemonic.word_count() != 12 {
        return Err(invalid("table recovery requires twelve English words"));
    }
    let entropy = mnemonic.to_entropy();
    let mut ent = [0_u8; 16];
    if entropy.len() != 16 {
        return Err(invalid(
            "the recovery phrase is not a valid BIP-39 mnemonic",
        ));
    }
    ent.copy_from_slice(&entropy);
    encode_software(&ent)
}

pub(super) fn words_from_blob(bytes: &[u8; CUSTODY_BYTES]) -> Result<Vec<String>, BrowserError> {
    words_from_entropy(record(bytes)?)
}

fn record(bytes: &[u8; CUSTODY_BYTES]) -> Result<&[u8; 16], BrowserError> {
    if bytes.starts_with(MAGIC_SEED) {
        if bytes[8] != VERSION || bytes[9] != ENT_LEN {
            return Err(invalid("seeded custody version is unsupported"));
        }
        if bytes[14..16] != [0, 0] || bytes[32..].iter().any(|byte| *byte != 0) {
            return Err(invalid("seeded custody record is malformed"));
        }
        let index = u32::from_be_bytes(bytes[10..14].try_into().expect("index is four bytes"));
        if index != 0 {
            return Err(invalid("seeded custody index must be zero"));
        }
        Ok(bytes[16..32].try_into().expect("entropy is sixteen bytes"))
    } else if bytes[..8].starts_with(b"RTBL") {
        Err(invalid("custody record kind is unsupported"))
    } else {
        Err(invalid("unrecognized custody record"))
    }
}

fn mnemonic_from_entropy(entropy: &[u8; 16]) -> Result<Mnemonic, BrowserError> {
    Mnemonic::from_entropy(entropy).map_err(|_| invalid("mnemonic entropy is invalid"))
}

fn words_from_entropy(entropy: &[u8; 16]) -> Result<Vec<String>, BrowserError> {
    Ok(mnemonic_from_entropy(entropy)?
        .words()
        .map(str::to_owned)
        .collect())
}

fn software_signature(entropy: &[u8; 16]) -> Zeroizing<[u8; 64]> {
    let seed = mnemonic_from_entropy(entropy)
        .expect("software entropy was validated")
        .to_seed("");
    identity_signature(&seed)
}

fn identity_signature(bip39_seed: &[u8; 64]) -> Zeroizing<[u8; 64]> {
    let secp = Secp256k1::new();
    let mut master = Xpriv::new_master(ACCOUNT_NETWORK, bip39_seed)
        .expect("BIP-39 seed is a valid BIP-32 master");
    let path = DerivationPath::from_str(IDENTITY_PATH).expect("identity path is static");
    let identity = master
        .derive_priv(&secp, &path)
        .expect("hardened identity child exists");
    master.private_key.non_secure_erase();
    let digest = signed_msg_hash(IDENTITY_MESSAGE);
    let message = Message::from_digest(digest.to_byte_array());
    let mut signature = secp.sign_ecdsa(&message, &identity.private_key);
    signature.normalize_s();
    let compact = Zeroizing::new(signature.serialize_compact());
    let mut key = identity.private_key;
    key.non_secure_erase();
    compact
}

fn kdf(signature: &[u8; 64], index: u32, mix: &[u8; 16], domain: &[u8]) -> [u8; 32] {
    let mut engine = hmac::HmacEngine::<sha256::Hash>::new(signature);
    engine.input(KDF_PREFIX);
    engine.input(&index.to_be_bytes());
    engine.input(mix);
    engine.input(&[0x00]);
    engine.input(domain);
    hmac::Hmac::from_engine(engine).to_byte_array()
}

/// One-shot mint. Host vaults `blob` and shows `words`; neither belongs in a snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserTableSoftwareCustodyMint {
    pub blob: Vec<u8>,
    pub words: Vec<String>,
}

pub fn browser_table_mint_software_custody() -> Result<BrowserTableSoftwareCustodyMint, BrowserError>
{
    let (blob, words) = mint_software()?;
    Ok(BrowserTableSoftwareCustodyMint {
        blob: blob.to_vec(),
        words,
    })
}

pub fn browser_table_software_custody_from_words(
    words: Vec<String>,
) -> Result<Vec<u8>, BrowserError> {
    Ok(blob_from_words(&words)?.to_vec())
}

pub fn browser_table_software_custody_words(blob: Vec<u8>) -> Result<Vec<String>, BrowserError> {
    let bytes: [u8; CUSTODY_BYTES] = blob
        .as_slice()
        .try_into()
        .map_err(|_| invalid("custody blob has the wrong length"))?;
    words_from_blob(&bytes)
}
