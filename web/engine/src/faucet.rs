/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
//! A request to the Mutinynet faucet for a new table's first coins.
//!
//! The faucet (<https://faucet.mutinynet.com>) pays any address it is sent in an encrypted Nostr
//! direct message (NIP-04, kind 4), with no account. A BIP21 link carries the amount; a bare
//! address would get the faucet's own default, ten times this one. The faucet never answers:
//! the coins arriving is the only reply.
//!
//! This file only builds the signed message. It keeps no state and takes its randomness from
//! the caller, so the same inputs always give the same message.

use bitcoin::{Address, Amount, Denomination, Network};
use nostr::event::{EventBuilder, FinalizeUnsignedEvent, Kind, Signature, Tag};
use nostr::key::{Keys, PublicKey, SecretKey};
use nostr::nips::nip04;
use nostr::types::Timestamp;
use std::str::FromStr;

/// The faucet's Nostr key: the "Mutinynet" profile that links to the faucet. A 10,000 sat
/// request to it was paid on 7 December 2026.
pub const FAUCET_KEY: &str = "024f93e1890e9e470fb729ea24426766508c0e0c5618b5b475f2d027d0814d09";

/// The only relays the faucet listens on.
pub const FAUCET_RELAYS: [&str; 2] = ["wss://relay.primal.net", "wss://relay.damus.io"];

/// What one new table asks for.
pub const AIRDROP_SATS: u64 = 10_000;

/// Fresh random bytes for one request. None of it is kept: the sender exists for this one
/// message, so requests from different tables cannot be linked by their sender.
pub struct Entropy {
    /// The secret key of the throwaway sender.
    pub sender: [u8; 32],
    /// The AES-CBC initialisation vector NIP-04 sends beside the ciphertext.
    pub iv: [u8; 16],
    /// Auxiliary randomness for the Schnorr signature.
    pub aux: [u8; 32],
}

/// Why no request was built.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not an address of a Signet-encoded chain, which Mutinynet is.
    Address,
    /// The random sender key was not a valid secret key. Ask again with new randomness.
    Sender,
    /// The message could not be encrypted or signed.
    Message,
}

/// The relay frame, `["EVENT", {...}]`, that asks the faucet at `recipient` to send
/// [`AIRDROP_SATS`] to `address`.
pub fn request(
    address: &str,
    recipient: &str,
    entropy: &Entropy,
    created_at: u64,
) -> Result<String, Refused> {
    let address = Address::from_str(address)
        .ok()
        .and_then(|address| address.require_network(Network::Signet).ok())
        .ok_or(Refused::Address)?;
    let recipient = PublicKey::from_hex(recipient).map_err(|_| Refused::Message)?;
    let secret = SecretKey::from_slice(&entropy.sender).map_err(|_| Refused::Sender)?;
    let keys = Keys::new(secret);
    let amount = Amount::from_sat(AIRDROP_SATS).to_string_in(Denomination::Bitcoin);
    let text = format!("bitcoin:{address}?amount={amount}");
    let content = nip04::encrypt_with_iv(keys.secret_key(), &recipient, text, entropy.iv)
        .map_err(|_| Refused::Message)?;
    let mut unsigned = EventBuilder::new(Kind::EncryptedDirectMessage, content)
        .tag(Tag::public_key(recipient))
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize_unsigned(keys.public_key());
    let id = unsigned.id();
    // The library signs only with its own random source, which a browser build does not
    // have. Sign with the engine's Schnorr code; adding the signature checks it.
    let signature = k256::schnorr::SigningKey::from_bytes(&entropy.sender)
        .and_then(|key| key.sign_raw(id.as_bytes(), &entropy.aux))
        .map_err(|_| Refused::Message)?;
    let signature = Signature::from_slice(&signature.to_bytes()).map_err(|_| Refused::Message)?;
    let event = unsigned
        .add_signature(signature)
        .map_err(|_| Refused::Message)?;
    Ok(format!("[\"EVENT\",{}]", event.as_json()))
}
