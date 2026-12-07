//! Bounded, canonical NIP-44 v2 with caller-supplied symmetric key material.
//!
//! This is the existing Roundtable codec over the pinned rust-nostr patch.
//! Hosts own key derivation and fresh encryption nonces. This module performs
//! no key generation, private signing, entropy acquisition or platform I/O.

use nostr::nips::nip44::v2;

/// The only encryption version accepted by this profile.
pub const VERSION: u8 = 2;
const MAX_PLAINTEXT: usize = 65_535;
const MIN_PAYLOAD: usize = 99;
const MAX_PAYLOAD: usize = 65_603;

/// Stable errors at the Roundtable boundary, without upstream diagnostic data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Nip44Error {
    /// Plaintext is empty or exceeds this profile's maximum.
    PlaintextLength,
    /// Payload version, length, padding or structure is invalid.
    Payload,
    /// Authentication failed; no plaintext is returned.
    Authentication,
    /// A key could not be converted or derived.
    Key,
}

/// Encrypt binary plaintext with a fresh caller-supplied 32-byte nonce.
///
/// # Errors
/// Refuses empty/oversized plaintext or an upstream encryption failure.
pub fn encrypt(key: &[u8; 32], plaintext: &[u8], nonce: &[u8; 32]) -> Result<Vec<u8>, Nip44Error> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT {
        return Err(Nip44Error::PlaintextLength);
    }
    v2::encrypt_to_bytes_with_nonce(&v2::ConversationKey::new(*key), plaintext, *nonce)
        .map_err(|_| Nip44Error::Payload)
}

/// Authenticate and decrypt a bounded version-2 payload, retaining strict padding.
///
/// # Errors
/// Returns `Payload` for version/size/structure/padding errors, or
/// `Authentication` for an invalid MAC. Rejected plaintext is never returned.
pub fn decrypt(key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, Nip44Error> {
    if !(MIN_PAYLOAD..=MAX_PAYLOAD).contains(&payload.len()) || payload[0] != VERSION {
        return Err(Nip44Error::Payload);
    }
    let upstream = v2::ConversationKey::new(*key);
    let plaintext = v2::decrypt_to_bytes(&upstream, payload).map_err(|error| {
        if error.kind() == nostr::error::ErrorKind::Crypto {
            Nip44Error::Authentication
        } else {
            Nip44Error::Payload
        }
    })?;
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT {
        return Err(Nip44Error::Payload);
    }
    // The library accepts nonzero padding; this profile never did. Reconstruct
    // through the library instead of owning a second cipher/MAC implementation.
    // This is an internal canonical check, not another transmitted encryption.
    let nonce = payload[1..33].try_into().map_err(|_| Nip44Error::Payload)?;
    let canonical = v2::encrypt_to_bytes_with_nonce(&upstream, &plaintext, nonce)
        .map_err(|_| Nip44Error::Payload)?;
    if !constant_time_eq::constant_time_eq(&canonical, payload) {
        return Err(Nip44Error::Payload);
    }
    Ok(plaintext)
}

/// The padded length for a plaintext, per the specification.
#[must_use]
pub fn padded_length(unpadded: usize) -> usize {
    if unpadded <= 32 {
        return 32;
    }
    // The next power of two at or above `unpadded - 1`, then a chunk size
    // derived from it. Written from the specification's formula rather than
    // simplified, because the simplification is where implementations diverge.
    let next_power = 1_usize << (usize::BITS - (unpadded - 1).leading_zeros());
    let chunk = if next_power <= 256 {
        32
    } else {
        next_power / 8
    };
    chunk * ((unpadded - 1) / chunk + 1)
}
