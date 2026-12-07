//! Roundtable's bounded, canonical NIP-44 v2 profile over rust-nostr.
//!
//! The upstream library owns ECDH, the key schedule, encryption and MAC
//! verification. Both workspace roots pin the documented constant-time patch
//! in `vendor/nostr`; this adapter retains Roundtable's version/size/padding
//! restrictions and byte-oriented storage contract. Independent vectors and
//! frozen pre-migration interoperability tests qualify compatibility, not an audit.

use bitcoin::secp256k1::{PublicKey, SecretKey, XOnlyPublicKey};
use nostr::nips::nip44::v2;

pub use roundtable_core::crypto::nip44::{padded_length, Nip44Error, VERSION};

/// Stable conversation-key bytes; upstream key types stay behind this facade.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ConversationKey([u8; 32]);

impl zeroize::Zeroize for ConversationKey {
    fn zeroize(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl ConversationKey {
    /// Derive from already validated secp256k1 keys, using the shared point's x coordinate.
    #[must_use]
    pub fn between(secret: &SecretKey, public: &PublicKey) -> Self {
        // The input types already guarantee valid keys on the same curve.
        Self::with_x_only(secret, &public.x_only_public_key().0)
            .expect("validated secp256k1 keys remain valid across the library boundary")
    }

    /// Derive the key shared by a stream with itself.
    ///
    /// # Errors
    /// Returns `Key` if conversion or upstream derivation fails.
    pub fn of_stream(secret: &SecretKey) -> Result<Self, Nip44Error> {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        Self::with_x_only(secret, &secret.x_only_public_key(&secp).0)
    }

    /// Derive using a validated x-only public key.
    ///
    /// # Errors
    /// Returns `Key` if conversion or upstream derivation fails.
    pub fn with_x_only(secret: &SecretKey, public: &XOnlyPublicKey) -> Result<Self, Nip44Error> {
        let secret = nostr::key::SecretKey::from_slice(&secret.secret_bytes())
            .map_err(|_| Nip44Error::Key)?;
        let public = nostr::key::PublicKey::from_byte_array(public.serialize());
        let key = v2::ConversationKey::derive(&secret, &public).map_err(|_| Nip44Error::Key)?;
        Ok(Self(
            key.as_bytes().try_into().map_err(|_| Nip44Error::Key)?,
        ))
    }

    /// Return the raw key bytes for persistence boundaries and known-answer tests.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Construct from existing conversation-key material; do not derive it again.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl core::fmt::Debug for ConversationKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ConversationKey(<redacted>)")
    }
}

/// Encrypt using the shared bounded codec and a fresh host-supplied nonce.
///
/// # Errors
/// Refuses empty/oversized plaintext or an upstream encryption failure.
pub fn encrypt(
    key: &ConversationKey,
    plaintext: &[u8],
    nonce: &[u8; 32],
) -> Result<Vec<u8>, Nip44Error> {
    roundtable_core::crypto::nip44::encrypt(key.as_bytes(), plaintext, nonce)
}

/// Authenticate and decrypt using the shared canonical-padding codec.
///
/// # Errors
/// Refuses malformed payloads or authentication failures without returning plaintext.
pub fn decrypt(key: &ConversationKey, payload: &[u8]) -> Result<Vec<u8>, Nip44Error> {
    roundtable_core::crypto::nip44::decrypt(key.as_bytes(), payload)
}
