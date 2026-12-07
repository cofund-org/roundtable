//! NIP-44 v2, the encryption every Roundtable message is wrapped in twice.
//!
//! # Why this is written out rather than depended on
//!
//! The crate that implements it for the rest of the Nostr world brings a large
//! dependency tree, and this is a hundred lines of standard parts: HKDF over
//! rust-bitcoin's HMAC, ChaCha20 from a pinned crate, and a MAC over the nonce
//! and the ciphertext. What matters is that it is checked against the official
//! vectors rather than against itself, which is what the tests do.
//!
//! # The two paddings, which are different things
//!
//! NIP-44 pads internally to a power-of-two-derived chunk, and that is about
//! hiding the length of *this* message from an observer. Roundtable pads its
//! payload to one of three class tops *before* handing it here, and that is
//! about making every wrap on a relay one of three sizes. Both apply, in that
//! order, and confusing them produces a wrap of the wrong size class — which
//! the relay's own event cap then refuses at the top class.

use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
use bitcoin::secp256k1::{ecdh, PublicKey, SecretKey, XOnlyPublicKey};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;

use super::hkdf;

/// The version byte this implementation writes and accepts.
pub const VERSION: u8 = 2;

/// Salt for the conversation-key extraction, from the specification.
const CONVERSATION_SALT: &[u8] = b"nip44-v2";

/// Smallest payload NIP-44 will carry.
const MIN_PLAINTEXT: usize = 1;
/// Largest payload NIP-44 will carry.
const MAX_PLAINTEXT: usize = 65_535;

/// A conversation key: the shared secret two parties expand per message.
///
/// Kept as its own type because it is the expensive half — one elliptic-curve
/// operation — and because it must not be confused with a message key, which is
/// derived per nonce and must never be reused.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ConversationKey([u8; 32]);

impl ConversationKey {
    /// Derive the key two parties share.
    ///
    /// Uses the raw ECDH point's x-coordinate, not the hashed shared secret:
    /// NIP-44 specifies the unhashed x, and the convenient constructor in the
    /// curve library hashes it. That difference is invisible until the vectors
    /// disagree.
    #[must_use]
    pub fn between(secret: &SecretKey, public: &PublicKey) -> Self {
        let point = ecdh::shared_secret_point(public, secret);
        let mut x = [0_u8; 32];
        x.copy_from_slice(&point[..32]);
        Self(hkdf::extract(CONVERSATION_SALT, &x))
    }

    /// Derive the key a stream shares with itself.
    ///
    /// Both envelope layers use this: the stream key is the only key every
    /// member holds, so a member seals to the stream rather than to a peer.
    ///
    /// # Errors
    ///
    /// If the secret does not correspond to a usable public key.
    pub fn of_stream(secret: &SecretKey) -> Result<Self, Nip44Error> {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let (x_only, _) = secret.x_only_public_key(&secp);
        let public = x_only.public_key(bitcoin::secp256k1::Parity::Even);
        Ok(Self::between(secret, &public))
    }

    /// Derive from an x-only key and a secret, the way a wrap is opened.
    ///
    /// # Errors
    ///
    /// If the x-only key is not a point on the curve.
    pub fn with_x_only(secret: &SecretKey, public: &XOnlyPublicKey) -> Result<Self, Nip44Error> {
        Ok(Self::between(
            secret,
            &public.public_key(bitcoin::secp256k1::Parity::Even),
        ))
    }

    /// The raw bytes, for a test vector to check against.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Build one from known bytes, for a test vector.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl core::fmt::Debug for ConversationKey {
    /// Never prints the key.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ConversationKey(<redacted>)")
    }
}

/// Why an encryption or decryption failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Nip44Error {
    /// The plaintext is empty or longer than the format allows.
    PlaintextLength,
    /// The payload is malformed, truncated, or not this version.
    Payload,
    /// The message authentication code does not match.
    ///
    /// Never distinguished from a decryption failure, because telling the two
    /// apart is what turns a MAC into an oracle.
    Authentication,
    /// A key was not usable.
    Key,
}

/// Encrypt one message.
///
/// # Errors
///
/// If the plaintext is empty or too long.
pub fn encrypt(
    key: &ConversationKey,
    plaintext: &[u8],
    nonce: &[u8; 32],
) -> Result<Vec<u8>, Nip44Error> {
    if plaintext.len() < MIN_PLAINTEXT || plaintext.len() > MAX_PLAINTEXT {
        return Err(Nip44Error::PlaintextLength);
    }
    let keys = MessageKeys::derive(key, nonce);
    let mut padded = pad(plaintext);
    ChaCha20::new(&keys.chacha_key.into(), &keys.chacha_nonce.into()).apply_keystream(&mut padded);

    let mut payload = Vec::with_capacity(1 + 32 + padded.len() + 32);
    payload.push(VERSION);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&padded);
    payload.extend_from_slice(&mac(&keys.hmac_key, nonce, &padded));
    Ok(payload)
}

/// Decrypt one message.
///
/// # Errors
///
/// [`Nip44Error::Payload`] for anything structurally wrong, and
/// [`Nip44Error::Authentication`] for anything that fails its MAC. The two are
/// deliberately distinguishable, because a caller wants to count them
/// differently; what is *not* distinguishable is a bad MAC from a bad
/// decryption, which is the distinction that would make an oracle.
pub fn decrypt(key: &ConversationKey, payload: &[u8]) -> Result<Vec<u8>, Nip44Error> {
    if payload.len() < 1 + 32 + 32 + 32 || payload[0] != VERSION {
        return Err(Nip44Error::Payload);
    }
    let mut nonce = [0_u8; 32];
    nonce.copy_from_slice(&payload[1..33]);
    let ciphertext = &payload[33..payload.len() - 32];
    let claimed = &payload[payload.len() - 32..];

    let keys = MessageKeys::derive(key, &nonce);
    // Checked before decrypting, and compared in constant time: an early return
    // on the first differing byte tells an attacker how much of a forged MAC
    // was right.
    let expected = mac(&keys.hmac_key, &nonce, ciphertext);
    if !constant_time_equal(&expected, claimed) {
        return Err(Nip44Error::Authentication);
    }

    let mut padded = ciphertext.to_vec();
    ChaCha20::new(&keys.chacha_key.into(), &keys.chacha_nonce.into()).apply_keystream(&mut padded);
    unpad(&padded)
}

/// One message's key material, derived from the conversation key and a nonce.
struct MessageKeys {
    chacha_key: [u8; 32],
    chacha_nonce: [u8; 12],
    hmac_key: [u8; 32],
}

impl MessageKeys {
    fn derive(key: &ConversationKey, nonce: &[u8; 32]) -> Self {
        let mut material = [0_u8; 76];
        hkdf::expand(&key.0, nonce, &mut material);
        let mut chacha_key = [0_u8; 32];
        let mut chacha_nonce = [0_u8; 12];
        let mut hmac_key = [0_u8; 32];
        chacha_key.copy_from_slice(&material[..32]);
        chacha_nonce.copy_from_slice(&material[32..44]);
        hmac_key.copy_from_slice(&material[44..]);
        Self {
            chacha_key,
            chacha_nonce,
            hmac_key,
        }
    }
}

/// The MAC covers the nonce as associated data, then the ciphertext.
fn mac(key: &[u8; 32], nonce: &[u8; 32], ciphertext: &[u8]) -> [u8; 32] {
    let mut engine = HmacEngine::<sha256::Hash>::new(key);
    engine.input(nonce);
    engine.input(ciphertext);
    Hmac::from_engine(engine).to_byte_array()
}

/// Compare without revealing where two byte strings first differ.
fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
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

fn pad(plaintext: &[u8]) -> Vec<u8> {
    let mut padded = Vec::with_capacity(2 + padded_length(plaintext.len()));
    let length = u16::try_from(plaintext.len()).unwrap_or(u16::MAX);
    padded.extend_from_slice(&length.to_be_bytes());
    padded.extend_from_slice(plaintext);
    padded.resize(2 + padded_length(plaintext.len()), 0);
    padded
}

fn unpad(padded: &[u8]) -> Result<Vec<u8>, Nip44Error> {
    if padded.len() < 2 {
        return Err(Nip44Error::Payload);
    }
    let length = usize::from(u16::from_be_bytes([padded[0], padded[1]]));
    let body = padded
        .get(2..2 + length)
        .ok_or(Nip44Error::Payload)?
        .to_vec();
    // The declared length must be the one the padding rule would have produced,
    // and every byte past it must be zero. Without both, a sender could hide
    // data in the padding of a message that authenticates perfectly.
    if length < MIN_PLAINTEXT || padded.len() != 2 + padded_length(length) {
        return Err(Nip44Error::Payload);
    }
    if padded[2 + length..].iter().any(|byte| *byte != 0) {
        return Err(Nip44Error::Payload);
    }
    Ok(body)
}
