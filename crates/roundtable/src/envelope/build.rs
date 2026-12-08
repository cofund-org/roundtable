//! Roundtable's encrypted, member-signed artifact and its relay envelope.
//!
//! The outer regular event is signed by an independently owned publishing key.
//! The encrypted inner seal authenticates the original member, including when
//! another publisher forwards retained evidence. Formation uses its shared
//! rendezvous signer until the participant publisher roster is agreed.
//!
//! Both NIP-44 layers use the stable stream conversation key. Padding and the
//! inner signature remain unchanged; the public envelope has no recipient or
//! group tag.

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;

use crate::crypto::nip44::{self, ConversationKey};
use crate::crypto::stream::StreamKey;
use crate::envelope::payload::{Payload, PayloadError};
use crate::socket::event::{mint, MintError, Minted};
use crate::socket::seams::{Entropy, StreamSigner};

/// Event kind of the seal.
pub const SEAL_KIND: u16 = 20_013;
/// Event kind of the rumor.
pub const RUMOR_KIND: u16 = 78;

/// Why a wrap could not be built.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildError {
    /// The payload does not fit a size class.
    Payload(PayloadError),
    /// Encryption refused the plaintext.
    Encryption(nip44::Nip44Error),
    /// A signer declined, or a key was unusable.
    Signing,
    /// No entropy, so an encryption nonce could not be minted.
    NoEntropy,
    /// The retained seal did not authenticate for this wallet and stream.
    InvalidRetainedSeal,
}

/// Build one wrap, ready to hand to the courier.
///
/// `member` signs the seal and must be the device's own session-inbox key. It
/// never reaches the wire: it signs inside the ciphertext, which is the only
/// reason a relay cannot see who in a table said what.
///
/// # Errors
///
/// Any of [`BuildError`].
pub fn build_wrap(
    stream: &StreamKey,
    publisher: &(impl StreamSigner + ?Sized),
    member: &impl StreamSigner,
    payload: &Payload,
    wallet_id: &[u8; 32],
    created_at: u64,
    entropy: &mut impl Entropy,
) -> Result<Minted, BuildError> {
    let seal = build_seal(stream, member, payload, wallet_id, created_at, entropy)?;
    let sealed = encrypt(stream.conversation(), &seal, entropy)?;

    let event =
        mint(publisher, crate::ROUNDTABLE_KIND, "[]", &sealed, created_at).map_err(map_mint)?;
    #[cfg(any(test, feature = "test-support"))]
    super::publication_observer::record(stream, wallet_id, &event, None);
    // Every message the table sends is built here, so this is where the developer log learns
    // what one is. It changes nothing about the message.
    crate::socket::observation::emit_built(&event.id, &seal, payload);
    Ok(event)
}

/// Build the original signed artifact without publishing an outer event.
/// Pre-join rejection uses a capability signer instead of any wallet key.
pub fn build_seal(
    stream: &StreamKey,
    member: &impl StreamSigner,
    payload: &Payload,
    wallet_id: &[u8; 32],
    created_at: u64,
    entropy: &mut impl Entropy,
) -> Result<Vec<u8>, BuildError> {
    let padded = payload.encode().map_err(BuildError::Payload)?;
    build_frame_seal(stream, member, &padded, wallet_id, created_at, entropy)
}

/// Shared cryptographic carrier; the protocol owner supplies its exact frame.
pub(crate) fn build_frame_seal(
    stream: &StreamKey,
    member: &impl StreamSigner,
    padded: &[u8],
    wallet_id: &[u8; 32],
    created_at: u64,
    entropy: &mut impl Entropy,
) -> Result<Vec<u8>, BuildError> {
    let rumor = render_rumor(wallet_id, created_at, &STANDARD.encode(padded));
    let encrypted = encrypt(stream.conversation(), rumor.as_bytes(), entropy)?;
    let seal = mint(member, SEAL_KIND, "[]", &encrypted, created_at).map_err(map_mint)?;
    // Every message this device writes is signed here. The developer log notes which ones
    // are its own, so that one coming back from another member is not read as news.
    crate::socket::observation::note_authored(&seal.id);
    Ok(seal.event)
}

/// Exact encoded size of a retained seal's outer event. This only sizes
/// optional admission: it neither authenticates the seal nor creates a wrap.
/// Keep the writer's canonical layout and NIP-44 padding, with no entropy or
/// signing call and no payload-sized allocation.
pub(crate) fn retained_wrap_bytes(seal_bytes: usize, created_at: u64) -> Result<usize, BuildError> {
    if !(1..=65_535).contains(&seal_bytes) {
        return Err(BuildError::Encryption(nip44::Nip44Error::PlaintextLength));
    }
    // Version (1), nonce (32), encrypted length (2), padded body, MAC (32).
    let encrypted_bytes = nip44::padded_length(seal_bytes) + 67;
    let content_bytes = encrypted_bytes.div_ceil(3) * 4;
    let empty_event = crate::socket::event::render_event(
        &[0; 32],
        &"0".repeat(64),
        created_at,
        u64::from(crate::ROUNDTABLE_KIND),
        "[]",
        "",
        &[0; 64],
    );
    Ok(empty_event.len() + content_bytes)
}

/// Give an authentic retained seal a fresh publication identity and timestamp.
///
/// The original seal is checked again and copied byte for byte. The publisher
/// signs only the new outer event; it never claims authorship of the payload.
/// No original member signing key or intermediate messaging history is needed.
pub fn wrap_retained_seal(
    stream: &StreamKey,
    publisher: &(impl StreamSigner + ?Sized),
    wallet_id: &[u8; 32],
    seal_json: &[u8],
    created_at: u64,
    entropy: &mut impl Entropy,
) -> Result<Minted, BuildError> {
    let retained = crate::envelope::open::open_seal(stream, wallet_id, seal_json)
        .map_err(|_| BuildError::InvalidRetainedSeal)?;
    let sealed = encrypt(stream.conversation(), seal_json, entropy)?;
    let event =
        mint(publisher, crate::ROUNDTABLE_KIND, "[]", &sealed, created_at).map_err(map_mint)?;
    #[cfg(any(test, feature = "test-support"))]
    super::publication_observer::record(stream, wallet_id, &event, None);
    // A member's original message sent on again in a new envelope: the log names it as it
    // names one built here.
    crate::socket::observation::emit_prepared(&event.id, Some(&retained.logical_id), &retained.payload);
    Ok(event)
}

/// The rumor, rendered.
///
/// Unsigned by construction: a rumor carries no signature, which is what stops
/// it being replayable outside its seal. A rumor received from the network must
/// be exactly these bytes.
pub(crate) fn render_rumor(wallet_id: &[u8; 32], created_at: u64, content: &str) -> String {
    // The binding tags are checked before the payload is decoded, so a wrap
    // meant for another wallet or another epoch costs one comparison rather
    // than a decode.
    format!(
        "{{\"created_at\":{created_at},\"kind\":{RUMOR_KIND},\"tags\":[[\"d\",\"roundtable\"],[\"w\",\"{}\"],[\"e\",\"{}\"]],\"content\":\"{content}\"}}",
        crate::socket::event::lower_hex(wallet_id),
        crate::crypto::stream::EPOCH
    )
}

pub(crate) fn encrypt(
    conversation: &ConversationKey,
    plaintext: &[u8],
    entropy: &mut impl Entropy,
) -> Result<String, BuildError> {
    let mut nonce = [0_u8; 32];
    entropy.fill(&mut nonce).ok_or(BuildError::NoEntropy)?;
    let payload =
        nip44::encrypt(conversation, plaintext, &nonce).map_err(BuildError::Encryption)?;
    Ok(STANDARD.encode(payload))
}

const fn map_mint(error: MintError) -> BuildError {
    match error {
        MintError::Unsigned => BuildError::Signing,
        MintError::Unencodable => BuildError::Signing,
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;

    struct NoRandom;
    impl Entropy for NoRandom {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(42);
            Some(())
        }
    }

    #[test]
    fn retained_wrap_admission_size_matches_actual_ciphertext_and_event_layout() {
        let key = ConversationKey::from_bytes([7; 32]);
        for len in [1, 31, 32, 33, 255, 256, 257, 1024, 32_768, 65_535] {
            let content = encrypt(&key, &vec![9; len], &mut NoRandom).unwrap();
            for at in [0, 9, 10, 999_999_999, 1_000_000_000, u64::MAX] {
                let rendered = crate::socket::event::render_event(
                    &[1; 32],
                    &"f".repeat(64),
                    at,
                    u64::from(crate::ROUNDTABLE_KIND),
                    "[]",
                    &content,
                    &[2; 64],
                );
                assert_eq!(retained_wrap_bytes(len, at).unwrap(), rendered.len());
            }
        }
        for len in [0, 65_536, usize::MAX] {
            assert_eq!(
                retained_wrap_bytes(len, 0),
                Err(BuildError::Encryption(nip44::Nip44Error::PlaintextLength))
            );
        }
    }
}
