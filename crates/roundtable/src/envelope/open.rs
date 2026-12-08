//! Authenticate the original member artifact inside a relay envelope.
//!
//! The courier first checks the outer size, shape, kind, time, event identity,
//! signature and authorized publisher. That publisher may be forwarding another
//! member's retained seal, so outer authentication never determines authorship.
//!
//! Opening verifies the signed inner seal, then decrypts the rumor and checks
//! wallet/epoch bindings before decoding its padded payload. The pump or
//! formation verifier separately judges whether that inner author is authorized
//! for the particular action. Stable group encryption does not replace either
//! signature check: every participant knows the conversation key.
//!
//! The verified inner event ID and exact seal bytes remain available for durable
//! logical deduplication and fresh publication without the original author's key.
//! Wallet signatures and signing obligations keep their independent validation.
//!
//! A seal's signature covers only the fields it names, so anything written
//! around them (another key, spaces, a second copy of a field) would verify
//! too, and any member could pad another member's seal before forwarding it.
//! There is one writer and one byte layout, so a seal and its rumor must be
//! exactly that layout.

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Message, XOnlyPublicKey};

use crate::crypto::nip44;
use crate::crypto::stream::{StreamKey, EPOCH};
use crate::envelope::build::{RUMOR_KIND, SEAL_KIND};
use crate::envelope::payload::{Payload, PayloadError};

/// One opened message, and who signed it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Opened {
    /// The verified inner seal event ID, stable across fresh outer envelopes.
    pub logical_id: [u8; 32],
    /// Exact original signed seal bytes, suitable for authenticated forwarding.
    pub seal_json: Vec<u8>,
    /// The key that signed the seal, with its signature verified.
    ///
    /// A fact, not a claim. Whether this author was *entitled* to send this
    /// message is a separate question, about a roster this layer does not have.
    pub author: XOnlyPublicKey,
    /// What the message says.
    pub payload: Payload,
    /// The seal's creation time, as its author signed it: the author's own
    /// clock, never a relay's or a forwarder's. It orders only that author's
    /// own artifacts against each other.
    pub sealed_at: u64,
}

/// Why a wrap could not be opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenError {
    /// Decryption or authentication failed at one of the two layers.
    Undecryptable,
    /// The seal is not the shape a Roundtable seal has.
    SealShape,
    /// The seal's signature does not verify against the key it names.
    ///
    /// Its own answer because it means a member of this table forged another
    /// member's name. That is not a malformed message; it is an attack from
    /// inside, and it should be counted as one.
    ForgedSeal,
    /// The rumor is not the shape a Roundtable rumor has.
    RumorShape,
    /// The wrap is bound to another wallet or another epoch.
    ///
    /// Its own answer because it is the cheap, common case: a device in two
    /// tables sharing a relay sees the other's traffic and must discard it
    /// without complaint.
    NotThisTable,
    /// The payload inside is malformed.
    Payload(PayloadError),
}

/// Open one wrap's content.
///
/// # Errors
///
/// Any of [`OpenError`].
pub fn open_wrap(
    stream: &StreamKey,
    wallet_id: &[u8; 32],
    content: &str,
) -> Result<Opened, OpenError> {
    let opened = open_wrap_quietly(stream, wallet_id, content)?;
    // Every message the table receives is opened here, so this is where the developer log
    // learns what one is. It changes nothing about whether or how the message is admitted.
    crate::socket::observation::emit_opened(content, &opened);
    Ok(opened)
}

/// Open a wrap without telling the developer log: for a wrap this device built itself.
fn open_wrap_quietly(
    stream: &StreamKey,
    wallet_id: &[u8; 32],
    content: &str,
) -> Result<Opened, OpenError> {
    let seal_json = decrypt(stream.conversation(), content)?;
    open_seal(stream, wallet_id, seal_json.as_bytes())
}

/// Open a locally minted envelope so its original signed artifact can commit
/// atomically with the outgoing obligation. Network callers must still use the
/// courier's outer signature, author, timestamp and size admission first.
pub fn open_minted_wrap(
    stream: &StreamKey,
    wallet_id: &[u8; 32],
    minted: &crate::socket::event::Minted,
) -> Result<Opened, OpenError> {
    let json = core::str::from_utf8(&minted.event).map_err(|_| OpenError::SealShape)?;
    let content = field(json, "content").ok_or(OpenError::SealShape)?;
    open_wrap_quietly(stream, wallet_id, &content)
}

/// Authenticate a retained inner artifact before it is wrapped again.
pub fn open_seal(
    stream: &StreamKey,
    wallet_id: &[u8; 32],
    seal_json: &[u8],
) -> Result<Opened, OpenError> {
    let (logical_id, author, padded) = open_frame_seal(stream, wallet_id, seal_json)?;
    let payload = Payload::decode(&padded).map_err(OpenError::Payload)?;
    // `open_frame_seal` verified these exact bytes, the signed time included.
    let sealed_at = core::str::from_utf8(seal_json)
        .ok()
        .and_then(read_event)
        .map(|seal| seal.created_at)
        .ok_or(OpenError::SealShape)?;
    Ok(Opened {
        logical_id,
        seal_json: seal_json.to_vec(),
        author,
        payload,
        sealed_at,
    })
}

/// Authenticate and open the shared carrier before a protocol-specific decoder.
pub(crate) fn open_frame_seal(
    stream: &StreamKey,
    wallet_id: &[u8; 32],
    seal_json: &[u8],
) -> Result<([u8; 32], XOnlyPublicKey, Vec<u8>), OpenError> {
    if seal_json.len() > crate::socket::event::MAX_EVENT_BYTES {
        return Err(OpenError::SealShape);
    }
    let text = core::str::from_utf8(seal_json).map_err(|_| OpenError::SealShape)?;
    let seal = read_event(text).ok_or(OpenError::SealShape)?;
    if seal.kind != u64::from(SEAL_KIND) || seal.tags != "[]" {
        return Err(OpenError::SealShape);
    }
    let author = seal.author.ok_or(OpenError::SealShape)?;
    // A bad signature is a forgery whatever the layout, so it is judged first.
    verify_seal(&seal, &author)?;
    if !exactly_written(text, &seal, &author) {
        return Err(OpenError::SealShape);
    }

    let rumor_json = decrypt(stream.conversation(), &seal.content)?;
    let rumor = read_event(&rumor_json).ok_or(OpenError::RumorShape)?;
    if rumor.kind != u64::from(RUMOR_KIND) {
        return Err(OpenError::RumorShape);
    }
    // Rule 0: the binding tags decide whether this wrap is ours at all, and
    // they are checked before anything decodes the payload.
    let expected = format!(
        "[[\"d\",\"roundtable\"],[\"w\",\"{}\"],[\"e\",\"{EPOCH}\"]]",
        crate::socket::event::lower_hex(wallet_id)
    );
    if rumor.tags != expected {
        return Err(OpenError::NotThisTable);
    }
    // The author could pad inside the rumor it encrypts and still sign an
    // honest seal, so the rumor must be the writer's bytes too.
    if rumor_json
        != crate::envelope::build::render_rumor(wallet_id, rumor.created_at, &rumor.content)
    {
        return Err(OpenError::RumorShape);
    }

    let padded = STANDARD
        .decode(rumor.content.as_bytes())
        .map_err(|_| OpenError::RumorShape)?;
    Ok((seal.identifier.ok_or(OpenError::SealShape)?, author, padded))
}

/// Whether a seal is byte for byte what `mint` writes for the fields read.
fn exactly_written(text: &str, seal: &InnerEvent, author: &XOnlyPublicKey) -> bool {
    let (Some(identifier), Some(signature)) = (seal.identifier, seal.signature) else {
        return false;
    };
    text == crate::socket::event::render_event(
        &identifier,
        &format!("{author:x}"),
        seal.created_at,
        seal.kind,
        &seal.tags,
        &seal.content,
        &signature,
    )
}

pub(crate) fn decrypt(
    conversation: &nip44::ConversationKey,
    encoded: &str,
) -> Result<String, OpenError> {
    let payload = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| OpenError::Undecryptable)?;
    let plaintext = nip44::decrypt(conversation, &payload).map_err(|_| OpenError::Undecryptable)?;
    String::from_utf8(plaintext).map_err(|_| OpenError::Undecryptable)
}

/// The few fields either inner layer needs.
struct InnerEvent {
    author: Option<XOnlyPublicKey>,
    author_hex: String,
    created_at: u64,
    kind: u64,
    tags: String,
    content: String,
    identifier: Option<[u8; 32]>,
    signature: Option<[u8; 64]>,
}

/// Check that the member named by a seal actually signed it.
///
/// Rebuilds the canonical form from the seal's own fields and requires both the
/// identifier and the signature to match — the identifier because a relay or a
/// peer may write anything in that field, and the signature because the
/// identifier alone proves only that the contents hash to what they say.
fn verify_seal(seal: &InnerEvent, author: &XOnlyPublicKey) -> Result<(), OpenError> {
    let identifier = seal.identifier.ok_or(OpenError::SealShape)?;
    let signature = seal.signature.ok_or(OpenError::SealShape)?;

    let canonical = format!(
        "[0,\"{}\",{},{},{},\"{}\"]",
        seal.author_hex, seal.created_at, seal.kind, seal.tags, seal.content
    );
    if sha256::Hash::hash(canonical.as_bytes()).to_byte_array() != identifier {
        return Err(OpenError::ForgedSeal);
    }
    let signature = Signature::from_slice(&signature).map_err(|_| OpenError::ForgedSeal)?;
    crate::crypto::verifier()
        .verify_schnorr(&signature, &Message::from_digest(identifier), author)
        .map_err(|_| OpenError::ForgedSeal)
}

/// Read a seal or a rumor.
///
/// Deliberately lenient about which fields are present — a seal has a signature
/// and a rumor does not — and strict about the ones it reads. Nothing here is
/// trusted until `verify_seal` authenticates the canonical event identifier and
/// signature. Membership authorization is checked by the layer with the roster.
fn read_event(json: &str) -> Option<InnerEvent> {
    let author_hex = field(json, "pubkey").unwrap_or_default();
    Some(InnerEvent {
        author: hex32(&author_hex).and_then(|bytes| XOnlyPublicKey::from_slice(&bytes).ok()),
        author_hex,
        // A rumor carries no signature and no timestamp of its own that this
        // layer reads; defaulting keeps one reader for both shapes, and the
        // seal path requires what it needs before using any of it.
        created_at: number(json, "created_at").unwrap_or_default(),
        kind: number(json, "kind")?,
        tags: array(json, "tags")?,
        content: field(json, "content")?,
        identifier: field(json, "id").and_then(|hex| hex32(&hex)),
        signature: field(json, "sig").and_then(|hex| hex64(&hex)),
    })
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    decode_hex(text, &mut bytes).then_some(bytes)
}

fn hex64(text: &str) -> Option<[u8; 64]> {
    let mut bytes = [0_u8; 64];
    decode_hex(text, &mut bytes).then_some(bytes)
}

fn decode_hex(text: &str, out: &mut [u8]) -> bool {
    if text.len() != out.len() * 2 {
        return false;
    }
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let Ok(text) = core::str::from_utf8(pair) else {
            return false;
        };
        let Ok(value) = u8::from_str_radix(text, 16) else {
            return false;
        };
        *byte = value;
    }
    true
}

/// One string field's value, with no unescaping.
///
/// Same rule as everywhere else in this crate: nothing here may need an escape,
/// so a value containing one is refused rather than decoded. The content fields
/// are base64 and the tags are hex and fixed words.
fn field(json: &str, name: &str) -> Option<String> {
    let marker = format!("\"{name}\":\"");
    let start = json.find(&marker)? + marker.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    let value = &rest[..end];
    (!value.contains('\\')).then(|| value.to_owned())
}

fn number(json: &str, name: &str) -> Option<u64> {
    let marker = format!("\"{name}\":");
    let start = json.find(&marker)? + marker.len();
    let rest = &json[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// One array field, returned verbatim so it can be compared as bytes.
fn array(json: &str, name: &str) -> Option<String> {
    let marker = format!("\"{name}\":");
    let start = json.find(&marker)? + marker.len();
    let rest = &json[start..];
    if !rest.starts_with('[') {
        return None;
    }
    let mut depth = 0_i32;
    for (index, character) in rest.char_indices() {
        match character {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(rest[..=index].to_owned());
                }
            }
            _ => {}
        }
    }
    None
}
