//! Deciding whether a relay's event is one of this table's wraps.
//!
//! Everything a relay sends passes through here before it reaches anything
//! that can store it, and nothing here trusts a byte of it.
//!
//! # Why this is a scanner and not a parser
//!
//! A wrap has exactly one legal shape: seven fields, in any order but each
//! present once, the addressing class's exact tag array, and no JSON escape anywhere. Refusing everything
//! else buys two things that a general parser cannot.
//!
//! It makes the canonical form *reconstructible*. An event's identifier is a
//! hash of a specific serialization, so checking the identifier means
//! rebuilding that serialization — and rebuilding it from a parsed
//! representation means re-encoding strings, where one disagreement about
//! escaping or number formatting turns a valid wrap into an invalid one, or
//! worse. With escapes refused and the tag shape fixed, the canonical form is
//! assembled from slices of the original bytes.
//!
//! And it removes the unescaping routine, which is where a hand-rolled parser
//! is usually broken. The cost is refusing wraps this courier never mints.
//!
//! # The order of the checks
//!
//! Cheap and local first, cryptographic last. A relay that floods a device
//! should be spending its own bandwidth, not the device's signature
//! verification.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Message, XOnlyPublicKey};

use crate::addressing::{Addressing, FUTURE_BOUND_SECONDS};

use super::seams::StreamSigner;

use super::hex;

/// Largest event object admitted, matching the transport's own cap.
pub const MAX_EVENT_BYTES: usize = crate::websocket::MAX_EVENT_BYTES;

/// The clock bounds a wrap's timestamp must fall inside.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    /// When the table was created. Nothing legitimate predates it by more than
    /// the backdate margin.
    pub table_created: u64,
    /// The largest backdate a sender may apply, per the timestamp policy.
    pub backdate_margin: u64,
    /// Now, in seconds since the epoch.
    pub now: u64,
}

/// One wrap that passed every check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Admitted {
    /// The event identifier, recomputed here rather than taken from the event.
    pub id: [u8; 32],
    /// The key that signed it.
    pub author: XOnlyPublicKey,
    /// Its timestamp.
    pub created_at: u64,
    /// The ciphertext, for the layer that holds the decryption key.
    pub content: String,
}

/// Why an event was not admitted.
///
/// Distinguished so a courier can count what a relay is doing to it. Never
/// carries a byte of the event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejected {
    /// Larger than a wrap may be.
    Oversized,
    /// Not valid UTF-8, or not the rigid object shape.
    Malformed,
    /// Not a native Roundtable event.
    WrongKind,
    /// The tag array differs from the addressing class's exact expected shape.
    BadTags,
    /// Timestamped outside the admissible window.
    OutOfWindow,
    /// The identifier is not the hash of the event's own contents.
    WrongIdentifier,
    /// The signature does not verify.
    BadSignature,
    /// Well-formed, correctly signed, and not addressed to this table.
    NotThisTable,
}

/// Judge one event object.
///
/// # Errors
///
/// Any of [`Rejected`]. A rejection is a normal outcome, not a fault: a relay
/// may serve whatever it likes and the courier's job is to decline most of it.
pub fn admit(
    event: &[u8],
    addressing: &impl Addressing,
    window: Window,
) -> Result<Admitted, Rejected> {
    let (fields, author, _) = verified_fields(event, addressing, window)?;
    Ok(fields.into_admitted(author))
}

/// Store the same signed object whether it came from the publisher or a relay
/// that reordered its JSON properties.
pub(crate) fn admit_for_storage(
    event: &[u8],
    addressing: &impl Addressing,
    window: Window,
) -> Result<(Admitted, Vec<u8>), Rejected> {
    let (fields, author, tags) = verified_fields(event, addressing, window)?;
    let wire = render_event(
        &fields.id,
        fields.pubkey_hex,
        fields.created_at,
        fields.kind,
        &tags,
        fields.content,
        &fields.sig,
    );
    Ok((fields.into_admitted(author), wire.into_bytes()))
}

fn verified_fields<'a>(
    event: &'a [u8],
    addressing: &impl Addressing,
    window: Window,
) -> Result<(Fields<'a>, XOnlyPublicKey, String), Rejected> {
    if event.len() > addressing.max_event_bytes().min(MAX_EVENT_BYTES) {
        return Err(Rejected::Oversized);
    }
    let text = core::str::from_utf8(event).map_err(|_| Rejected::Malformed)?;
    let tags = addressing.event_tags();
    let tags = if addressing.accepts_tally_index() {
        let parsed: serde_json::Value =
            serde_json::from_str(text).map_err(|_| Rejected::Malformed)?;
        match parsed.get("tags").and_then(serde_json::Value::as_array) {
            Some(t)
                if t.len() == 1
                    && t[0].as_array().is_some_and(|a| {
                        a.len() == 2
                            && a[0] == "c"
                            && a[1].as_str().is_some_and(|v| {
                                v.len() == 64
                                    && v.bytes()
                                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                            })
                    }) =>
            {
                serde_json::to_string(&t).map_err(|_| Rejected::Malformed)?
            }
            _ => tags,
        }
    } else {
        tags
    };
    let fields = Fields::scan(text, &tags)?;

    if fields.kind != u64::from(addressing.event_kind()) {
        return Err(Rejected::WrongKind);
    }
    if fields.content.is_empty() {
        // An empty ciphertext cannot decrypt to anything, so admitting one
        // only moves the failure somewhere with less context.
        return Err(Rejected::Malformed);
    }

    // Bounded below by the table's own creation less whatever backdate the
    // timestamp policy allows, and above by what a relay would itself accept
    // from a sender whose clock runs fast.
    let earliest = window.table_created.saturating_sub(window.backdate_margin);
    let latest = window.now.saturating_add(FUTURE_BOUND_SECONDS);
    if fields.created_at < earliest || fields.created_at > latest {
        return Err(Rejected::OutOfWindow);
    }

    let author = XOnlyPublicKey::from_slice(&fields.pubkey).map_err(|_| Rejected::Malformed)?;

    // Before the signature check, because a wrap for someone else's table is
    // not this device's business however well signed it is, and verifying it
    // would be spending work on a relay's behalf.
    if !addressing.admits(&author) {
        return Err(Rejected::NotThisTable);
    }

    // The canonical form, rebuilt from the event's own slices. Everything it
    // splices was refused above unless it was escape-free.
    let canonical = format!(
        "[0,\"{}\",{},{},{},\"{}\"]",
        fields.pubkey_hex, fields.created_at, fields.kind, tags, fields.content
    );
    let id = sha256::Hash::hash(canonical.as_bytes()).to_byte_array();
    if id != fields.id {
        return Err(Rejected::WrongIdentifier);
    }

    let signature = Signature::from_slice(&fields.sig).map_err(|_| Rejected::Malformed)?;
    crate::crypto::verifier()
        .verify_schnorr(&signature, &Message::from_digest(id), &author)
        .map_err(|_| Rejected::BadSignature)?;

    Ok((fields, author, tags))
}

/// Build one signed event.
///
/// Here rather than beside its callers because this module already owns the
/// canonical form on the reading side, and the two must agree exactly: an event
/// minted against one spelling and checked against another is refused by its
/// own author, which is a confusing way to discover a one-character difference.
/// `content` is spliced between quotes, so it may not need escaping — the same
/// rule the scanner enforces on the way in.
///
/// `tags` is a rendered JSON array and therefore contains quotes of its own, so
/// it cannot be checked the same way. Its *values* are the caller's to check
/// with [`is_plain`] before rendering, which is where the caller knows which
/// parts are its own and which came from a relay.
///
/// # Errors
///
/// [`MintError::Unencodable`] if the content would need escaping, or
/// [`MintError::Unsigned`] if the signer declines.
pub fn mint(
    signer: &(impl StreamSigner + ?Sized),
    kind: u16,
    tags: &str,
    content: &str,
    created_at: u64,
) -> Result<Minted, MintError> {
    if !is_plain(content) {
        return Err(MintError::Unencodable);
    }
    let public = signer.public();
    let canonical = format!("[0,\"{public:x}\",{created_at},{kind},{tags},\"{content}\"]");
    let id = sha256::Hash::hash(canonical.as_bytes()).to_byte_array();
    let signature = signer.sign(&id).ok_or(MintError::Unsigned)?;
    let event = render_event(
        &id,
        &format!("{public:x}"),
        created_at,
        u64::from(kind),
        tags,
        content,
        &signature,
    )
    .into_bytes();
    Ok(Minted { id, event })
}

/// The one byte layout of a signed event.
///
/// `mint` writes it, and an inner seal received from the network must be
/// exactly these bytes: nothing outside the signed fields can then change a
/// seal's size or its bytes.
pub(crate) fn render_event(
    id: &[u8; 32],
    pubkey: &str,
    created_at: u64,
    kind: u64,
    tags: &str,
    content: &str,
    signature: &[u8; 64],
) -> String {
    format!(
        "{{\"id\":\"{}\",\"pubkey\":\"{pubkey}\",\"created_at\":{created_at},\"kind\":{kind},\"tags\":{tags},\"content\":\"{content}\",\"sig\":\"{}\"}}",
        lower_hex(id),
        lower_hex(signature)
    )
}

/// A signed event and the identifier a relay will acknowledge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Minted {
    /// The event identifier.
    pub id: [u8; 32],
    /// The event object.
    pub event: Vec<u8>,
}

/// Why an event could not be minted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MintError {
    /// A string carries a byte this layer will not encode.
    Unencodable,
    /// The signer declined.
    Unsigned,
}

/// Whether a string can be spliced into JSON with no escaping at all.
pub fn is_plain(text: &str) -> bool {
    text.is_ascii()
        && !text
            .bytes()
            .any(|byte| byte == b'"' || byte == b'\\' || byte.is_ascii_control())
}

/// Render bytes as lowercase hex, the spelling every identifier on the wire uses.
pub fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[usize::from(byte >> 4)] as char);
        text.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    text
}

/// The seven fields, each seen exactly once.
struct Fields<'a> {
    id: [u8; 32],
    pubkey: [u8; 32],
    pubkey_hex: &'a str,
    created_at: u64,
    kind: u64,
    content: &'a str,
    sig: [u8; 64],
}

/// One bit per field, so a duplicate is caught by construction.
const F_ID: u8 = 1 << 0;
const F_PUBKEY: u8 = 1 << 1;
const F_CREATED_AT: u8 = 1 << 2;
const F_KIND: u8 = 1 << 3;
const F_TAGS: u8 = 1 << 4;
const F_CONTENT: u8 = 1 << 5;
const F_SIG: u8 = 1 << 6;
const F_ALL: u8 = 0b0111_1111;

impl<'a> Fields<'a> {
    fn into_admitted(self, author: XOnlyPublicKey) -> Admitted {
        Admitted {
            id: self.id,
            author,
            created_at: self.created_at,
            content: self.content.to_owned(),
        }
    }

    fn scan(text: &'a str, tags: &str) -> Result<Self, Rejected> {
        let mut scanner = Scanner::new(text);
        scanner.expect(b'{')?;

        let mut seen = 0_u8;
        let (mut id, mut pubkey, mut sig) = ([0_u8; 32], [0_u8; 32], [0_u8; 64]);
        let (mut created_at, mut kind) = (0_u64, 0_u64);
        let (mut pubkey_hex, mut content) = ("", "");

        loop {
            let name = scanner.string()?;
            scanner.expect(b':')?;
            // A field named twice is a way to have one value checked and
            // another used, depending on which the reader keeps. Neither is
            // kept: the event is refused.
            let bit = match name {
                "id" => F_ID,
                "pubkey" => F_PUBKEY,
                "created_at" => F_CREATED_AT,
                "kind" => F_KIND,
                "tags" => F_TAGS,
                "content" => F_CONTENT,
                "sig" => F_SIG,
                // An unknown field changes the canonical form this courier
                // would rebuild, so it cannot be ignored.
                _ => return Err(Rejected::Malformed),
            };
            if seen & bit != 0 {
                return Err(Rejected::Malformed);
            }
            seen |= bit;

            match bit {
                F_ID => {
                    id = hex::decode_32(scanner.string()?.as_bytes()).ok_or(Rejected::Malformed)?
                }
                F_PUBKEY => {
                    pubkey_hex = scanner.string()?;
                    pubkey = hex::decode_32(pubkey_hex.as_bytes()).ok_or(Rejected::Malformed)?;
                }
                F_SIG => {
                    sig =
                        hex::decode_64(scanner.string()?.as_bytes()).ok_or(Rejected::Malformed)?;
                }
                F_CREATED_AT => created_at = scanner.number()?,
                F_KIND => kind = scanner.number()?,
                F_CONTENT => content = scanner.string()?,
                F_TAGS => {
                    if scanner.tags()? != tags {
                        return Err(Rejected::BadTags);
                    }
                }
                _ => unreachable!("every bit is handled"),
            }

            scanner.whitespace();
            match scanner.next()? {
                b',' => {}
                b'}' => break,
                _ => return Err(Rejected::Malformed),
            }
        }

        if seen != F_ALL || !scanner.is_finished() {
            return Err(Rejected::Malformed);
        }
        Ok(Self {
            id,
            pubkey,
            pubkey_hex,
            created_at,
            kind,
            content,
            sig,
        })
    }
}

/// A cursor over the object's bytes.
struct Scanner<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Scanner<'a> {
    const fn new(text: &'a str) -> Self {
        Self { text, at: 0 }
    }

    fn next(&mut self) -> Result<u8, Rejected> {
        let byte = *self
            .text
            .as_bytes()
            .get(self.at)
            .ok_or(Rejected::Malformed)?;
        self.at += 1;
        Ok(byte)
    }

    fn whitespace(&mut self) {
        while matches!(
            self.text.as_bytes().get(self.at),
            Some(b' ' | b'\n' | b'\r' | b'\t')
        ) {
            self.at += 1;
        }
    }

    fn expect(&mut self, wanted: u8) -> Result<(), Rejected> {
        self.whitespace();
        if self.next()? == wanted {
            Ok(())
        } else {
            Err(Rejected::Malformed)
        }
    }

    fn is_finished(&mut self) -> bool {
        self.whitespace();
        self.at == self.text.len()
    }

    /// One JSON string containing no escape and no control character.
    ///
    /// There is no unescaping here by design. Every string this courier reads
    /// is a key, a base64 ciphertext, or a field name, and none of those can
    /// legitimately need an escape — so a string that has one is refused, and
    /// the routine that would have decoded it does not exist to be wrong.
    fn string(&mut self) -> Result<&'a str, Rejected> {
        self.expect(b'"')?;
        let start = self.at;
        loop {
            match self.next()? {
                b'"' => return Ok(&self.text[start..self.at - 1]),
                b'\\' => return Err(Rejected::Malformed),
                byte if byte.is_ascii_control() => return Err(Rejected::Malformed),
                _ => {}
            }
        }
    }

    /// One non-negative integer with no leading zero, sign, or fraction.
    ///
    /// The canonical form renders numbers one way. Accepting `1e3` or `+7` or
    /// `007` here would admit an event whose identifier this courier could
    /// never reproduce, which is a rejection either way but a confusing one.
    fn number(&mut self) -> Result<u64, Rejected> {
        self.whitespace();
        let start = self.at;
        while matches!(self.text.as_bytes().get(self.at), Some(byte) if byte.is_ascii_digit()) {
            self.at += 1;
        }
        let digits = &self.text[start..self.at];
        if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
            return Err(Rejected::Malformed);
        }
        digits.parse().map_err(|_| Rejected::Malformed)
    }

    /// Only a bounded array of pairs of plain strings is supported.
    fn tags(&mut self) -> Result<String, Rejected> {
        self.expect(b'[').map_err(|_| Rejected::BadTags)?;
        self.whitespace();
        if self.text.as_bytes().get(self.at) == Some(&b']') {
            self.at += 1;
            return Ok("[]".into());
        }
        let mut tags = Vec::new();
        loop {
            if tags.len() == 2 {
                return Err(Rejected::BadTags);
            }
            self.expect(b'[').map_err(|_| Rejected::BadTags)?;
            let key = self.string()?;
            self.expect(b',')?;
            let value = self.string()?;
            if key.len() > 1 || value.len() > 64 {
                return Err(Rejected::BadTags);
            }
            self.expect(b']').map_err(|_| Rejected::BadTags)?;
            tags.push(format!("[\"{key}\",\"{value}\"]"));
            self.whitespace();
            match self.next()? {
                b']' => break,
                b',' => {}
                _ => return Err(Rejected::BadTags),
            }
        }
        Ok(format!("[{}]", tags.join(",")))
    }
}
