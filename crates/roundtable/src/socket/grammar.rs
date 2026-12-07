//! The NIP-01 messages a courier sends and the ones it will read back.
//!
//! Frames and strings are bounded before application admission. JSON formatting
//! whitespace is accepted; event objects are passed through without reencoding.
//! The fixed-width subscription alphabet prevents identifier escape ambiguity.
//! Control strings are validated, but only bounded machine categories survive.
//! AUTH challenges deliberately retain the narrower escape-free signing profile.

use core::fmt;

use super::hex;

/// Bytes in every subscription identifier: `rtf-` and 32 hex characters.
pub const SUBSCRIPTION_ID_BYTES: usize = 36;

/// Largest authentication challenge accepted from a relay.
pub const MAX_CHALLENGE_BYTES: usize = 256;

/// Largest relay message that is not an event.
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 4_096;

/// Largest event object accepted, matching the transport's own cap.
pub const MAX_EVENT_BYTES: usize = crate::websocket::MAX_EVENT_BYTES;

/// One connection-local subscription identifier.
///
/// Fixed width by construction. Nothing accepts a caller-chosen identifier,
/// so identifiers have a bounded, unambiguous ASCII spelling.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct SubscriptionId([u8; SUBSCRIPTION_ID_BYTES]);

impl SubscriptionId {
    /// Mint an identifier from 16 unpredictable bytes.
    ///
    /// Unpredictable matters: an identifier a relay can guess lets it answer a
    /// request the courier never made.
    #[must_use]
    pub fn from_random(random: [u8; 16]) -> Self {
        let mut bytes = [0_u8; SUBSCRIPTION_ID_BYTES];
        bytes[..4].copy_from_slice(b"rtf-");
        hex::encode_lower(&random, &mut bytes[4..]);
        Self(bytes)
    }

    /// Read one back off the wire, refusing anything but the exact shape.
    #[must_use]
    pub fn from_wire(candidate: &[u8]) -> Option<Self> {
        let bytes: [u8; SUBSCRIPTION_ID_BYTES] = candidate.try_into().ok()?;
        if !bytes[..4].eq(b"rtf-") || !bytes[4..].iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        Some(Self(bytes))
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Every byte was written from the ASCII alphabet above or checked
        // against it in `from_wire`.
        core::str::from_utf8(&self.0).unwrap_or("rtf-invalid")
    }
}

impl fmt::Debug for SubscriptionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Safe to show: minted locally and carries nothing about the table.
        write!(formatter, "SubscriptionId({})", self.as_str())
    }
}

/// The end of a request's stored page, including optional NIP-67 hints.
///
/// Hints describe stored coverage only; they do not close a live subscription.
/// Unknown hints are discarded. Conflicting known hints are kept so the
/// backfill can apply conservative precedence: auth, more, finish, legacy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageEnd {
    /// Which request the page answers.
    pub subscription: SubscriptionId,
    /// Every stored match for this request was sent.
    pub finish: bool,
    /// The relay has additional stored matches.
    pub more: bool,
    /// Authentication may reveal additional stored matches.
    pub auth: bool,
}

impl From<SubscriptionId> for PageEnd {
    fn from(subscription: SubscriptionId) -> Self {
        Self {
            subscription,
            finish: false,
            more: false,
            auth: false,
        }
    }
}

/// One message from a relay.
#[derive(Clone, Eq, PartialEq)]
pub enum RelayMessage {
    /// One stored or live event, in the exact bytes the relay sent.
    Event {
        /// Which request it answers.
        subscription: SubscriptionId,
        /// The event object, unmodified.
        event: Vec<u8>,
    },
    /// The relay has reached the end of this request's stored page.
    Eose(PageEnd),
    /// The relay closed one request. Its reason is discarded unread.
    Closed(SubscriptionId),
    /// The relay requires authentication before serving this request.
    ClosedAuthRequired(SubscriptionId),
    /// A human-readable notice, discarded unread.
    Notice,
    /// A NIP-42 challenge. Signing happens elsewhere.
    Auth(String),
    /// The relay's verdict on something the courier published.
    Ok {
        /// Which event it answers.
        event_id: [u8; 32],
        /// Whether the relay took it.
        accepted: bool,
        /// Bounded machine code only. Operator prose is discarded.
        rejection: Option<super::outbox::Rejection>,
    },
}

impl fmt::Debug for RelayMessage {
    /// Redaction-safe: a relay's bytes never reach a log through this.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Event {
                subscription,
                event,
            } => write!(
                formatter,
                "Event {{ subscription: {}, bytes: {} }}",
                subscription.as_str(),
                event.len()
            ),
            Self::Eose(end) => write!(formatter, "Eose({end:?})"),
            Self::Closed(id) | Self::ClosedAuthRequired(id) => {
                write!(formatter, "Closed({})", id.as_str())
            }
            Self::Notice => formatter.write_str("Notice"),
            Self::Auth(_) => formatter.write_str("Auth(<redacted>)"),
            Self::Ok { accepted, .. } => write!(formatter, "Ok {{ accepted: {accepted} }}"),
        }
    }
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrammarError {
    /// The message is longer than its kind allows.
    Oversized,
    /// The message is not one this courier reads.
    Unrecognized,
    /// The message has the right shape but the wrong contents.
    Malformed,
}

impl fmt::Display for GrammarError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Oversized => "relay message exceeds its bound",
            Self::Unrecognized => "relay message is not one this courier reads",
            Self::Malformed => "relay message grammar is invalid",
        })
    }
}

impl std::error::Error for GrammarError {}

/// Render one request containing one filter or a comma-separated filter batch.
///
/// The filters' own rendering is spliced in verbatim; this layer does not
/// re-encode it.
#[must_use]
pub fn build_req(subscription: SubscriptionId, filter: &str) -> Vec<u8> {
    format!("[\"REQ\",\"{}\",{filter}]", subscription.as_str()).into_bytes()
}

/// Render the close for one request.
#[must_use]
pub fn build_close(subscription: SubscriptionId) -> Vec<u8> {
    format!("[\"CLOSE\",\"{}\"]", subscription.as_str()).into_bytes()
}

/// Render a publish, splicing the caller's exact event bytes.
///
/// The bytes are moved in rather than re-encoded. A wrap must republish
/// byte-identically after a restart or its event id changes, and the relay
/// stores a second copy of something the courier already believes is there.
#[must_use]
pub fn build_event(event: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(event.len() + 10);
    message.extend_from_slice(b"[\"EVENT\",");
    message.extend_from_slice(event);
    message.push(b']');
    message
}

/// Render an authentication response, splicing the caller's exact event bytes.
#[must_use]
pub fn build_auth(event: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(event.len() + 9);
    message.extend_from_slice(b"[\"AUTH\",");
    message.extend_from_slice(event);
    message.push(b']');
    message
}

/// Read one relay message.
///
/// # Errors
///
/// If the message is too long, not one this courier reads, or malformed.
pub fn parse(raw: &[u8]) -> Result<RelayMessage, GrammarError> {
    if raw.len() > MAX_EVENT_BYTES + SUBSCRIPTION_ID_BYTES + MAX_CONTROL_MESSAGE_BYTES {
        return Err(GrammarError::Oversized);
    }
    let mut reader = HintReader { rest: raw };
    reader.expect(b'[')?;
    let name = reader.string_raw()?;
    if name == b"EVENT" {
        reader.expect(b',')?;
        let subscription =
            SubscriptionId::from_wire(reader.string_raw()?).ok_or(GrammarError::Malformed)?;
        reader.expect(b',')?;
        reader.peek();
        let event = reader.rest;
        let end = event
            .iter()
            .rposition(|byte| !matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
            .ok_or(GrammarError::Malformed)?;
        if event[end] != b']' {
            return Err(GrammarError::Malformed);
        }
        let event = &event[..end];
        let end = event
            .iter()
            .rposition(|byte| !matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
            .ok_or(GrammarError::Malformed)?;
        let event = &event[..=end];
        if event.len() > MAX_EVENT_BYTES {
            return Err(GrammarError::Oversized);
        }
        return Ok(RelayMessage::Event {
            subscription,
            event: event.to_vec(),
        });
    }
    if raw.len() > MAX_CONTROL_MESSAGE_BYTES {
        return Err(GrammarError::Oversized);
    }
    core::str::from_utf8(raw).map_err(|_| GrammarError::Malformed)?;
    reader.expect(b',')?;
    let message = match name {
        b"EOSE" => {
            let subscription =
                SubscriptionId::from_wire(reader.string_raw()?).ok_or(GrammarError::Malformed)?;
            let mut end = PageEnd::from(subscription);
            if reader.peek() == Some(b',') {
                reader.take();
                reader.expect(b'[')?;
                if reader.peek() != Some(b']') {
                    loop {
                        match reader.hint()?.as_slice() {
                            b"finish" => end.finish = true,
                            b"more\0\0" => end.more = true,
                            b"auth\0\0" => end.auth = true,
                            _ => {}
                        }
                        if reader.peek() == Some(b',') {
                            reader.take();
                        } else {
                            break;
                        }
                    }
                }
                reader.expect(b']')?;
            }
            RelayMessage::Eose(end)
        }
        b"AUTH" => {
            let challenge = reader.string_raw()?;
            if challenge.is_empty() || challenge.len() > MAX_CHALLENGE_BYTES * 6 {
                return Err(GrammarError::Oversized);
            }
            // Decode JSON escapes only for the bounded challenge. Signed EVENT
            // objects above remain lossless bytes and are never reserialized.
            let mut quoted = Vec::with_capacity(challenge.len() + 2);
            quoted.push(b'"');
            quoted.extend_from_slice(challenge);
            quoted.push(b'"');
            let challenge: String =
                serde_json::from_slice(&quoted).map_err(|_| GrammarError::Malformed)?;
            if challenge.is_empty() || challenge.len() > MAX_CHALLENGE_BYTES {
                return Err(GrammarError::Oversized);
            }
            RelayMessage::Auth(challenge)
        }
        b"OK" => {
            let event_id = hex::decode_32(reader.string_raw()?).ok_or(GrammarError::Malformed)?;
            reader.expect(b',')?;
            reader.peek();
            let accepted = if let Some(rest) = reader.rest.strip_prefix(b"true") {
                reader.rest = rest;
                true
            } else if let Some(rest) = reader.rest.strip_prefix(b"false") {
                reader.rest = rest;
                false
            } else {
                return Err(GrammarError::Malformed);
            };
            reader.expect(b',')?;
            let reason = reader.string_raw()?;
            RelayMessage::Ok {
                event_id,
                accepted,
                rejection: (!accepted).then(|| rejection(reason)),
            }
        }
        b"CLOSED" => {
            let subscription =
                SubscriptionId::from_wire(reader.string_raw()?).ok_or(GrammarError::Malformed)?;
            reader.expect(b',')?;
            let reason = reader.string_raw()?;
            if rejection(reason) == super::outbox::Rejection::AuthRequired {
                RelayMessage::ClosedAuthRequired(subscription)
            } else {
                RelayMessage::Closed(subscription)
            }
        }
        b"NOTICE" => {
            reader.string_raw()?;
            RelayMessage::Notice
        }
        _ => return Err(GrammarError::Unrecognized),
    };
    reader.expect(b']')?;
    if reader.peek().is_some() {
        return Err(GrammarError::Malformed);
    }
    Ok(message)
}

fn rejection(reason: &[u8]) -> super::outbox::Rejection {
    reason
        .iter()
        .take(32)
        .position(|byte| *byte == b':')
        .and_then(|end| core::str::from_utf8(&reason[..end]).ok())
        .and_then(super::outbox::Rejection::from_code)
        .unwrap_or(super::outbox::Rejection::Other)
}

/// Only the optional bounded string array is scanned as JSON. At most six
/// decoded ASCII bytes survive, enough to recognize every current hint.
struct HintReader<'a> {
    rest: &'a [u8],
}

impl<'a> HintReader<'a> {
    /// Validate a bounded JSON string while borrowing its encoded contents.
    fn string_raw(&mut self) -> Result<&'a [u8], GrammarError> {
        self.expect(b'"')?;
        let start = self.rest;
        loop {
            match self.raw()? {
                b'"' => return Ok(&start[..start.len() - self.rest.len() - 1]),
                b'\\' => {
                    self.escaped()?;
                }
                0..=31 => return Err(GrammarError::Malformed),
                _ => {}
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        while matches!(self.rest.first(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.rest = &self.rest[1..];
        }
        self.rest.first().copied()
    }

    fn take(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.rest = &self.rest[1..];
        Some(byte)
    }

    fn expect(&mut self, wanted: u8) -> Result<(), GrammarError> {
        if self.take() == Some(wanted) {
            Ok(())
        } else {
            Err(GrammarError::Malformed)
        }
    }

    fn raw(&mut self) -> Result<u8, GrammarError> {
        let byte = *self.rest.first().ok_or(GrammarError::Malformed)?;
        self.rest = &self.rest[1..];
        Ok(byte)
    }

    fn unicode(&mut self) -> Result<u32, GrammarError> {
        let digits = self.rest.get(..4).ok_or(GrammarError::Malformed)?;
        let mut value = 0_u32;
        for digit in digits {
            value = value * 16
                + char::from(*digit)
                    .to_digit(16)
                    .ok_or(GrammarError::Malformed)?;
        }
        self.rest = &self.rest[4..];
        Ok(value)
    }

    fn escaped(&mut self) -> Result<u32, GrammarError> {
        match self.raw()? {
            byte @ (b'"' | b'\\' | b'/') => Ok(u32::from(byte)),
            b'b' => Ok(8),
            b'f' => Ok(12),
            b'n' => Ok(10),
            b'r' => Ok(13),
            b't' => Ok(9),
            b'u' => {
                let value = self.unicode()?;
                if (0xD800..=0xDBFF).contains(&value) {
                    if self.raw()? != b'\\' || self.raw()? != b'u' {
                        return Err(GrammarError::Malformed);
                    }
                    let low = self.unicode()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(GrammarError::Malformed);
                    }
                    Ok(0x10000 + ((value - 0xD800) << 10) + low - 0xDC00)
                } else if (0xDC00..=0xDFFF).contains(&value) {
                    Err(GrammarError::Malformed)
                } else {
                    Ok(value)
                }
            }
            _ => Err(GrammarError::Malformed),
        }
    }

    fn hint(&mut self) -> Result<[u8; 6], GrammarError> {
        self.expect(b'"')?;
        let mut candidate = [0_u8; 6];
        let mut length = 0;
        loop {
            let value = match self.raw()? {
                b'"' => return Ok(candidate),
                b'\\' => self.escaped()?,
                0..=31 => return Err(GrammarError::Malformed),
                byte => u32::from(byte),
            };
            if value == 0 || value > 127 || length >= candidate.len() {
                // Poison the candidate while continuing to validate the rest.
                candidate[0] = 0xff;
            } else {
                candidate[length] = u8::try_from(value).map_err(|_| GrammarError::Malformed)?;
            }
            length += 1;
        }
    }
}
