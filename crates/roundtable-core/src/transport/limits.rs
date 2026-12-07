//! Immutable wire resource bounds.
/// Maximum raw frames accepted during one relay transaction.
pub const MAX_RAW_FRAMES: u16 = 64;
/// Maximum attacker-driven inbound plus automatic control-response wire bytes.
pub const MAX_WIRE_BYTES: u64 = 600_000;
/// Maximum inbound plus automatically emitted WebSocket control frames.
pub const MAX_CONTROL_FRAMES: u16 = 8;
/// Maximum data fragments in one reassembled text message.
pub const MAX_MESSAGE_FRAGMENTS: u8 = 8;
/// Maximum bytes in one relay event object.
///
/// A wrap has to survive leaving the relays a table happens to use, and strfry
/// caps at 64 KiB while nostr.land caps at 65,535. This is also load-bearing on
/// the padding classes: the largest admissible wrap is 55,149 B and the next
/// class up is 66,073 B, so this cap is exactly what admits the first and
/// refuses the second. If those class tops move, this moves with them.
pub const MAX_EVENT_BYTES: usize = 65_536;

/// Maximum bytes in a subscription identifier.
///
/// Fixed rather than advisory, because the reassembly cap is computed from it:
/// a wider id at runtime would make a legal message unreadable.
pub const MAX_SUBSCRIPTION_ID_BYTES: usize = 36;

/// Maximum bytes in one reassembled relay text message.
///
/// Derived rather than written down. The largest message a relay may legally
/// send is one stored event inside `["EVENT","<id>",<event>]`, whose framing is
/// ten bytes of `["EVENT","`, the identifier, two bytes of `",`, the event, and
/// a closing bracket. Writing the total as a literal is how it drifts away from
/// the cap it is supposed to bound.
pub const MAX_REASSEMBLED_MESSAGE_BYTES: usize =
    reassembled_message_cap(MAX_EVENT_BYTES, MAX_SUBSCRIPTION_ID_BYTES);

/// The largest text message that can carry an event of `event_bytes`.
#[must_use]
pub const fn reassembled_message_cap(event_bytes: usize, subscription_id_bytes: usize) -> usize {
    // `["EVENT","` + id + `",` + event + `]`
    10 + subscription_id_bytes + 2 + event_bytes + 1
}
/// Maximum bytes in the HTTP upgrade response, including its final CRLF pair.
pub const MAX_UPGRADE_RESPONSE_BYTES: usize = 16_384;

/// The fixed resource limit that rejected a wire action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireLimit {
    /// Raw inbound frame count.
    RawFrames,
    /// Inbound plus automatic response wire bytes.
    WireBytes,
    /// Inbound plus automatic response control-frame count.
    ControlFrames,
    /// Data fragments in the current message.
    MessageFragments,
    /// Reassembled bytes in the current message.
    ReassembledMessageBytes,
    /// HTTP upgrade response bytes.
    UpgradeResponseBytes,
}
