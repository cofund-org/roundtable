//! Hex, in the two directions the wire needs it.

/// Write `bytes` as lowercase hex into `out`, which must be twice as long.
pub(crate) fn encode_lower(bytes: &[u8], out: &mut [u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (byte, pair) in bytes.iter().zip(out.chunks_exact_mut(2)) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 0x0f)];
    }
}

/// Read 64 hex characters as 32 bytes, in either case.
///
/// Case-insensitive on the way in and strictly lowercase on the way out. NIP-01
/// does not require a relay to echo an identifier in the spelling it was sent,
/// and a courier that only accepted lowercase would leave every message from an
/// upper-casing relay unacknowledged forever — the publish never completing,
/// with nothing reporting a failure. Being liberal here costs nothing, because
/// the value is compared against something this courier minted.
pub(crate) fn decode_32(text: &[u8]) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut decoded = [0_u8; 32];
    for (destination, pair) in decoded.iter_mut().zip(text.chunks_exact(2)) {
        *destination = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(decoded)
}

/// Read 128 hex characters as 64 bytes, in either case.
pub(crate) fn decode_64(text: &[u8]) -> Option<[u8; 64]> {
    if text.len() != 128 {
        return None;
    }
    let mut decoded = [0_u8; 64];
    for (destination, pair) in decoded.iter_mut().zip(text.chunks_exact(2)) {
        *destination = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(decoded)
}

const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
