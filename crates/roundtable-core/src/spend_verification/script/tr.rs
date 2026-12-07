//! Public NUMS key used by negotiated script-path descriptors.
use bitcoin::secp256k1::XOnlyPublicKey;
/// Bytes of BIP 341's example NUMS point used as the internal key.
pub const NUMS_INTERNAL_KEY_BYTES: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// Return BIP 341's example NUMS point used as the profile's internal key.
///
/// The fixed point gives deterministic cross-wallet recovery and is assumed
/// not to have a known discrete logarithm. Consensus still defines a key path;
/// this profile neither produces nor admits key-path signatures.
pub fn nums_internal_key() -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&NUMS_INTERNAL_KEY_BYTES)
        .expect("the BIP 341 example NUMS point is a valid x-only public key")
}
