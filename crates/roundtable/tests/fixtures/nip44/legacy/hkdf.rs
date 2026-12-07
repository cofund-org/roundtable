//! HKDF-SHA256, the two halves separately.
//!
//! Separately because NIP-44 uses them separately: the conversation key is an
//! *extract* whose output is kept as a pseudo-random key and reused across
//! messages, and each message's key material is an *expand* of it. A combined
//! one-shot helper would hide that, and hiding it invites recomputing the
//! conversation key per message — which is the expensive half.

use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};

/// Extract a pseudo-random key from input keying material.
#[must_use]
pub fn extract(salt: &[u8], input: &[u8]) -> [u8; 32] {
    let mut engine = HmacEngine::<sha256::Hash>::new(salt);
    engine.input(input);
    Hmac::from_engine(engine).to_byte_array()
}

/// Expand a pseudo-random key into `output.len()` bytes.
///
/// # Panics
///
/// If more than 255 blocks are requested, which RFC 5869 does not define.
pub fn expand(prk: &[u8; 32], info: &[u8], output: &mut [u8]) {
    assert!(
        output.len() <= 255 * 32,
        "HKDF cannot expand beyond 255 blocks"
    );
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1_u8;
    for chunk in output.chunks_mut(32) {
        let mut engine = HmacEngine::<sha256::Hash>::new(prk);
        engine.input(&previous);
        engine.input(info);
        engine.input(&[counter]);
        let block = Hmac::from_engine(engine).to_byte_array();
        chunk.copy_from_slice(&block[..chunk.len()]);
        previous = block.to_vec();
        counter = counter.wrapping_add(1);
    }
}
