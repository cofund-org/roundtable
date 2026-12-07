//! Private signing primitives used only by protocol test fixtures.
use super::*;
/// BIP-327 public nonce (66 bytes) from a persisted secret nonce.
pub fn public_nonce(secnonce: &SecNonce) -> [u8; 66] {
    secnonce.public_nonce().serialize()
}

/// One BIP-327 partial signature.
pub fn create_partial(
    ctx: &KeyAggContext,
    secret: SecretKey,
    secnonce: SecNonce,
    aggregated_nonce: &AggNonce,
    message: [u8; 32],
) -> Result<[u8; 32], Musig2Error> {
    let partial: PartialSignature = sign_partial(ctx, secret, secnonce, aggregated_nonce, message)
        .map_err(|_| Musig2Error::Session)?;
    Ok(partial.serialize())
}

/// Build a secret nonce bound to this signer and attempt.
pub fn generate_secnonce(
    seed: [u8; 32],
    secret: SecretKey,
    aggregated_pubkey: PublicKey,
    message: [u8; 32],
    extra: &[u8],
) -> SecNonce {
    SecNonce::generate(seed, secret, aggregated_pubkey, message, extra)
}

/// Build a pooled secret nonce, made before the message is known.
///
/// `rand` must come from a secret seed and a counter that never repeats: the
/// same `rand` always gives the same nonce, so single use is the counter's job.
/// BIP-327 forbids nonces derived from the message; this derives from neither
/// the message nor the aggregate key, which are unknown when a pool is filled.
pub fn pooled_secnonce(rand: [u8; 32], secret: SecretKey, extra: &[u8]) -> SecNonce {
    musig2::SecNonceBuilder::from_seckey(rand, secret)
        .with_extra_input(&extra)
        .build()
}

/// Restore a 97-byte secret nonce.
pub fn parse_secnonce(bytes: &[u8]) -> Result<SecNonce, Musig2Error> {
    let raw: [u8; 97] = bytes.try_into().map_err(|_| Musig2Error::Session)?;
    SecNonce::try_from(raw).map_err(|_| Musig2Error::Session)
}

/// Persist a secret nonce as 97 BIP-327 bytes.
pub fn serialize_secnonce(secnonce: &SecNonce) -> [u8; 97] {
    secnonce.serialize()
}
