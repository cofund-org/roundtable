use crate::spend_verification::frost::SecretShare;
// Private signing primitives used only by protocol test fixtures.
use super::*;
struct EntropyDraw(Option<Zeroizing<[u8; 32]>>);

impl rand_core::CryptoRng for EntropyDraw {}

impl rand_core::RngCore for EntropyDraw {
    fn next_u32(&mut self) -> u32 {
        unreachable!("expected a single 32-byte draw")
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!("expected a single 32-byte draw")
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        assert_eq!(out.len(), 32);
        out.copy_from_slice(self.0.take().expect("already consumed").as_ref());
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}

/// One-use nonce owner. Durable decoding does not authorize reuse; the executor
/// must verify its journaled public nonce and acquire a first-use permit.
pub struct SecretNonce(sign::SecNonce);

impl SecretNonce {
    pub fn from_secret_bytes(bytes: [u8; 64]) -> Result<Self> {
        let bytes = Zeroizing::new(bytes);
        Ok(Self(sign::SecNonce {
            k1: scalar(
                bytes[..32]
                    .try_into()
                    .map_err(|_| Error::Encoding("nonce length"))?,
                true,
            )?,
            k2: scalar(
                bytes[32..]
                    .try_into()
                    .map_err(|_| Error::Encoding("nonce length"))?,
                true,
            )?,
        }))
    }
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0; 64]);
        out[..32].copy_from_slice(&self.0.k1.to_bytes());
        out[32..].copy_from_slice(&self.0.k2.to_bytes());
        out
    }
    pub fn public_nonce(&self) -> PublicNonce {
        PublicNonce(self.0.pubnonce())
    }
}

/// Exact randomized NonceGen with all wallet defense-in-depth inputs required.
/// `entropy` must be fresh 32-byte CSPRNG output; propagate the RNG's failure.
pub fn nonce_gen(
    entropy: [u8; 32],
    share: &SecretShare,
    final_output_xonly: [u8; 32],
    message: &[u8],
    extra: &[u8],
) -> Result<SecretNonce> {
    let mut compressed = [0; 33];
    compressed[0] = 2;
    compressed[1..].copy_from_slice(&final_output_xonly);
    let key = point(&compressed, false)?;
    let pubshare = point(&share.public_share(), false)?;
    let (_, nonce) = sign::sample_nonce(
        &mut EntropyDraw(Some(Zeroizing::new(entropy))),
        Some(&share.0),
        None,
        Some(&pubshare),
        Some(&key),
        Some(message),
        Some(extra),
    )?;
    Ok(SecretNonce(nonce))
}

/// Preprocess a nonce before the final output key and message are known, using
/// the pinned profile's optional-input NonceGen. The known threshold root is
/// supplied even though future derivation/tweaks are not known. `entropy` must be unique
/// CSPRNG output (including a secret, domain-separated stream CSPRNG).
/// The caller must authenticate `extra`, durably prevent reuse, and bind the
/// actual output/message/group when constructing the signing session.
pub fn nonce_preprocess(
    entropy: [u8; 32],
    share: &SecretShare,
    threshold_root_xonly: [u8; 32],
    extra: &[u8],
) -> Result<SecretNonce> {
    let pubshare = point(&share.public_share(), false)?;
    let mut compressed = [0; 33];
    compressed[0] = 2;
    compressed[1..].copy_from_slice(&threshold_root_xonly);
    let root = point(&compressed, false)?;
    let (_, nonce) = sign::sample_nonce(
        &mut EntropyDraw(Some(Zeroizing::new(entropy))),
        Some(&share.0),
        None,
        Some(&pubshare),
        Some(&root),
        None,
        Some(extra),
    )?;
    Ok(SecretNonce(nonce))
}

impl Session {
    pub fn sign(&self, id: u32, share: &SecretShare, nonce: SecretNonce) -> Result<[u8; 32]> {
        self.info.validate_share(id, share)?;
        let expected = self
            .nonces
            .iter()
            .find(|(i, _)| *i == id as usize)
            .ok_or(Error::ContributionMismatch)?;
        if nonce.0.pubnonce() != expected.1 {
            return Err(Error::ContributionMismatch);
        }
        let mut nonce = nonce;
        Ok(sign::partial_sign(
            id as usize,
            self.info.threshold() as usize,
            &share.0,
            &self.verifier.pubshares,
            &self.verifier.threshold_pubkey,
            &mut nonce.0,
            &self.nonces,
            &self.message,
            &self.tweaks,
        )?
        .to_bytes()
        .into())
    }
}
