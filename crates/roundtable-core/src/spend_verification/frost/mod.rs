//! Byte-oriented adapter for the pinned BIP445 v0.10.0 / ChillDKG profile.
//!
//! Secrets deliberately do not implement Clone, Copy, Debug or serde. Their
//! explicit durable encodings must only enter the caller's encrypted custody.
//! Consuming a nonce is an API guard; callers still need a durable one-use fence.

pub mod dkg;
pub mod signing;
mod threshold;
mod wire;

pub use signing::{aggregate_nonces, tweaked_key, PublicNonce, Session, Tweak};
#[cfg(any(test, feature = "test-support"))]
pub use signing::{nonce_gen, nonce_preprocess, SecretNonce};
#[cfg(any(test, feature = "test-support"))]
pub use threshold::SecretShare;
pub use threshold::ThresholdInfo;

pub const PROFILE: &str = "roundtable-frost-bip445-chilldkg-v1";
pub const BIP445_COMMIT: &str = "8e25d57911c33f1daadcadb0161a60a56ef7145a";
pub const CHILLDKG_COMMIT: &str = "a91896883f85b159415ecf298d5e844879af112d";
/// SHA-256 of the upstream registry archive named by the first-release manifest.
pub const CHILLDKG_ARCHIVE: [u8; 32] = [
    0x63, 0x7b, 0xe4, 0x5d, 0xc2, 0xef, 0xb6, 0xaa, 0x06, 0x7f, 0xdf, 0x30, 0x25, 0xfd, 0xb2, 0x0f,
    0xce, 0x82, 0x80, 0x8d, 0x42, 0x73, 0xf6, 0x06, 0xb6, 0x93, 0x75, 0xdb, 0x6f, 0x4c, 0x7f, 0x5c,
];
pub const MAX_PARTICIPANTS: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid FROST encoding: {0}")]
    Encoding(&'static str),
    #[error("invalid FROST parameters: {0}")]
    Parameters(&'static str),
    #[error("FROST key material does not match")]
    KeyMismatch,
    #[error("FROST contribution does not match the agreed session")]
    ContributionMismatch,
    #[error("FROST cryptographic validation failed: {0}")]
    Primitive(#[from] chilldkg_rs::crypto::errors::CryptoError),
    #[error("signing failed: {0}")]
    Signing(#[from] chilldkg_rs::sign::SignError),
    #[error("DKG failed: {0}")]
    Crypto(#[from] chilldkg_rs::dkg::errors::ChillDkgError),
}
pub type Result<T> = std::result::Result<T, Error>;
