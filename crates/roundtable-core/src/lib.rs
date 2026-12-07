//! Shared Roundtable values, canonical encodings and logical record reducers.
//!
//! This internal package performs no native storage, networking, timing or
//! private signing. A decoded record or advisory assessment is not permission
//! to sign. Hosts still authenticate origins, protect history, resolve wallet
//! facts, and satisfy the existing guarded private-entry/completion contracts.
#![forbid(unsafe_code)]

pub mod app;
pub mod chain;
pub mod limits;
pub mod motion;
pub mod negotiation;
mod network;
pub mod runtime;
pub mod store;
pub use network::{Chain, Network};

/// Shared bounded cryptographic codecs. Key derivation and entropy remain host effects.
pub mod crypto {
    pub mod nip44;
    pub mod sha256;
    use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
    pub(crate) fn verifier() -> &'static Secp256k1<VerifyOnly> {
        static VERIFIER: std::sync::LazyLock<Secp256k1<VerifyOnly>> =
            std::sync::LazyLock::new(Secp256k1::verification_only);
        &VERIFIER
    }
}

/// Shared verification-only context. It cannot invoke private signing.
pub fn verification_context(
) -> &'static bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::VerifyOnly> {
    crypto::verifier()
}

/// Transport core support.
pub mod transport;

/// Bitcoin transaction and contribution verification.
pub mod spend_verification;
