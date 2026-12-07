//! Bitcoin descriptor profiles and transaction verification.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod common;
#[cfg(feature = "experimental-frost")]
pub mod frost;
pub mod musig2;
pub mod negotiated;
pub mod tr;
pub mod wsh;

pub use common::{Cosigner, InputEvidence, Keychain, OutputOwnership, OutputReview, PaymentReview};
