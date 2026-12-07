//! The cryptography a Roundtable envelope is built from.

pub mod hkdf;
pub mod nip44;
pub mod stream;

use bitcoin::secp256k1::{Secp256k1, VerifyOnly};

/// The one verification context of the process. Verifying reads only public
/// data, so a context made and randomized for each check bought nothing.
pub(crate) fn verifier() -> &'static Secp256k1<VerifyOnly> {
    roundtable_core::verification_context()
}
