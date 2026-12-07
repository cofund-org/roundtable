//! Portable authenticated formation values and public recovery agreements.
//!
//! This is the existing canonical decoder, signature/selection rules and FROST
//! transcript validation. No custody, signing, storage or live approval is owned
//! here. Native adapters retain private effects and durable decision authority.
//!
//! Hidden modules expose the shared codec to the native adapter; constructing
//! public values never grants admission, backup verification or signing permission.
#[doc(hidden)]
pub mod codec;
#[cfg(feature = "experimental-frost")]
#[doc(hidden)]
pub mod frost;
#[doc(hidden)]
pub mod messages;
#[doc(hidden)]
pub mod selection;
#[doc(hidden)]
pub mod types;
#[cfg(feature = "experimental-frost")]
pub use frost::{FrostAction, FrostCore, FrostFormationReview, FrostFormationStage};
pub use messages::*;
pub use selection::*;
pub use types::*;

/// Failure at a negotiation authority or admission boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Noncanonical bytes, unknown fields or invalid public material.
    Malformed,
    /// An explicit byte, item or policy capacity was exceeded.
    Bounds,
    /// A signature or its setup/seat/role binding did not verify.
    Unauthorized,
    /// Required authenticated dependency evidence is not yet available.
    Dependency,
    /// Two incompatible authenticated statements occupy one authority slot.
    Conflict,
    /// The selected public policy is unsupported or locally incompatible.
    Unsupported,
    /// A protected final decision already exists or a safety hold blocks it.
    Decision,
    /// Durable state could not be committed or recovered safely.
    Storage,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "negotiation: {self:?}")
    }
}
impl std::error::Error for Error {}

/// A domain-separated 32-byte negotiation object identity.
pub type Id = [u8; 32];

/// A canonical public agreement whose complete certificate has been verified.
/// This value is not a live review, custody proof, backup receipt or install permit.
#[derive(Debug)]
pub struct PublicArchive(Wire);

impl PublicArchive {
    /// Decode only an Agreement or FROST Agreement and verify all its public evidence.
    /// Hosts must still check their exact chain, seat, custody and current wallet.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let wire = Wire::decode(bytes)?;
        if !wire.archive_only() {
            return Err(Error::Malformed);
        }
        wire.verify(&wire, &[])?;
        Ok(Self(wire))
    }

    /// Borrow the verified public certificate without exposing mutable access.
    pub fn as_wire(&self) -> &Wire {
        &self.0
    }

    /// Transfer the public values to an existing host adapter. Further mutation
    /// erases the validation guarantee; this never transfers execution authority.
    pub fn into_wire(self) -> Wire {
        self.0
    }
}

#[cfg(test)]
mod tests;
