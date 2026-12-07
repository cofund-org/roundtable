//! Bounded, authenticated formation policy negotiation.
//!
//! Public wire identities and signatures follow FEATURE_NEGOTIATION_SPEC.md.
//! Capability claims do not substitute for local policy admission or consent.

mod codec;
pub mod frost;
mod messages;
mod selection;
pub(crate) mod session;
mod types;
pub use frost::{FrostAction, FrostCore, FrostFormationReview, FrostFormationStage};
pub use session::{Admission, Outcome};
mod activation;
pub mod carrier;
mod operating;
mod participant;
mod refusal;
pub(crate) use activation::Activation;
pub use activation::{policy_identity, WalletRegistry};
pub(crate) use operating::{check_operating, check_operating_key_path, OperatingPolicy};
pub use participant::{Incompatibility, InvitationStatus, Participant, Review, Setup};
pub use refusal::{InvitationObserver, Observation, RefusalEvidence};

pub use messages::*;
pub use selection::*;
pub use types::*;

pub use roundtable_core::negotiation::{Error, Id, PublicArchive};

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub use participant::test_support;
