//! Ordered, authenticated relay policy for each table plane.

use super::invitation::{validate_relays, InvitationError};

/// Formation rendezvous and ongoing wallet transport, in their stable ACK order.
///
/// Both lists are authenticated by invitations and every participant's formation
/// proof. Each list contains one to eight distinct endpoints; overlap between
/// planes is allowed. Their combined confidential invitation must fit its bound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelaySets {
    formation: Vec<String>,
    wallet: Vec<String>,
}

impl RelaySets {
    /// Validate both lists before any store or connection is opened.
    pub fn new(formation: Vec<String>, wallet: Vec<String>) -> Result<Self, InvitationError> {
        validate_relays(&formation)?;
        validate_relays(&wallet)?;
        Ok(Self { formation, wallet })
    }

    /// Ordered setup and control relay endpoints.
    #[must_use]
    pub fn formation(&self) -> &[String] {
        &self.formation
    }

    /// Endpoints for proposals, signatures and republication, in ACK order.
    #[must_use]
    pub fn wallet(&self) -> &[String] {
        &self.wallet
    }
}
