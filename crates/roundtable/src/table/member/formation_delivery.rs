//! Invitation availability and delivery on the negotiated participant.
use super::*;

impl Member {
    /// Advance the participant delivery clock without starting relay work.
    pub fn refresh_formation_execution(&mut self, now: u64) -> Result<(), DriveError> {
        self.ensure_usable()?;
        if let Some(owner) = &mut self.negotiation {
            owner
                .participant
                .refresh_time(now)
                .map_err(|_| LedgerError::ReopenRequired)?;
        }
        Ok(())
    }

    /// Grant a new delivery attempt to existing formation work.
    pub fn retry_formation(&mut self, now: u64) -> Result<(), DriveError> {
        self.negotiation
            .as_mut()
            .ok_or(DriveError::Seal)?
            .participant
            .retry_delivery(now)
            .map_err(|_| LedgerError::ReopenRequired.into())
    }

    /// Identity of the original local claim in the signed roster.
    pub fn own_claim_id(&self) -> Option<[u8; 32]> {
        self.joins
            .get(&self.identity.my_slot)
            .and_then(|(_, raw)| super::super::negotiation::Wire::decode(raw).ok())
            .and_then(|wire| wire.subject())
            .map(|subject| subject.id)
    }

    /// Whether this Post-quantum seat is still generating its keys during formation. False
    /// for every other kind and once the formation is gone.
    #[must_use]
    pub fn own_p2mr_keys_pending(&self) -> bool {
        self.negotiation
            .as_ref()
            .is_some_and(|owner| owner.participant.p2mr_keys_pending())
    }

    /// Whether this installation has durably approved the agreed roster.
    #[must_use]
    pub fn own_approval_saved(&self) -> bool {
        self.approved
    }

    /// Locally known unclaimed invitation seats; sharing does not imply delivery.
    pub fn shareable_seats(&self) -> Vec<u8> {
        if !self.identity.is_founder()
            || self.ledger.ensure_usable().is_err()
            || self.certified
            || self.formation.is_stopped()
            || self.negotiation.is_none()
        {
            return Vec::new();
        }
        (1..self.identity.members as u8)
            .filter(|slot| !self.joins.contains_key(slot))
            .collect()
    }

    /// Number of locally verified joined seats, including the founder's own seat.
    pub fn joined_seat_count(&self) -> usize {
        self.joins.len()
    }
}
