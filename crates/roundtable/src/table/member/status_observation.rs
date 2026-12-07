//! One fresh observation for the native status projection. These values are
//! display facts, not command, delivery or signing permissions.
use super::*;
use crate::table::{delivery::FormationDeliverySnapshot, negotiation};

pub(super) struct NegotiationRead {
    pub execution: bool,
    pub review: Option<Result<negotiation::Review, negotiation::Error>>,
}

/// Related status fields observed together without retaining a permission cache.
/// Each call reads current state again. Errors remain separate so a host can
/// preserve its existing member, delivery and negotiation refusal boundaries.
#[derive(Debug)]
pub struct StatusObservation {
    /// Ordinary member status, including pending/reopen advice.
    pub member: Snapshot,
    /// Current formation progress, or the original read failure.
    pub formation_delivery: Result<FormationDeliverySnapshot, DriveError>,
    /// Current negotiation review, absent for legacy formation.
    pub negotiation: Result<Option<negotiation::Review>, negotiation::Error>,
}

impl Member {
    /// Observe the status screen's member, formation and negotiation facts.
    /// The negotiated notice, delivery and review fields share only this call's
    /// fresh participant read. Actual approval, sending and signing operations
    /// still check their own current authority. No result is retained for reuse.
    pub fn observe_status_at(&self, now: u64) -> StatusObservation {
        self.observe_at(now, false)
    }

    /// Observe work due on this execution turn. A wallet that completed activation
    /// has already discharged its formation recovery duty. Explicit status, recovery
    /// and retirement operations continue to verify the original protected files.
    pub fn observe_execution_at(&self, now: u64) -> StatusObservation {
        self.observe_at(now, true)
    }

    fn observe_at(&self, now: u64, execution: bool) -> StatusObservation {
        let mut observed = NegotiationRead {
            execution,
            review: None,
        };
        let member = self.snapshot_observing_at(now, Some(&mut observed));
        // Do not perform further reads while an original journal effect owns
        // storage, or after an uncertain result requires reopening.
        let unavailable = if member.reopen_required {
            Some(LedgerError::ReopenRequired)
        } else if member.storage_pending {
            Some(LedgerError::Pending)
        } else {
            None
        };
        if let Some(error) = unavailable {
            return StatusObservation {
                member,
                formation_delivery: Err(DriveError::Ledger(error)),
                negotiation: Err(negotiation::Error::Storage),
            };
        }
        let negotiation = observed.review.transpose();
        let formation_delivery = match &negotiation {
            Ok(Some(review)) => self.negotiated_delivery_observed(review),
            Ok(None) => self.negotiated_delivery(now).and_then(|view| view.ok_or(DriveError::Seal)),
            Err(_) => Err(DriveError::Ledger(LedgerError::ReopenRequired)),
        };
        StatusObservation {
            member,
            formation_delivery,
            negotiation,
        }
    }
}
