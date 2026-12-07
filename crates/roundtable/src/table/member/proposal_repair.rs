//! Bounded compact carriers for independently retained lifecycle proofs.
use super::*;
use crate::envelope::open::open_minted_wrap;
use crate::store::orderings::RetainedArtifact;
use crate::table::proposal_lifecycle::{DeclineStatement, OriginStamp};

impl Member {
    /// Prepare at most one useful carrier per turn. Sending remains under the
    /// existing maintenance scheduler's durable generation and byte credits.
    pub(super) fn repair_proposal_control_carrier(&mut self, now: u64) -> Result<(), DriveError> {
        let Some(txid) = self
            .ledger
            .proposal_control_repair_candidates(1)?
            .first()
            .copied()
        else {
            return Ok(());
        };
        let state = self
            .ledger
            .proposal_lifecycle(&txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        if !state.permits_publication(true) {
            return Ok(());
        }
        let roster: Vec<_> = self
            .joins
            .iter()
            .map(|(slot, (author, _))| (*slot, *author))
            .collect();
        let stored = self
            .ledger
            .motion(&txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        let origin_stamp = match &state.origin {
            Some(terms) => {
                let stamp = OriginStamp::verify_for_profile(
                    &terms.proof,
                    &self.context,
                    &roster,
                    now,
                    self.ledger.current_configuration_id()?,
                )
                .map_err(|_| DriveError::InvalidArtifact)?;
                if stamp.txid() != txid
                    || stamp.terms_id() != terms.terms_id
                    || !stamp.matches_header(&stored.header)
                {
                    return Err(DriveError::InvalidArtifact);
                }
                Some(terms.proof.clone())
            }
            None => None,
        };
        let mut declines = Vec::with_capacity(state.declines.len());
        for proof in &state.declines {
            let decision = DeclineStatement::verify(&proof.proof, &self.context, &roster)
                .map_err(|_| DriveError::InvalidArtifact)?;
            if decision.txid() != txid || decision.slot() != proof.slot {
                return Err(DriveError::InvalidArtifact);
            }
            declines.push(proof.proof.clone());
        }
        if origin_stamp.is_none() && declines.is_empty() {
            return Ok(());
        }
        let payload = Payload::ProposalLifecycle {
            wallet_id: self.identity.wallet_id,
            unsigned_txid: txid,
            origin_stamp,
            declines,
        };
        let minted = build_wrap(
            &self.stream,
            &self.publisher,
            &self.seal,
            &payload,
            &self.identity.wallet_id,
            now.saturating_sub(60),
            &mut self.runtime,
        )?;
        let opened = open_minted_wrap(&self.stream, &self.identity.wallet_id, &minted)
            .map_err(|_| DriveError::InvalidArtifact)?;
        let artifact = RetainedArtifact::from_opened(&opened).ok_or(DriveError::InvalidArtifact)?;
        self.ledger
            .retain_proposal_control_carrier(&txid, state.generation, &artifact)?;
        Ok(())
    }
}
