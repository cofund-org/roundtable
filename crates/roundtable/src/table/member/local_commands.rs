use super::{Member, SpendError};
impl Member {
    /// Read the Tally approval boundary for an exact incoming review. F1 local
    /// consent precedes all private signing. Only a new exclusive opening can
    /// prove a pre-F1 interruption; a missing signature alone proves neither result.
    pub fn interrupted_tally_consent(
        &self,
        wallet: &impl super::WalletView,
        txid: &bitcoin::Txid,
        token: [u8; 32],
        reopened: bool,
    ) -> Result<Option<bool>, SpendError> {
        let Some(tally) = self.tally.as_ref() else {
            return Ok(None);
        };
        self.ensure_usable()?;
        let review = self.review_motion(wallet, txid)?;
        if self.review_authority_id(&review) != token {
            return Ok(None);
        }
        if self.approval_saved_for_review(&review)? {
            return Ok(Some(true));
        }
        if !reopened
            || self.ledger.repaired_torn_tail_on_open()
            || self.ledger.exact_authorization(txid)?.is_some()
            || !self.proposal_decline_eligible(txid)?
            || self.ledger.fixed_has_consumption(txid)?
            || self.ledger.fixed_payment(txid)?.is_some_and(|p| {
                p.proposer_host.is_some() || p.private_work_retired || p.completion.is_some()
            })
            || self
                .ledger
                .tally_checkpoint_hold(tally.policy.roster[self.identity.my_slot as usize].0)?
            || self
                .runtime
                .tally_authority()
                .is_none_or(|a| !a.is_current())
        {
            return Ok(None);
        }
        // Require an authenticated peer manifest for this seat. A private
        // draft, a changed review or another installation cannot clear a command.
        let sessions = self.fixed_held_sessions(wallet, txid)?;
        if !sessions.iter().any(|s| {
            s.manifest()
                .groups
                .iter()
                .any(|g| g.mask & (1 << self.identity.my_slot) != 0)
        }) {
            return Ok(None);
        }
        let Some(marker) = crate::table::nonce_marker::installed() else {
            return Ok(None);
        };
        Ok(
            (crate::table::nonce_windows::history_matches_marker(&self.ledger, marker.as_ref())
                == Ok(true))
            .then_some(false),
        )
    }

    /// Read the saved local refusal for one exact caller operation, without
    /// repeating the decision or publishing its carrier.
    pub fn retained_decline_operation(
        &self,
        txid: &bitcoin::Txid,
        id: &[u8; 32],
    ) -> Result<bool, SpendError> {
        Ok(self.ledger.retained_decline_operation(txid, id)?)
    }

    /// Read a saved resume for the exact operation and review. Delivery remains
    /// an independently retained driver obligation.
    pub fn retained_resume_operation(
        &self,
        txid: &bitcoin::Txid,
        id: &[u8; 32],
        review: &[u8; 32],
    ) -> Result<bool, SpendError> {
        Ok(self.ledger.retained_resume_operation(txid, id, review)?)
    }

    /// Whether the saved resume decision completes this command's local work.
    /// Fixed-session delivery is a separately retained driver obligation.
    pub fn retained_resume_completion(
        &self,
        txid: &bitcoin::Txid,
        id: &[u8; 32],
        review: &[u8; 32],
    ) -> Result<bool, SpendError> {
        if self.musig2_policy().is_some() && !self.fixed_protocol_payment(txid)? {
            return Ok(false);
        }
        self.retained_resume_operation(txid, id, review)
    }
}
