//! A narrowly admitted turn for an existing signing continuation. Scheduling
//! hints never create authority or replace the original reservation deadline.
use super::*;
use crate::elapsed::Deadline as NativeDeadline;

impl Member {
    /// Resume at most one existing signing phase. This never selects another
    /// payment/proposer, opens an inbox cut, reconnects, refills nonces or acquires
    /// chain evidence. The existing exchange still validates/polls its original
    /// routes; any invoked storage effect remains owned by this Member.
    ///
    /// `deadline` bounds new work, not owed completion. Neither this turn nor its
    /// hint renews the candidate's original chain sample or exchange authority.
    /// `true` means the original turn was handled, not that an effect or
    /// signature completed; inspect the normal storage/result state afterward.
    pub fn continue_tally_signing_until(
        &mut self,
        wallet: &impl super::super::WalletView,
        now: u64,
        deadline: NativeDeadline,
    ) -> Result<bool, SpendError> {
        if !self.poll_tally_storage_completion()?
            || deadline.remaining().is_err()
            || !self.tally_signing_continuation_ready()
        {
            return Ok(false);
        }
        self.ensure_usable()?;
        self.ensure_payment_configuration()?;
        let Some(original @ (txid, proposer, id)) = self.tally_signing_continuation() else {
            return Ok(false);
        };
        if self.tally_private_target()? != Some((txid, proposer)) {
            return Ok(false);
        }
        self.maintain_proposals(now)?;
        // Maintenance can close the original. Never fall through to the fair
        // pending-payment selector or reconstruct a replacement operation.
        if deadline.remaining().is_err()
            || self.tally_signing_continuation() != Some(original)
            || self.tally_private_target()? != Some((txid, proposer))
        {
            return Ok(false);
        }
        self.fixed_work_after = Some(txid);
        self.fixed_session_turn.insert(txid, proposer);
        // The ordinary path uses this same current wallet/manifest/authorization/
        // review gate. No signing capability is obtained from the hint.
        match self.fixed_continue_approval(wallet, txid, proposer, now, Some((id, deadline))) {
            Ok(false) => return Ok(false),
            Ok(true) if self.storage_pending() => {}
            Ok(true) => self.ledger.fixed_payment_fault(&txid, false)?,
            Err(
                e @ (SpendError::SigningUnnecessary
                | SpendError::SigningRouteBlocked
                | SpendError::StaleChain
                | SpendError::Signing),
            ) => return Err(e),
            Err(e) if e.payment_scoped() => self.ledger.fixed_payment_fault(&txid, true)?,
            Err(e) => return Err(e),
        }
        Ok(true)
    }
}
