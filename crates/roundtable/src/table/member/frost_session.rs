//! FROST wallet review and status for proposer-fixed signing sessions.
use super::{KeyPathPolicy, Member, OperatingPolicy, ReviewedPayment, SpendError};
use crate::{
    motion::{
        frost, HeldKeyPath,
        frost_scope as protocol,
    },
    store::proposals::MotionIndexUpdate,
    table::seams::WalletView,
};
use bitcoin::{Psbt, Txid};

/// Facts projected from protected local execution and authenticated public cells.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct FrostStatus {
    /// Concrete execution state or current dependency wait.
    pub state: String,
    /// This installation retained local approval of the payment.
    pub approved: bool,
    /// A fixed signing plan has been durably retained.
    pub prepared: bool,
    /// The complete local fixed-session approval bundle is durably saved.
    pub signature_saved: bool,
    /// Share publication is present in the durable outbox.
    pub signature_queued: bool,
    /// At least one relay acknowledged the original share bundle.
    pub signature_accepted: bool,
    /// Distinct authenticated selected commitment bundles.
    pub commitments_received: u16,
    /// Distinct authenticated selected share bundles.
    pub signatures_received: u16,
}
impl Member {
    pub(super) fn index_frost_proposal(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
        display: Option<(Vec<u8>, u64, String)>,
    ) -> Result<(), SpendError> {
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let held = self.frost_hold(wallet, &stored.psbt, txid)?;
        let status = self.frost_status(txid)?;
        let (summary, amount_sat, recipient) =
            display.map_or((None, None, None), |(b, a, r)| (Some(b), Some(a), Some(r)));
        self.ledger.update_motion_index(&MotionIndexUpdate {
            txid: *txid,
            inputs: held.evidence.iter().map(|e| e.outpoint()).collect(),
            amount_sat,
            recipient,
            signatures: if held.complete() {
                self.identity.threshold as u32
            } else {
                status.signatures_received as u32
            },
            threshold: self.identity.threshold as u32,
            own_cells: status.signature_saved,
            own_complete: status.signature_saved,
            quorum_complete: held.complete(),
            details_available: summary.is_some(),
            summary,
            recovered_authorization: None,
        })?;
        Ok(())
    }
    /// The certified threshold policy exists only after protected final formation.
    pub fn frost_policy(
        &self,
    ) -> Option<&roundtable_core::spend_verification::script::frost::RangedFrost> {
        match self.visible_operating_policy()? {
            OperatingPolicy::KeyPath(KeyPathPolicy::Frost(p)) => Some(p),
            _ => None,
        }
    }
    pub(super) fn frost_hold(
        &self,
        wallet: &impl WalletView,
        bytes: &[u8],
        txid: &Txid,
    ) -> Result<HeldKeyPath, SpendError> {
        let policy = self.frost_policy().ok_or(SpendError::NotFormed)?;
        super::fixed_session::measure_public_work("frost-hold", || {
            frost::hold(policy, wallet, bytes, txid)
        })
        .map_err(super::spending::map_merge)
    }
    fn frost_scope_checked(&self) -> Result<&protocol::Scope, SpendError> {
        self.frost_policy().ok_or(SpendError::NotFormed)?;
        self.frost_scope.as_ref().ok_or(SpendError::NotFormed)
    }
    pub(super) fn review_frost_motion(
        &self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<ReviewedPayment, SpendError> {
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let held = self.frost_hold(wallet, &stored.psbt, txid)?;
        // Publish, request and approval all start from this review, so a stored
        // proposal outside the agreed envelope can never reach signing.
        self.check_key_path_operation(&held)?;
        let lifecycle = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        let inputs = held
            .evidence
            .iter()
            .map(|e| e.outpoint())
            .collect::<Vec<_>>();
        let (overlap_fingerprint, overlap_count) =
            self.proposal_overlap_fingerprint(txid, &inputs)?;
        let profile = self.fixed_profile(self.identity.my_slot, held.evidence.len())?;
        let policy = self.frost_policy().ok_or(SpendError::NotFormed)?;
        let payment_commitment =
            super::fixed_session::measure_public_work("frost-review-context", || {
                crate::motion::signing_context::Context::for_policy(
                    profile,
                    self.identity.network,
                    crate::motion::key_path::KeyPathPolicy::Frost(policy.clone()),
                    &held,
                )
            })
            .map_err(|_| SpendError::InvalidPayment)?
            .payment_review();
        Ok(ReviewedPayment {
            payment_commitment: Some(payment_commitment),
            wallet_id: self.identity.wallet_id,
            configuration: self.ledger.current_configuration_id()?,
            draft: self.frost_scope_checked()?.policy,
            header: stored.header,
            baseline_commitment: crate::motion::key_path::baseline_commitment(
                &held.psbt.unsigned_tx,
                &held.evidence,
            ),
            payment: held.payment,
            inputs,
            incarnation: lifecycle.incarnation,
            terms_id: lifecycle.origin.map(|o| o.terms_id),
            lifecycle_generation: lifecycle.generation,
            pause_generation: lifecycle.dispatch_pause_generation,
            overlap_fingerprint,
            overlap_count,
        })
    }
    pub(super) fn review_frost_payment(
        &mut self,
        wallet: &impl WalletView,
        bytes: &[u8],
        memo: &str,
        now: u64,
    ) -> Result<ReviewedPayment, SpendError> {
        self.ensure_usable()?;
        if memo.len() > crate::envelope::payload::MAX_MEMO_BYTES {
            return Err(SpendError::TooLarge);
        }
        let txid = Psbt::deserialize(bytes)
            .map_err(|_| SpendError::InvalidPayment)?
            .unsigned_tx
            .compute_txid();
        let held = self.frost_hold(wallet, bytes, &txid)?;
        self.check_key_path_operation(&held)?;
        if held.complete() {
            return Err(SpendError::InvalidPayment);
        }
        let header = crate::motion::header::Header {
            txid,
            memo: memo.into(),
            proposer_slot: self.identity.my_slot,
            replaces: None,
        };
        if self.ledger.motion(&txid)?.is_none() {
            if self
                .ledger
                .pending_local_motions_at(self.identity.my_slot)?
                >= 32
            {
                return Err(SpendError::ProposalLimit);
            }
            let origin = self.original_terms_for_preparation(&header, now)?;
            self.ledger
                .prepare_motion_with_origin(&header, &held.psbt_bytes(), &origin)?;
        } else if self.ledger.current_configuration_id()?.is_none()
            && self
                .ledger
                .motion(&txid)?
                .is_some_and(|s| s.header != header)
        {
            return Err(SpendError::ReviewChanged);
        }
        self.review_frost_motion(wallet, &txid)
    }
    /// Progress derived from fixed signing evidence and protected local consent.
    pub fn frost_status(&self, txid: &Txid) -> Result<FrostStatus, SpendError> {
        let view = self.fixed_view(txid)?;
        Ok(FrostStatus {
            state: view.state.into(),
            approved: view.approved,
            prepared: view.prepared,
            signature_saved: view.signature_saved,
            signature_queued: view.signature_queued,
            signature_accepted: view.signature_accepted,
            commitments_received: view.nonce_seats as u16,
            signatures_received: view.signatures as u16,
        })
    }
}

#[cfg(test)]
#[path = "frost_session_tests.rs"]
mod tests;
