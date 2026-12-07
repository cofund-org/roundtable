//! Exact public proposal work retained on its original Member.
use super::super::spending::ReviewedPayment;
use super::*;
use crate::{
    motion::signing_context::PreparedProposal,
    store::{latch::LatchState, proposals::ExactAuthorization},
};
use crate::elapsed::Deadline as NativeDeadline;
use std::sync::Arc;

pub(super) struct Proposer {
    _owner: Arc<()>,
    pub(super) review: Option<ReviewedPayment>,
}
impl Member {
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_proposer_action(
        &self,
    ) -> Option<roundtable_core::runtime::approval_preparation::Action> {
        match self.tally.as_ref()?.completion.as_ref()? {
            signing::Completion::Proposer(job) => job.pending_action(),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_proposer_lane(
        &mut self,
        lane: crate::store::orderings::journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_proposer_lane = Some(Box::new(lane));
    }
    pub(in crate::table::member) fn tally_prepare_proposer(
        &mut self,
        plan: &PreparedProposal,
        review: Option<&ReviewedPayment>,
    ) -> Result<(), SpendError> {
        let txid = plan.txid().map_err(|_| SpendError::InvalidPayment)?;
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        if state.completion.is_some()
            || state.proposer.is_some()
            || state
                .approval
                .as_ref()
                .is_some_and(|a| a.target().is_some())
        {
            return Err(LedgerError::Pending.into());
        }
        #[cfg(test)]
        let reserved = state.next_proposer_lane.take().map(|lane| *lane);
        #[cfg(not(test))]
        let reserved = None;
        let Some(lane) = checkpoint_lane(reserved)? else {
            return Err(LedgerError::Pending.into());
        };
        let authorization = if self.ledger.exact_authorization(&txid)?.is_none() {
            let review = review.ok_or(SpendError::Signing)?;
            if review.txid() != txid {
                return Err(SpendError::ReviewChanged);
            }
            Some(ExactAuthorization {
                txid,
                outpoints: review.inputs.clone(),
                baseline_commitment: review.baseline_commitment,
                review_commitment: plan.review().map_err(|_| SpendError::InvalidPayment)?,
                terms_id: review.terms_id,
                incarnation: review.incarnation,
                recovered: false,
                state: LatchState::Signing,
            })
        } else {
            None
        };
        let owner = Arc::new(());
        let job = self
            .ledger
            .prepare_proposer(
                plan,
                authorization,
                lane,
                nonce_marker::installed(),
                Arc::downgrade(&owner),
            )
            .map_err(super::approval::error)?;
        state.proposer = Some(Box::new(Proposer {
            _owner: owner,
            review: review.cloned(),
        }));
        state.completion = Some(signing::Completion::Proposer(Box::new(job)));
        Ok(())
    }
}

impl Member {
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_output_lane(
        &mut self,
        lane: crate::store::orderings::journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_proposer_output_lane = Some(Box::new(lane));
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_output_phase(&self) -> Option<&'static str> {
        match self.tally.as_ref()?.completion.as_ref()? {
            signing::Completion::ProposerOutput(_, job) => Some(job.phase()),
            _ => None,
        }
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_output_bytes(&self) -> Vec<u8> {
        match self.tally.as_ref().unwrap().completion.as_ref().unwrap() {
            signing::Completion::ProposerOutput(_, job) => job.bytes(),
            _ => panic!("expected public output duty"),
        }
    }
    pub(in crate::table::member) fn tally_prepare_proposer_output(
        &mut self,
        context: &crate::motion::signing_context::Context,
        plan: &PreparedProposal,
    ) -> Result<(), SpendError> {
        use crate::{
            motion::{nonce_window::Scheme, signing_context::Secret},
            table::fixed_signing::Error,
        };
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        if state.completion.is_some() {
            return Err(LedgerError::Pending.into());
        }
        #[cfg(test)]
        let reserved = state.next_proposer_output_lane.take().map(|lane| *lane);
        #[cfg(not(test))]
        let reserved = None;
        let Some(lane) = checkpoint_lane(reserved)? else {
            return Ok(());
        };
        let marker = nonce_marker::installed();
        let read = self.ledger.proposer_output_read()?;
        let scheme = self.fixed_scheme()?;
        let account = &self.account;
        let share = &self.frost_share;
        let runtime = &mut self.runtime;
        let txid = plan.txid().map_err(|_| SpendError::InvalidPayment)?;
        let output = crate::table::fixed_proposing::output(
            &self.ledger,
            context,
            plan,
            marker.as_deref(),
            |permit| {
                // Neither a referenced result nor a valid staged candidate
                // enters this closure or needs access to spending custody.
                let secret = match scheme {
                    Scheme::Musig2 => Secret::Musig2(account.wallet_signer()),
                    Scheme::Frost => {
                        {
                            Secret::Frost(share.as_deref().ok_or(Error::Crypto)?)
                        }
                    }
                };
                context
                    .sign_proposal(permit, secret, runtime)
                    .map_err(|_| Error::Crypto)
            },
        );
        let (plan, signed) = self.fixed_proposer_outcome(&txid, output)?;
        let public =
            crate::store::orderings::ProposerPublicOutput::new(&self.ledger, plan, signed, marker);
        // Infallible ownership transfer after computation: all subsequent I/O
        // errors retain the exact public result for same-history recovery.
        let job =
            crate::store::orderings::ProposerOutputFlight::new(&self.ledger, read, public, lane);
        self.tally.as_mut().ok_or(SpendError::NotFormed)?.completion =
            Some(signing::Completion::ProposerOutput(txid, Box::new(job)));
        Ok(())
    }
}

impl Member {
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_publication_lane(
        &mut self,
        lane: crate::store::orderings::journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_proposer_publication_lane = Some(Box::new(lane));
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_publication_retained(&self) -> bool {
        self.tally.as_ref().unwrap().public_proposer_owner.is_some()
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_publication_action(
        &self,
    ) -> Option<roundtable_core::runtime::proposer_publication::Action> {
        match self.tally.as_ref()?.completion.as_ref()? {
            signing::Completion::ProposerPublication(_, job) => job.action(),
            _ => None,
        }
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_publication_bytes(&self) -> Vec<u8> {
        match self.tally.as_ref().unwrap().completion.as_ref().unwrap() {
            signing::Completion::ProposerPublication(_, job) => job.bytes(),
            _ => panic!("expected publication"),
        }
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_revoke_publication_before_dispatch(&mut self) {
        match self.tally.as_mut().unwrap().completion.as_mut().unwrap() {
            signing::Completion::ProposerPublication(_, job) => job.revoke_before_dispatch(),
            _ => panic!("expected publication"),
        }
    }
    pub(in crate::table::member) fn tally_prepare_proposer_publication(
        &mut self,
        signed: &crate::motion::signing_context::Checked,
        id: [u8; 32],
        now: u64,
    ) -> Result<bool, SpendError> {
        let proposer = self.ledger.fixed_proposer(id)?;
        if proposer.released.is_some() {
            return Ok(false);
        }
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        if state.completion.is_some() {
            return Err(LedgerError::Pending.into());
        }
        #[cfg(test)]
        let reserved = state
            .next_proposer_publication_lane
            .take()
            .map(|lane| *lane);
        #[cfg(not(test))]
        let reserved = None;
        let Some(lane) = checkpoint_lane(reserved)? else {
            return Ok(true);
        };
        let authority = self
            .runtime
            .tally_authority()
            .filter(|a| a.is_current())
            .ok_or(SpendError::Signing)?;
        let publication = crate::table::fixed_proposing::publication(
            &self.ledger,
            signed,
            id,
            &self.stream,
            &self.seal,
            now,
            &mut self.runtime,
        )
        .map_err(super::approval::error)?;
        let owner = Arc::new(());
        let job = self
            .ledger
            .prepare_proposer_publication(publication, lane, Arc::downgrade(&owner), authority)
            .map_err(super::approval::error)?;
        state.public_proposer_owner = Some(owner);
        state.completion = Some(signing::Completion::ProposerPublication(
            Txid::from_byte_array(proposer.txid),
            Box::new(job),
        ));
        Ok(true)
    }
}

impl Member {
    pub(in crate::table::member) fn tally_prepare_proposer_queue(
        &mut self,
        signed: &crate::motion::signing_context::Checked,
        id: [u8; 32],
        now: u64,
    ) -> Result<bool, SpendError> {
        if self
            .tally
            .as_ref()
            .ok_or(SpendError::NotFormed)?
            .completion
            .is_some()
        {
            return Err(LedgerError::Pending.into());
        }
        let expires = NativeDeadline::after(std::time::Duration::from_secs(5))
            .unwrap_or_else(|_| NativeDeadline::expired());
        let writer = self
            .runtime
            .tally_authority()
            .filter(|a| a.is_current())
            .ok_or(SpendError::Signing)?;
        let Some(input) = crate::table::fixed_proposing::next_queue_input(
            &self.ledger,
            signed,
            id,
            &self.stream,
            &self.seal,
            &self.publisher,
            &self.relay_list_hash,
            now,
            &mut self.runtime,
        )
        .map_err(super::approval::error)?
        else {
            return Ok(false);
        };
        self.tally.as_mut().unwrap().completion = Some(signing::Completion::ProposerQueue(
            Box::new(crate::store::orderings::proposer_queue_job::Job::new(
                &self.ledger,
                input,
                expires,
                writer,
            )),
        ));
        Ok(true)
    }
    /// Original queued fragment deadline; this method performs no storage I/O.
    pub fn tally_proposer_queue_deadline(&self) -> Option<NativeDeadline> {
        match self.tally.as_ref()?.completion.as_ref()? {
            signing::Completion::ProposerQueue(job) => job.deadline(),
            _ => None,
        }
    }
    /// Retain result accounting before dispatch on the original native owner.
    pub fn retain_tally_proposer_queue_execution(
        &mut self,
        execution: &crate::store::TallyIntakeExecution,
    ) -> Result<(), LedgerError> {
        if self
            .runtime_scope()
            .map_err(|_| LedgerError::ContextMismatch)?
            != execution.operation().scope()
        {
            return Err(LedgerError::ContextMismatch);
        }
        match self.tally.as_mut().and_then(|s| s.completion.as_mut()) {
            Some(signing::Completion::ProposerQueue(job)) => job.retain(execution),
            _ => Err(LedgerError::ContextMismatch),
        }
    }
    /// Invoke only on the worker holding this same original Member and admission.
    pub fn run_tally_proposer_queue(
        &mut self,
        execution: crate::store::TallyIntakeExecution,
        admission: &dyn crate::store::TallyStorageAdmission,
    ) {
        if let Some(signing::Completion::ProposerQueue(job)) =
            self.tally.as_mut().and_then(|s| s.completion.as_mut())
        {
            job.run(&mut self.ledger, execution, admission);
        }
    }
    /// Refuse raw work only. An invoked worker exclusively owns this Member.
    pub fn refuse_tally_proposer_queue(&mut self, error: LedgerError) {
        if let Some(signing::Completion::ProposerQueue(job)) =
            self.tally.as_mut().and_then(|s| s.completion.as_mut())
        {
            job.refuse(error);
        }
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_queue_event(&self) -> ([u8; 32], Vec<u8>) {
        let (id, body) = match self.tally.as_ref().unwrap().completion.as_ref().unwrap() {
            signing::Completion::ProposerQueue(job) => job.event(),
            signing::Completion::HeldQueue(r) => r.event(),
            _ => panic!("expected queue"),
        };
        (id, body.to_vec())
    }
}
