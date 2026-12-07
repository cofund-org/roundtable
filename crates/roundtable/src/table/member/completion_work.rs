//! A cryptographically complete input vector may be adopted only from the
//! current checked manifest, wallet facts, policy and authenticated sources.
use super::*;
use crate::motion::signing_context::{Aggregation, VerifiedApproval, VerifiedCompletion};
use crate::store::orderings::fixed_inbox::Object;
use crate::table::fixed_proposing::PublicPolicy;

#[derive(Default, Eq, PartialEq)]
pub(super) struct Sources {
    pub(super) released: Option<([u8; 32], u64)>,
    pub(super) inbox: Vec<Object>,
}

pub(in crate::table::member) struct PendingCompletion {
    txid: Txid,
    checked: Arc<Checked>,
    policy: PublicPolicy,
    sources: Sources,
    state: CompletionState,
}

enum CompletionState {
    Checking(Aggregation<Arc<Checked>>),
    Finished(Option<VerifiedCompletion>),
}

impl PendingCompletion {
    pub(super) fn checking(&self) -> bool {
        matches!(self.state, CompletionState::Checking(_))
    }

    fn step(&mut self) -> Result<(), SpendError> {
        if let CompletionState::Checking(work) = &mut self.state {
            let next = measure_public_work("aggregate-input", || work.step_completion())
                .map_err(|_| SpendError::InvalidPayment)?;
            if let Poll::Ready(result) = next {
                self.state = CompletionState::Finished(result);
            }
        }
        Ok(())
    }
}

impl Member {
    pub(super) fn progress_quorum(
        &mut self,
        wallet: &impl super::super::WalletView,
        current: &Checked,
        approvals: &[VerifiedApproval],
        sources: Sources,
    ) -> Result<Poll<Option<VerifiedCompletion>>, SpendError> {
        let policy = PublicPolicy::load(&self.ledger, current.manifest())
            .map_err(|_| SpendError::InvalidPayment)?;
        let txid = current
            .manifest()
            .proposal
            .txid()
            .map_err(|_| SpendError::InvalidPayment)?;
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        if let Some(owner) = &state.aggregation {
            if owner.txid != txid || owner.checked.id() != current.id() || owner.checking() {
                return Ok(Poll::Pending);
            }
            let owner = state
                .aggregation
                .take()
                .ok_or(LedgerError::ContextMismatch)?;
            if owner.sources == sources
                && owner.policy == policy
                && owner.checked.same_public_context(current)
            {
                let CompletionState::Finished(completion) = owner.state else {
                    return Err(LedgerError::ContextMismatch.into());
                };
                return Ok(Poll::Ready(completion));
            }
            // The new protected sources may still form a quorum. Start from
            // input zero using only proofs obtained by this ordinary reduction.
        }
        if self.fixed_inbox_check.is_some() || state.inbox_resume_pending() {
            return Ok(Poll::Pending);
        }
        let checked = self
            .fixed_held_sessions(wallet, &txid)?
            .into_iter()
            .find(|candidate| candidate.same_public_context(current))
            .ok_or(SpendError::ReviewChanged)?;
        let work = Aggregation::new(Arc::clone(&checked), approvals)
            .map_err(|_| SpendError::InvalidPayment)?;
        let mut owner = Box::new(PendingCompletion {
            txid,
            checked,
            policy,
            sources,
            state: CompletionState::Checking(work),
        });
        owner.step()?;
        self.tally
            .as_mut()
            .ok_or(SpendError::NotFormed)?
            .aggregation = Some(owner);
        Ok(Poll::Pending)
    }

    pub(super) fn progress_completion_work(
        &mut self,
        wallet: &impl super::super::WalletView,
        now: u64,
        public_only: bool,
    ) -> Result<bool, SpendError> {
        self.ensure_usable()?;
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        let owner = state
            .aggregation
            .as_mut()
            .ok_or(LedgerError::ContextMismatch)?;
        if owner.checking() {
            if let Err(e) = owner.step() {
                state.aggregation = None;
                return Err(e);
            }
            return Ok(false);
        }
        if public_only {
            return Ok(false);
        }
        let (txid, id) = (owner.txid, owner.checked.id());
        let result = (|| {
            let current = self
                .fixed_held_sessions(wallet, &txid)?
                .into_iter()
                .find(|candidate| candidate.id() == id)
                .ok_or(SpendError::NoSuchMotion)?;
            self.fixed_complete_session(wallet, &current, now)
        })();
        match result {
            Ok(progress) if progress.pending => Ok(false),
            other => {
                self.tally
                    .as_mut()
                    .ok_or(SpendError::NotFormed)?
                    .aggregation = None;
                match other {
                    Ok(_) => Ok(true),
                    Err(e) if e.payment_scoped() => Ok(true),
                    Err(e) => Err(e),
                }
            }
        }
    }
}
