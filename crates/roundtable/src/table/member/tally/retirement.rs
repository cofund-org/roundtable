//! Completion-only ownership after the application closes a member.
use super::{Member, SpendError, TallyPublicCompletion};
mod pool;
pub use pool::{TallyOwnedMember, TallySessionPermit, TallySessionRefusal, TallySessionRegistry};

/// Disposition of the original member's invoked journal write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TallyRetirementStatus {
    /// The original store and receipt must remain owned; reopening is premature.
    Pending,
    /// The write completed and the original store lease has been released.
    Released,
    /// Completion failed. Explicit durable reopen is required; any computed
    /// public result is still retained for exact-history reconciliation.
    ReopenRequired,
}

/// Move-only completion duty. It exposes no signing, transport or private
/// continuation. Hosts reserve retention capacity before constructing a member
/// and keep this handle until the write and any public recovery are complete.
#[must_use = "retain through completion and same-history public reconciliation"]
pub struct TallyRetirement {
    member: Option<Member>,
    public: Option<TallyPublicCompletion>,
    status: TallyRetirementStatus,
    receive_failed: bool,
}

impl Member {
    /// End all live Tally authority and transfer an invoked storage duty out of
    /// the application session. This never waits for a worker or computes a
    /// scalar. A member with no outstanding duty is dropped immediately.
    pub fn retire_tally_completion(mut self) -> Option<TallyRetirement> {
        self.set_transport_authority(crate::socket::hub::Authority::default());
        // Also cover runtimes without a replaceable transport authority.
        let state = self.tally.as_mut()?;
        state.disconnect();
        // No worker can still hold &mut Member after this move. Discard raw
        // uninvoked work, but keep completed/uncertain outcomes independently.
        self.refuse_tally_receive(crate::store::LedgerError::StaleProposal);
        self.refuse_tally_peer_storage(crate::store::LedgerError::StaleProposal);
        self.refuse_tally_proposer_queue(crate::store::LedgerError::StaleProposal);
        if self.receive_job.is_none()
            && self.receive_receipts.is_none()
            && self.tally.as_ref().is_none_or(|s| s.completion.is_none())
        {
            return None;
        }
        Some(TallyRetirement {
            member: Some(self),
            public: None,
            status: TallyRetirementStatus::Pending,
            receive_failed: false,
        })
    }
}

impl TallyRetirement {
    /// Poll only the original receipt. Native adoption may do projection I/O;
    /// this does not wait for an unfinished append or acquire new authority.
    /// Terminal status is sticky and the old store is dropped before returning.
    pub fn poll(&mut self) -> TallyRetirementStatus {
        let Some(member) = self.member.as_mut() else {
            return self.status;
        };
        self.receive_failed |= member
            .take_tally_receive_result()
            .is_some_and(|result| result.is_err());
        self.status = match member.poll_tally_storage_completion() {
            Ok(false) => return TallyRetirementStatus::Pending,
            Ok(true) if !self.receive_failed && member.receive_receipts.is_none() => {
                TallyRetirementStatus::Released
            }
            Ok(true) => TallyRetirementStatus::ReopenRequired,
            Err(_) => TallyRetirementStatus::ReopenRequired,
        };
        self.public = member.take_tally_public_completion();
        self.member = None;
        self.status
    }

    /// Whether discarding this finished handle would lose public output.
    pub fn has_public_result(&self) -> bool {
        self.public.is_some()
    }

    /// Recover only against the immutable original history, plan and component.
    /// Failure leaves the handle intact. Repetition recognizes identical saved
    /// bytes. The caller may discard this handle only after success.
    pub fn reconcile(&self, member: &mut Member) -> Result<(), SpendError> {
        if self.member.is_some() {
            return Err(crate::store::LedgerError::Pending.into());
        }
        if let Some(public) = &self.public {
            public.reconcile(member)?;
        }
        Ok(())
    }
}
