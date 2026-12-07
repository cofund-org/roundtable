//! Public full-vector repair from the inbox. Authentication and admission stay
//! on the original Member; only exact public files and records reach its worker.
use super::*;
use crate::{
    motion::signing_context::Checked,
    store::orderings::{fixed_inbox::Object, journal_worker, ApprovalRecovery, Ledger},
};
use std::task::Poll;

pub(super) struct Work {
    flight: ApprovalRecovery,
    object: Option<Object>,
}
impl Work {
    pub(super) fn ready(&mut self) -> bool {
        self.flight.ready()
    }
    pub(super) fn poll(&mut self, ledger: &mut Ledger) -> Poll<Result<Object, LedgerError>> {
        match self.flight.poll(ledger) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok((_act, _lane))) => {
                Poll::Ready(self.object.take().ok_or(LedgerError::ContextMismatch))
            }
        }
    }
}
impl Member {
    pub(in crate::table::member) fn tally_repair_own_approval(
        &mut self,
        checked: &Checked,
        object: &Object,
        verified: &crate::motion::signing_context::VerifiedApproval,
    ) -> Result<bool, SpendError> {
        if object.author != self.identity.my_slot || object.kind != 1 {
            return Err(SpendError::InvalidPayment);
        }
        let state = self.tally.as_mut().ok_or(SpendError::Signing)?;
        if state.completion.is_some() {
            return Ok(false);
        }
        if state
            .approval_recovery_resume
            .as_deref()
            .is_some_and(|held| held != object)
        {
            return Ok(false);
        }
        let original = object.originals.first().ok_or(SpendError::InvalidPayment)?;
        let recovery = crate::table::fixed_signing::authenticate_verified_approval(
            checked,
            object.author,
            &self.stream,
            original,
            verified,
        )
        .map_err(super::approval::error)?;
        if recovery.body() != object.body {
            return Err(SpendError::InvalidPayment);
        }
        if self.ledger.approval_recovery_complete(checked, &recovery)? {
            state.approval_recovery_resume = None;
            return Ok(true);
        }
        #[cfg(test)]
        let reserved = state.next_approval_recovery_lane.take().map(|lane| *lane);
        #[cfg(not(test))]
        let reserved: Option<journal_worker::Reservation> = None;
        let lane = match reserved.map_or_else(journal_worker::Reservation::new, Ok) {
            Ok(lane) => lane,
            Err(LedgerError::Capacity) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let flight = self
            .ledger
            .prepare_approval_recovery(checked, &recovery, lane)?;
        state.completion = Some(signing::Completion::RepairInbox(Box::new(Work {
            flight,
            object: Some(object.clone()),
        })));
        Ok(false)
    }
    pub(in crate::table::member) fn tally_take_approval_recovery_resume(
        &mut self,
    ) -> Option<Box<Object>> {
        self.tally.as_mut()?.approval_recovery_resume.take()
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_approval_recovery_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_approval_recovery_lane = Some(Box::new(lane));
    }
}
