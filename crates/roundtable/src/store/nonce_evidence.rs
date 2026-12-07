//! Original-owner adapter for negative nonce evidence. Every host effect is a
//! separate turn; marker failures remain values until the owed append finishes.
use super::*;
use crate::table::{
    nonce_marker::NonceMarker,
    nonce_windows::{self, Error},
};
use roundtable_core::runtime::nonce_evidence::{
    self as core, Action, Outcome, Request, Value,
};
use std::task::Poll;

pub(crate) struct Evidence {
    owner: Arc<Barriers>,
    read: protocol_read::Read<()>,
    lease: Option<Arc<crate::store::lease::Lease>>,
    core: core::Evidence,
    lane: Option<journal_worker::Reservation>,
    pending: Option<(Request, journal_worker::Pending)>,
    failed: Option<Error>,
    done: bool,
    retain_lane: bool,
    burn_context: Option<([u8; 32], [u8; 32])>,
}
impl Ledger {
    pub(crate) fn prepare_nonce_burn(
        &self,
        id: crate::motion::nonce_window::WindowId,
        scope: crate::motion::nonce_window::Scope,
        mask: u32,
        lane: journal_worker::Reservation,
    ) -> Result<Evidence, Error> {
        let read = self.protocol_read(|_| Ok(()))?;
        // Inherited authenticated checkpoint bits grant no exact private claim.
        let core =
            core::Evidence::burn(self.history_identity(), id, scope, mask, [0; 32], [0; 32])?;
        read.current(self)?;
        Ok(Evidence {
            owner: self.barriers.clone(),
            read,
            lease: Some(self.store.lease.clone()),
            core,
            lane: Some(lane),
            pending: None,
            failed: None,
            done: false,
            retain_lane: false,
            burn_context: None,
        })
    }
    /// Independently verified own-use evidence. Keep exact attribution and the
    /// original worker/revision across every allocation selected by the plan.
    pub(crate) fn prepare_verified_nonce_burn(
        &self,
        id: crate::motion::nonce_window::WindowId,
        scope: crate::motion::nonce_window::Scope,
        mask: u32,
        context: ([u8; 32], [u8; 32]),
        lane: journal_worker::Reservation,
    ) -> Result<Evidence, Error> {
        if context.0 == [0; 32] || context.1 == [0; 32] {
            return Err(Error::Invalid);
        }
        let mut evidence = self.prepare_nonce_burn(id, scope.clone(), mask, lane)?;
        evidence.core = core::Evidence::burn(
            self.history_identity(),
            id,
            scope,
            mask,
            context.0,
            context.1,
        )?;
        evidence.retain_lane = true;
        evidence.burn_context = Some(context);
        Ok(evidence)
    }
    /// Reconciliation for an immutable vector; retain the original lane and
    /// revision through every window and the subsequent binding handoff.
    pub(crate) fn prepare_nonce_reconciliation(
        &self,
        id: crate::motion::nonce_window::WindowId,
        scope: crate::motion::nonce_window::Scope,
        lane: journal_worker::Reservation,
    ) -> Result<Evidence, Error> {
        let read = self.protocol_read(|_| Ok(()))?;
        let core = core::Evidence::reconcile(self.history_identity(), id, scope, None)?;
        read.current(self)?;
        Ok(Evidence {
            owner: self.barriers.clone(),
            read,
            lease: Some(self.store.lease.clone()),
            core,
            lane: Some(lane),
            pending: None,
            failed: None,
            done: false,
            retain_lane: true,
            burn_context: None,
        })
    }
}
pub(super) fn journal(write: &core::Write) -> crate::store::proposal_journal::Record {
    use crate::store::proposal_journal::Record;
    match write.act {
        Some(act) => Record::FixedNonce {
            act,
            record: write.record.clone(),
        },
        None => Record::NonceWindow(write.record.clone()),
    }
}
impl Evidence {
    pub(crate) fn owns(&self, ledger: &Ledger) -> bool {
        Arc::ptr_eq(&self.owner, &ledger.barriers)
    }
    fn retained_current(&self, ledger: &Ledger) -> Result<(), Error> {
        if !self.owns(ledger) {
            return Err(LedgerError::ContextMismatch.into());
        }
        if !self.done || !self.retain_lane || self.failed.is_some() || self.lane.is_none() {
            return Err(Error::EvidenceState);
        }
        self.read.current(ledger)?;
        Ok(())
    }
    pub(crate) fn continue_verified_burn(
        &mut self,
        ledger: &Ledger,
        id: crate::motion::nonce_window::WindowId,
        scope: crate::motion::nonce_window::Scope,
        mask: u32,
    ) -> Result<(), Error> {
        self.retained_current(ledger)?;
        let (owner, transcript) = self.burn_context.ok_or(Error::EvidenceState)?;
        self.core = core::Evidence::burn(
            ledger.history_identity(),
            id,
            scope,
            mask,
            owner,
            transcript,
        )?;
        self.done = false;
        Ok(())
    }
    /// Completion of negative facts only. The receipt cannot authorize a claim,
    /// and cannot be used on another opening, even of the same history.
    pub(crate) fn finish_verified_burn(self, ledger: &Ledger) -> Result<BurnReceipt, Error> {
        self.retained_current(ledger)?;
        self.burn_context.ok_or(Error::EvidenceState)?;
        Ok(BurnReceipt {
            owner: self.owner.clone(),
        })
    }
    pub(crate) fn continue_reconciliation(
        &mut self,
        ledger: &Ledger,
        id: crate::motion::nonce_window::WindowId,
        scope: crate::motion::nonce_window::Scope,
    ) -> Result<(), Error> {
        self.retained_current(ledger)?;
        if self.burn_context.is_some() {
            return Err(Error::EvidenceState);
        }
        self.core = core::Evidence::reconcile(ledger.history_identity(), id, scope, None)?;
        self.done = false;
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn take_reconciliation_lane(
        &mut self,
        ledger: &Ledger,
    ) -> Result<journal_worker::Reservation, Error> {
        self.retained_current(ledger)?;
        self.lane.take().ok_or(Error::EvidenceState)
    }
    pub(crate) fn into_reconciliation(
        mut self,
        ledger: &Ledger,
    ) -> Result<(ProtocolRead<()>, journal_worker::Reservation), Error> {
        self.retained_current(ledger)?;
        if self.burn_context.is_some() {
            return Err(Error::EvidenceState);
        }
        let lane = self.lane.take().ok_or(Error::EvidenceState)?;
        Ok((self.read, lane))
    }
    pub(crate) fn ready(&mut self) -> bool {
        self.pending
            .as_mut()
            .is_none_or(|(_, pending)| pending.ready())
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
        marker: Option<&dyn NonceMarker>,
    ) -> Poll<Result<Outcome, Error>> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        }
        if let Some(error) = self.failed {
            return Poll::Ready(Err(error));
        }
        if self.done {
            return Poll::Ready(Err(Error::EvidenceState));
        }
        match self.step(ledger, marker) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(outcome)) => {
                self.done = true;
                if !self.retain_lane {
                    self.lease = None;
                    self.lane = None;
                }
                Poll::Ready(Ok(outcome))
            }
            Err(error) => {
                self.failed = Some(error);
                self.lease = None;
                self.lane = None;
                Poll::Ready(Err(error))
            }
        }
    }
    fn step(
        &mut self,
        ledger: &mut Ledger,
        marker: Option<&dyn NonceMarker>,
    ) -> Result<Poll<Outcome>, Error> {
        let (request, value) = if let Some((_, pending)) = &mut self.pending {
            let outcome = match pending.poll() {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(outcome) => outcome,
            };
            let (request, _) = self.pending.take().ok_or(Error::EvidenceState)?;
            let adopt = (|| {
                self.read.before_append_completion(ledger)?;
                let outcome = outcome?;
                self.lane = Some(outcome.lane);
                let receipt = outcome.receipt?;
                let Action::Append(write) = request.action() else {
                    return Err(LedgerError::ContextMismatch);
                };
                if !receipt.is_nonce_evidence(write) {
                    return Err(LedgerError::ContextMismatch);
                }
                ledger.complete_journal_append(receipt)?;
                self.read = ledger.protocol_read(|_| Ok(()))?;
                Ok(())
            })();
            if adopt.is_err() {
                ledger.require_reopen();
                return Err(LedgerError::ReopenRequired.into());
            }
            (request, Value::Done)
        } else {
            if let Err(error) = self.read.current(ledger) {
                ledger.require_reopen();
                return Err(error.into());
            }
            let request = self.core.request()?;
            if let Action::Append(write) = request.action() {
                let record = journal(write);
                ledger.reserve_journal_records(std::slice::from_ref(&record))?;
                let append = ledger
                    .prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?;
                let lane = self.lane.take().ok_or(Error::EvidenceState)?;
                self.pending = Some((request, lane.dispatch(append)));
                return Ok(Poll::Pending);
            }
            let value = nonce_windows::evidence_effect(ledger, marker, request.action())?;
            (request, value)
        };
        Ok(match self.core.apply(request.complete(value))? {
            Some(outcome) => Poll::Ready(outcome),
            None => Poll::Pending,
        })
    }
}
#[cfg(test)]
#[path = "nonce_evidence_tests.rs"]
mod tests;

/// Opening-local evidence that the retained burn completed. The owning Member
/// finishes every selected allocation before binding this to its object/plan.
pub(crate) struct BurnReceipt {
    owner: Arc<Barriers>,
}
impl BurnReceipt {
    pub(crate) fn owns(&self, ledger: &Ledger) -> bool {
        Arc::ptr_eq(&self.owner, &ledger.barriers)
    }
}
