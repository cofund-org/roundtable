//! Original-opening adapter for the shared, one-shot allocation sequence.
//! One marker/preflight operation or journal receipt is handled per owner turn.
use super::*;
use crate::table::{
    nonce_marker::NonceMarker,
    nonce_windows::{self, Error},
};
use roundtable_core::runtime::nonce_allocation::{
    self as core, Action, Request, Value,
};
use std::task::Poll;

pub(crate) struct Allocation {
    owner: Arc<Barriers>,
    read: protocol_read::Read<()>,
    lease: Option<Arc<crate::store::lease::Lease>>,
    core: core::Allocation,
    lane: Option<journal_worker::Reservation>,
    pending: Option<(Request, journal_worker::Pending)>,
    failed: Option<Error>,
    done: bool,
}
impl Ledger {
    pub(crate) fn prepare_nonce_allocation(
        &self,
        scope: crate::motion::nonce_window::Scope,
        salt: [u8; 32],
        count: u8,
        lane: journal_worker::Reservation,
    ) -> Result<Allocation, Error> {
        let read = self.protocol_read(|_| Ok(()))?;
        let core = core::Allocation::new(
            self.history_identity(),
            &self.nonce_windows()?,
            scope,
            salt,
            count,
        )?;
        read.current(self)?;
        Ok(Allocation {
            owner: self.barriers.clone(),
            read,
            lease: Some(self.store.lease.clone()),
            core,
            lane: Some(lane),
            pending: None,
            failed: None,
            done: false,
        })
    }
}
impl Allocation {
    pub(crate) fn ready(&mut self) -> bool {
        self.pending
            .as_mut()
            .is_none_or(|(_, pending)| pending.ready())
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
        marker: &dyn NonceMarker,
    ) -> Poll<Result<crate::motion::nonce_window::Descriptor, Error>> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(Error::Store(LedgerError::ContextMismatch)));
        }
        if let Some(error) = self.failed {
            return Poll::Ready(Err(error));
        }
        if self.done {
            return Poll::Ready(Err(Error::AllocationState));
        }
        match self.step(ledger, marker) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(descriptor)) => {
                self.done = true;
                self.lease = None;
                self.lane = None;
                Poll::Ready(Ok(descriptor))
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
        marker: &dyn NonceMarker,
    ) -> Result<Poll<crate::motion::nonce_window::Descriptor>, Error> {
        let (request, value) = if let Some((_, pending)) = &mut self.pending {
            let outcome = match pending.poll() {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(outcome) => outcome,
            };
            let (request, _) = self.pending.take().ok_or(Error::AllocationState)?;
            let adopt = (|| {
                self.read.before_append_completion(ledger)?;
                let outcome = outcome?;
                self.lane = Some(outcome.lane);
                let receipt = outcome.receipt?;
                let Action::Append(record) = request.action() else {
                    return Err(LedgerError::ContextMismatch);
                };
                if !receipt.is_nonce_window(record) {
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
            nonce_windows::allocation_completed(request.action());
            (request, Value::Done)
        } else {
            if let Err(error) = self.read.current(ledger) {
                ledger.require_reopen();
                return Err(error.into());
            }
            let request = self.core.request()?;
            if let Action::Append(record) = request.action() {
                nonce_windows::allocation_before_append(record);
                ledger.preflight_nonce_window(record)?;
                let bytes = crate::store::proposal_journal::Record::NonceWindow(record.clone())
                    .encode()
                    .ok_or(LedgerError::Capacity)?;
                let append = ledger.prepare_journal_append(&bytes)?;
                let lane = self.lane.take().ok_or(Error::AllocationState)?;
                self.pending = Some((request, lane.dispatch(append)));
                return Ok(Poll::Pending);
            }
            let value = nonce_windows::allocation_effect(ledger, marker, request.action())?;
            (request, value)
        };
        Ok(match self.core.apply(request.complete(value))? {
            Some(descriptor) => Poll::Ready(descriptor),
            None => Poll::Pending,
        })
    }
}

#[cfg(test)]
#[path = "nonce_allocation_tests.rs"]
mod tests;
