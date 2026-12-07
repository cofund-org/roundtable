//! Persist a verified complete public approval on its original owner.
//! Every private component is already durable; an uncertain write is recovered
//! from those exact public components after explicit reopen, never by signing.
use super::*;
use crate::{
    motion::signing_context::VerifiedApproval,
    store::{
        fixed_acts::{Act, Record},
        proposal_journal::Record as Journal,
        signing_blobs::{BlobRef, Kind},
    },
};
use std::task::Poll;

#[must_use = "retain the public approval write through adoption or explicit reopen"]
pub(crate) struct FixedApprovalFlight {
    owner: Arc<Barriers>,
    read: ProtocolRead<()>,
    expected: Act,
    id: [u8; 32],
    result: BlobRef,
    pending: journal_worker::Pending,
    finished: bool,
}
impl Ledger {
    pub(crate) fn prepare_fixed_approval(
        &mut self,
        id: [u8; 32],
        verified: &VerifiedApproval,
        lane: journal_worker::Reservation,
    ) -> Result<FixedApprovalFlight, LedgerError> {
        let read = self.protocol_read(|_| Ok(()))?;
        let (expected, body) = self.fixed_approval_body(id, verified)?;
        if !expected.tally_profile
            || expected.result.is_some()
            || expected
                .tally
                .as_ref()
                .is_none_or(|state| !state.complete())
        {
            return Err(LedgerError::ContextMismatch);
        }
        let blobs = self.signing_blobs(false)?;
        let (result, bytes) =
            blobs.encode(expected.manifest.execution, Kind::FixedApproval, &body)?;
        let record = Journal::FixedAct(Record::Signed {
            act: id,
            result: result.clone(),
        });
        // Use the canonical journal fold for the entire expected state,
        // including the completion-budget charge; do not duplicate that rule.
        let expected = self.with_journal_index(|index| {
            let mut projected = index.preview(std::slice::from_ref(&record));
            projected
                .absorb(record.clone())
                .ok_or(LedgerError::ContextMismatch)?;
            projected
                .fixed_acts
                .acts
                .get(&id)
                .cloned()
                .ok_or(LedgerError::ContextMismatch)
        })?;
        read.current(self)?;
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        let append = self
            .prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?
            .with_fixed_approval_blob(blobs, bytes)?;
        Ok(FixedApprovalFlight {
            owner: self.barriers.clone(),
            read,
            expected,
            id,
            result,
            pending: lane.dispatch(append),
            finished: false,
        })
    }
}
impl FixedApprovalFlight {
    /// Memory-only readiness; adoption remains on the original owner's executor.
    pub(crate) fn ready(&mut self) -> bool {
        self.finished || self.pending.ready()
    }
    pub(crate) fn poll(&mut self, ledger: &mut Ledger) -> Poll<Result<Act, LedgerError>> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        }
        if self.finished {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        }
        let outcome = match self.pending.poll() {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(outcome) => outcome,
        };
        self.finished = true;
        let adopted = (|| {
            self.read.before_append_completion(ledger)?;
            let outcome = outcome?;
            let receipt = outcome.receipt?;
            if !receipt.is_fixed_approval(self.id, &self.result) {
                return Err(LedgerError::ContextMismatch);
            }
            ledger.complete_journal_append(receipt)?;
            let act = ledger.fixed_act(self.id)?;
            if act != self.expected {
                return Err(LedgerError::ContextMismatch);
            }
            Ok(act)
        })();
        if adopted.is_err() {
            ledger.require_reopen();
            return Poll::Ready(Err(LedgerError::ReopenRequired));
        }
        Poll::Ready(adopted)
    }
}
