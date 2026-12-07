//! Exact Bound/Confirmed receipt adoption on the original opening. This retains only
//! public facts and an owed write; it cannot reconstruct a live continuation.
use super::*;
use crate::store::tally_private::Record;
use std::task::Poll;

pub(crate) struct TallyPrivateAppend {
    owner: Arc<Barriers>,
    read: ProtocolRead<()>,
    record: Record,
    pending: journal_worker::Pending,
}
impl TallyPrivateAppend {
    pub(super) fn new(
        ledger: &Ledger,
        read: ProtocolRead<()>,
        record: Record,
        pending: journal_worker::Pending,
    ) -> Self {
        Self {
            owner: ledger.barriers.clone(),
            read,
            record,
            pending,
        }
    }
    pub(crate) fn owns(&self, ledger: &Ledger) -> bool {
        Arc::ptr_eq(&self.owner, &ledger.barriers)
    }
    pub(crate) fn ready(&mut self) -> bool {
        self.pending.ready()
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
    ) -> Poll<Result<journal_worker::Reservation, LedgerError>> {
        // A foreign opening must not consume the original owner's receipt.
        if !self.owns(ledger) {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        }
        let outcome = match self.pending.poll() {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(outcome) => outcome,
        };
        let adopted = (|| {
            // Check the pinned SQL revision before folding the append, which
            // may itself update SQL. Never refresh away intervening mutations.
            self.read.before_append_completion(ledger)?;
            let outcome = outcome?;
            let receipt = outcome.receipt?;
            if !receipt.is_tally_private(&self.record) {
                return Err(LedgerError::ContextMismatch);
            }
            ledger.complete_journal_append(receipt)?;
            Ok(outcome.lane)
        })();
        if adopted.is_err() {
            ledger.require_reopen();
            return Poll::Ready(Err(LedgerError::ReopenRequired));
        }
        Poll::Ready(adopted)
    }
}
