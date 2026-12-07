//! Distinct receipts for journaled recovery and repair of already-referenced
//! public files. Both retain the original opening and exclusive completion duty.
use super::*;
use std::task::Poll;

pub(crate) struct FileRepair {
    owner: Arc<Barriers>,
    _lease: Arc<crate::store::lease::Lease>,
    files: Files,
    _pending: Arc<()>,
}
pub(crate) struct FileReceipt {
    repair: FileRepair,
}
impl FileRepair {
    pub(crate) fn write(self) -> Result<FileReceipt, LedgerError> {
        self.files
            .install()
            .map_err(|_| LedgerError::ReopenRequired)?;
        Ok(FileReceipt { repair: self })
    }
}
impl FileReceipt {
    fn complete(self, ledger: &mut Ledger, read: &ProtocolRead<()>) -> Result<(), LedgerError> {
        if !Arc::ptr_eq(&self.repair.owner, &ledger.barriers)
            || !ledger.journal_pending
            || ledger.poisoned.get()
            || !std::sync::Weak::ptr_eq(
                &ledger.journal_pending_owner,
                &Arc::downgrade(&self.repair._pending),
            )
        {
            return Err(LedgerError::ReopenRequired);
        }
        read.before_append_completion(ledger)?;
        // This serialized adoption has the exact pending witness. Temporarily
        // expose the old logical revision only to validate it; failure poisons
        // the owner before returning. No journal position is advanced.
        ledger.journal_pending = false;
        if let Err(error) = read.current(ledger) {
            ledger.require_reopen();
            return Err(error);
        }
        ledger.barriers.charge();
        Ok(())
    }
}
enum Pending {
    Journal(journal_worker::Pending),
    Files(journal_worker::RepairPending),
}
#[must_use = "retain authenticated repair through receipt adoption or explicit reopen"]
pub(crate) struct Flight {
    owner: Arc<Barriers>,
    read: ProtocolRead<()>,
    expected: Act,
    record: Option<Journal>,
    id: [u8; 32],
    pending: Pending,
    finished: bool,
}
impl Ledger {
    pub(crate) fn prepare_approval_recovery(
        &mut self,
        checked: &Checked,
        recovery: &RecoveredApproval,
        lane: journal_worker::Reservation,
    ) -> Result<Flight, LedgerError> {
        let read = self.protocol_read(|_| Ok(()))?;
        let input = self.capture_approval_recovery(checked, recovery)?;
        read.current(self)?;
        let pending = if let Some(record) = &input.record {
            self.reserve_journal_records(std::slice::from_ref(record))?;
            let append = self
                .prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?
                .with_approval_recovery(input.files)?;
            Pending::Journal(lane.dispatch(append))
        } else {
            self.journal_pending = true;
            let witness = Arc::new(());
            self.journal_pending_owner = Arc::downgrade(&witness);
            let repair = FileRepair {
                owner: self.barriers.clone(),
                _lease: self.store.lease.clone(),
                files: input.files,
                _pending: witness,
            };
            Pending::Files(lane.dispatch_repair(repair))
        };
        Ok(Flight {
            owner: self.barriers.clone(),
            read,
            expected: input.expected,
            record: input.record,
            id: input.id,
            pending,
            finished: false,
        })
    }
}
impl Flight {
    pub(crate) fn ready(&mut self) -> bool {
        self.finished
            || match &mut self.pending {
                Pending::Journal(pending) => pending.ready(),
                Pending::Files(pending) => pending.ready(),
            }
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
    ) -> Poll<Result<(Act, journal_worker::Reservation), LedgerError>> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        }
        if self.finished {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        }
        let adopted = match &mut self.pending {
            Pending::Journal(pending) => {
                let outcome = match pending.poll() {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => result,
                };
                (|| {
                    self.read.before_append_completion(ledger)?;
                    let outcome = outcome?;
                    let receipt = outcome.receipt?;
                    if !receipt.is_preparation_record(self.record.as_ref().ok_or_else(invalid)?) {
                        return Err(invalid());
                    }
                    ledger.complete_journal_append(receipt)?;
                    Ok(outcome.lane)
                })()
            }
            Pending::Files(pending) => {
                let outcome = match pending.poll() {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => result,
                };
                (|| {
                    if self.record.is_some() {
                        return Err(invalid());
                    }
                    let outcome = outcome?;
                    outcome.receipt?.complete(ledger, &self.read)?;
                    Ok(outcome.lane)
                })()
            }
        };
        self.finished = true;
        let adopted = adopted.and_then(|lane| {
            let act = ledger.fixed_act(self.id)?;
            if act != self.expected {
                return Err(invalid());
            }
            #[cfg(any(test, feature = "test-support"))]
            if self.record.is_some() {
                crate::table::cut::Cut::FixedRecoveredApprovalRecord.reached();
            }
            Ok((act, lane))
        });
        if adopted.is_err() {
            ledger.require_reopen();
            return Poll::Ready(Err(LedgerError::ReopenRequired));
        }
        Poll::Ready(adopted)
    }
}
