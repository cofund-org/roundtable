use super::*;
use crate::{
    store::{
        proposal_journal::Record as Journal,
        tally_supply::{Index, Record},
    },
    table::tally_supply::Creation,
};
impl Ledger {
    pub(crate) fn tally_allocation_needed(
        &self,
        allocation: [u8; 16],
    ) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| Ok(i.tally_allocation_needed(allocation)))
    }

    pub(crate) fn tally_supply(&self) -> Result<Index, LedgerError> {
        self.with_journal_index(|i| Ok(i.tally_supply.clone()))
    }
    pub(crate) fn tally_own_creation_heights(&self) -> Result<BTreeSet<u32>, LedgerError> {
        self.with_journal_index(|i| {
            self.own_height_cache
                .borrow_mut()
                .heights(&i.tally_supply)
                .map_err(|_| LedgerError::ContextMismatch)
        })
    }
    pub(crate) fn prepare_tally_generation(
        &mut self,
        created: &Creation,
    ) -> Result<SupplyWrite, LedgerError> {
        if !created.valid_for(self) {
            return Err(LedgerError::ContextMismatch);
        }
        self.tally_notice_capacity()?;
        self.prepare_supply_write(Record::Generated {
            offer: created
                .offer()
                .encode()
                .map_err(|_| LedgerError::ContextMismatch)?,
            allocation: created.allocation(),
            runtime: created.runtime(),
        })
    }
    pub(crate) fn prepare_tally_activation(
        &mut self,
        created: &Creation,
        checkpoint: [u8; 32],
    ) -> Result<SupplyWrite, LedgerError> {
        if !created.valid_for(self) {
            return Err(LedgerError::ContextMismatch);
        }
        self.prepare_supply_write(Record::Activated {
            header: created
                .offer()
                .header
                .id()
                .map_err(|_| LedgerError::ContextMismatch)?,
            checkpoint,
        })
    }
    pub(crate) fn tally_supply_window_read(
        &self,
        header: [u8; 32],
    ) -> Result<ProtocolRead<crate::store::tally_supply::Window>, LedgerError> {
        self.protocol_read(|ledger| {
            ledger
                .tally_supply()?
                .windows
                .get(&header)
                .cloned()
                .ok_or(LedgerError::ContextMismatch)
        })
    }
    #[cfg(test)]
    pub(crate) fn cleanup_tally_supply(&mut self, header: [u8; 32]) -> Result<(), LedgerError> {
        self.tally_supply_record(Record::Cleaned { header })
    }
    #[cfg(test)]
    pub(super) fn tally_supply_record(&mut self, record: Record) -> Result<(), LedgerError> {
        let record = Journal::TallySupply(record);
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
    }
    pub(super) fn prepare_supply_write(
        &mut self,
        record: Record,
    ) -> Result<SupplyWrite, LedgerError> {
        let journal = Journal::TallySupply(record.clone());
        self.reserve_journal_records(std::slice::from_ref(&journal))?;
        let append =
            self.prepare_journal_append(&journal.encode().ok_or(LedgerError::Capacity)?)?;
        Ok(SupplyWrite {
            owner: self.barriers.clone(),
            record,
            append,
        })
    }
}

/// One admitted supply record. Only the exact append and its
/// original lease cross the storage thread; no Creation or relay proof does.
pub(crate) struct SupplyWrite {
    owner: Arc<Barriers>,
    record: Record,
    append: JournalAppend,
}
impl SupplyWrite {
    pub(crate) fn dispatch(self, lane: journal_worker::Reservation) -> SupplyFlight {
        SupplyFlight {
            written: Some(SupplyWritten {
                owner: self.owner,
                record: Some(self.record),
                receipt: None,
            }),
            pending: Some(lane.dispatch(self.append)),
        }
    }
    #[cfg(test)]
    pub(crate) fn write(self) -> SupplyWritten {
        SupplyWritten {
            owner: self.owner,
            record: Some(self.record),
            receipt: Some(self.append.write()),
        }
    }
}
pub(crate) struct SupplyWritten {
    owner: Arc<Barriers>,
    record: Option<Record>,
    receipt: Option<Result<JournalReceipt, LedgerError>>,
}
impl SupplyWritten {
    /// A different opening cannot consume this original completion. Adoption
    /// accounts the durable fact only, independently of live supply authority.
    pub(crate) fn complete(&mut self, ledger: &mut Ledger) -> Result<Record, LedgerError> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Err(LedgerError::ContextMismatch);
        }
        let receipt = self.receipt.take().ok_or(LedgerError::ReopenRequired)?;
        if receipt
            .and_then(|receipt| ledger.complete_journal_append(receipt))
            .is_err()
        {
            ledger.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        let record = self.record.take().ok_or(LedgerError::ReopenRequired)?;
        #[cfg(any(test, feature = "test-support"))]
        if matches!(record, Record::Generated { .. }) {
            crate::table::cut::Cut::TallySupplyGenerated.reached();
        }
        Ok(record)
    }
}
pub(crate) struct SupplyFlight {
    written: Option<SupplyWritten>,
    pending: Option<journal_worker::Pending>,
}
impl SupplyFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.pending
            .as_mut()
            .is_none_or(journal_worker::Pending::ready)
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &Ledger,
    ) -> std::task::Poll<Result<SupplyWritten, LedgerError>> {
        use std::task::Poll;
        if self
            .written
            .as_ref()
            .is_some_and(|written| !Arc::ptr_eq(&written.owner, &ledger.barriers))
        {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        }
        if let Some(pending) = &mut self.pending {
            let outcome = match pending.poll() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            };
            self.pending = None;
            let Some(written) = &mut self.written else {
                return Poll::Ready(Err(LedgerError::ReopenRequired));
            };
            written.receipt = Some(outcome.and_then(|outcome| outcome.receipt));
        }
        Poll::Ready(self.written.take().ok_or(LedgerError::ReopenRequired))
    }
}
