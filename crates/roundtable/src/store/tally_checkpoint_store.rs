//! Durable checkpoint evidence lives outside the generic publication outbox.
//! Confirmation is a recorded fact, never a resumable private capability.
use super::*;
use crate::{
    envelope::tally::Original,
    store::{
        proposal_journal::Record as Journal,
        signing_blobs::Kind,
        tally_checkpoints::{Head, Record, Scope, Slot},
    },
};

impl Ledger {
    pub(crate) fn tally_checkpoint_hold(&self, owner: [u8; 32]) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| Ok(i.tally_checkpoints.holds_owner(owner)))
    }
    pub(crate) fn tally_checkpoint_slot(&self, scope: Scope) -> Result<Slot, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.tally_checkpoints
                .slots
                .get(&scope)
                .cloned()
                .unwrap_or_default())
        })
    }
    /// Exact pinned bytes only. Losing the file never clears its negative evidence.
    pub(crate) fn tally_checkpoint_event(&self, head: &Head) -> Result<Vec<u8>, LedgerError> {
        self.signing_blobs(false)?.read(head.original())
    }
    #[cfg(test)]
    pub(crate) fn prepare_tally_checkpoint(
        &mut self,
        original: &Original,
    ) -> Result<Head, LedgerError> {
        self.store_tally_checkpoint(original, true)
    }
    #[cfg(test)]
    pub(crate) fn observe_tally_checkpoint(
        &mut self,
        original: &Original,
    ) -> Result<Head, LedgerError> {
        self.store_tally_checkpoint(original, false)
    }
    #[cfg(test)]
    fn store_tally_checkpoint(
        &mut self,
        original: &Original,
        prepared: bool,
    ) -> Result<Head, LedgerError> {
        let pending = self.prepare_checkpoint_write(original, prepared)?;
        pending.write().complete(self)
    }

    pub(crate) fn prepare_checkpoint_write(
        &mut self,
        original: &Original,
        prepared: bool,
    ) -> Result<CheckpointWrite, LedgerError> {
        self.check_durable()?;
        let scope = (original.checkpoint().policy, original.checkpoint().owner);
        let slot = self.tally_checkpoint_slot(scope)?;
        if prepared && self.tally_checkpoint_hold(scope.1)? {
            return Err(LedgerError::ContextMismatch);
        }
        if self.with_journal_index(|i| {
            Ok(!i.tally_checkpoints.slots.contains_key(&scope)
                && i.tally_checkpoints.slots.len() >= crate::store::tally_checkpoints::MAX_SCOPES)
        })? {
            return Err(LedgerError::Capacity);
        }
        if slot.conflict.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        // Observed duplicates cannot remint a pinned publication or grow the store.
        let prior = if prepared {
            slot.prepared.as_ref()
        } else {
            slot.observed.as_ref()
        };
        if let Some(old) = prior {
            if old.event() == original.id()
                && old.checkpoint().ok().as_ref() == Some(original.checkpoint())
            {
                if prepared
                    && (slot
                        .latest()
                        .map_err(|_| LedgerError::ContextMismatch)?
                        .is_none_or(|h| h.event() != old.event())
                        || self.tally_checkpoint_event(old)?.as_slice() != original.event())
                {
                    return Err(LedgerError::ContextMismatch);
                }
                return Ok(CheckpointWrite::existing(
                    self,
                    old.clone(),
                    CheckpointCompletion::Original,
                ));
            }
        }
        let blobs = self.signing_blobs(true)?;
        let (reference, bytes) = blobs.encode(
            Head::execution(original.id()),
            Kind::TallyCheckpoint,
            original.event(),
        )?;
        let head = super::super::tally_checkpoints::head_from_original(original, reference.clone())
            .map_err(|_| LedgerError::ContextMismatch)?;
        let conflict = slot
            .conflicts(&head)
            .map_err(|_| LedgerError::ContextMismatch)?;
        if !conflict && !prepared {
            if let Some(old) = &slot.observed {
                if old
                    .checkpoint()
                    .map_err(|_| LedgerError::ContextMismatch)?
                    .sequence
                    >= original.checkpoint().sequence
                {
                    return Ok(CheckpointWrite::existing(
                        self,
                        old.clone(),
                        CheckpointCompletion::Original,
                    ));
                }
            }
        }
        // Retain authenticated contradictions before refusing the attempted operation.
        let record = if conflict {
            Record::Conflict(head.clone())
        } else if prepared {
            Record::Prepared(head.clone())
        } else {
            Record::Observed(head.clone())
        };
        let journal = Journal::TallyCheckpoint(record);
        self.reserve_journal_records(std::slice::from_ref(&journal))?;
        let append = self
            .prepare_journal_append(&journal.encode().ok_or(LedgerError::Capacity)?)?
            .with_checkpoint_blob(blobs, reference, bytes);
        Ok(CheckpointWrite {
            owner: self.barriers.clone(),
            head,
            conflict,
            kind: CheckpointCompletion::Original,
            append: Some(append),
        })
    }
    /// P3 calls this only after live ACK and current-slot readback checks on
    /// every required relay. Reopening this fact never reissues that live proof.
    #[cfg(test)]
    pub(crate) fn record_tally_confirmation(
        &mut self,
        scope: Scope,
        event: [u8; 32],
    ) -> Result<(), LedgerError> {
        self.prepare_checkpoint_confirmation(scope, event)?
            .write()
            .complete(self)
            .map(|_| ())
    }

    pub(crate) fn prepare_checkpoint_confirmation(
        &mut self,
        scope: Scope,
        event: [u8; 32],
    ) -> Result<CheckpointWrite, LedgerError> {
        self.check_durable()?;
        let slot = self.tally_checkpoint_slot(scope)?;
        if self.tally_checkpoint_hold(scope.1)? {
            return Err(LedgerError::ContextMismatch);
        }
        let head = slot.prepared.as_ref().ok_or(LedgerError::ContextMismatch)?;
        if slot.conflict.is_some()
            || head.event() != event
            || slot
                .latest()
                .map_err(|_| LedgerError::ContextMismatch)?
                .is_none_or(|h| h.event() != event)
        {
            return Err(LedgerError::ContextMismatch);
        }
        if slot.confirmed.as_ref().is_some_and(|h| h.event() == event) {
            return Ok(CheckpointWrite::existing(
                self,
                head.clone(),
                CheckpointCompletion::Confirmation,
            ));
        }
        let head = head.clone();
        let record = Journal::TallyCheckpoint(Record::Confirmed { scope, event });
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        let append = self.prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?;
        Ok(CheckpointWrite {
            owner: self.barriers.clone(),
            head,
            conflict: false,
            kind: CheckpointCompletion::Confirmation,
            append: Some(append),
        })
    }
}

#[derive(Clone, Copy)]
enum CheckpointCompletion {
    Original,
    Confirmation,
}

/// One exact checkpoint-storage effect. No signer, transport or live relay
/// confirmation crosses the worker boundary. The original ledger is fenced
/// until its own receipt is adopted, or until explicit reopen on failure.
#[must_use = "retain the checkpoint write until completion or explicit reopen"]
pub(crate) struct CheckpointWrite {
    owner: Arc<Barriers>,
    head: Head,
    conflict: bool,
    kind: CheckpointCompletion,
    append: Option<JournalAppend>,
}
impl CheckpointWrite {
    fn existing(ledger: &Ledger, head: Head, kind: CheckpointCompletion) -> Self {
        Self {
            owner: ledger.barriers.clone(),
            head,
            conflict: false,
            kind,
            append: None,
        }
    }
    #[cfg(test)]
    pub(crate) fn write(self) -> CheckpointWritten {
        CheckpointWritten {
            owner: self.owner,
            head: self.head,
            conflict: self.conflict,
            kind: self.kind,
            receipt: self.append.map(JournalAppend::write).transpose(),
        }
    }
    pub(crate) fn dispatch(self, lane: journal_worker::Reservation) -> CheckpointFlight {
        CheckpointFlight {
            adoption: None,
            result: Some(CheckpointWritten {
                owner: self.owner,
                head: self.head,
                conflict: self.conflict,
                kind: self.kind,
                receipt: Ok(None),
            }),
            pending: self.append.map(|append| lane.dispatch(append)),
        }
    }
}

#[must_use = "deliver to the original checkpoint store owner"]
pub(crate) struct CheckpointWritten {
    owner: Arc<Barriers>,
    head: Head,
    conflict: bool,
    kind: CheckpointCompletion,
    receipt: Result<Option<JournalReceipt>, LedgerError>,
}
struct CheckpointAdoption {
    owner: Arc<Barriers>,
    lease: Option<Arc<crate::store::lease::Lease>>,
    result: Option<Result<Head, LedgerError>>,
    cleanup: Option<SigningCleanup>,
}
impl CheckpointAdoption {
    fn poll(&mut self, ledger: &Ledger) -> std::task::Poll<Result<Head, LedgerError>> {
        use std::task::Poll;
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(LedgerError::StaleProposal));
        }
        if let Some(cleanup) = &mut self.cleanup {
            match cleanup.step(ledger) {
                Ok(Poll::Pending) => return Poll::Pending,
                Err(error) => return Poll::Ready(Err(error)),
                Ok(Poll::Ready(())) => self.cleanup = None,
            }
        }
        self.lease = None;
        Poll::Ready(
            self.result
                .take()
                .unwrap_or(Err(LedgerError::ReopenRequired)),
        )
    }
}
impl CheckpointWritten {
    fn adopt(self, ledger: &mut Ledger) -> Result<CheckpointAdoption, LedgerError> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Err(LedgerError::ContextMismatch);
        }
        let result = (|| {
            let mut cleanup = None;
            if let Some(receipt) = self.receipt? {
                ledger.complete_journal_append(receipt)?;
                match self.kind {
                    CheckpointCompletion::Original => {
                        #[cfg(any(test, feature = "test-support"))]
                        crate::table::cut::Cut::TallyCheckpointRecorded.reached();
                        cleanup = Some(ledger.start_signing_cleanup()?);
                    }
                    CheckpointCompletion::Confirmation => {
                        #[cfg(any(test, feature = "test-support"))]
                        crate::table::cut::Cut::TallyCheckpointConfirmed.reached();
                    }
                }
            } else {
                ledger.ensure_usable()?;
            }
            Ok(CheckpointAdoption {
                owner: self.owner,
                lease: Some(ledger.store.lease.clone()),
                result: Some(if self.conflict {
                    Err(LedgerError::ContextMismatch)
                } else {
                    Ok(self.head)
                }),
                cleanup,
            })
        })();
        if result.is_err() {
            ledger.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        result
    }
    #[cfg(test)]
    pub(crate) fn complete(self, ledger: &mut Ledger) -> Result<Head, LedgerError> {
        let mut adoption = self.adopt(ledger)?;
        loop {
            if let std::task::Poll::Ready(result) = adoption.poll(ledger) {
                return result;
            }
        }
    }
}

pub(crate) struct CheckpointFlight {
    adoption: Option<CheckpointAdoption>,
    result: Option<CheckpointWritten>,
    pending: Option<journal_worker::Pending>,
}
impl CheckpointFlight {
    /// One original receipt adoption or bounded reclamation turn. The whole
    /// job remains owned until its exact checkpoint fact can be delivered.
    pub(crate) fn poll_complete(
        &mut self,
        ledger: &mut Ledger,
    ) -> std::task::Poll<Result<Head, LedgerError>> {
        use std::task::Poll;
        if let Some(adoption) = &mut self.adoption {
            return adoption.poll(ledger);
        }
        let written = match self.poll() {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(written)) => written,
        };
        match written.adopt(ledger) {
            Ok(adoption) => {
                self.adoption = Some(adoption);
                Poll::Pending
            }
            Err(error) => Poll::Ready(Err(error)),
        }
    }
    pub(crate) fn ready(&mut self) -> bool {
        self.pending
            .as_mut()
            .is_none_or(journal_worker::Pending::ready)
    }
    pub(crate) fn poll(&mut self) -> std::task::Poll<Result<CheckpointWritten, LedgerError>> {
        use std::task::Poll;
        if let Some(pending) = &mut self.pending {
            let outcome = match pending.poll() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            };
            self.pending = None;
            let Some(result) = &mut self.result else {
                return Poll::Ready(Err(LedgerError::ReopenRequired));
            };
            result.receipt = outcome.and_then(|outcome| outcome.receipt).map(Some);
        }
        Poll::Ready(self.result.take().ok_or(LedgerError::ReopenRequired))
    }
}
