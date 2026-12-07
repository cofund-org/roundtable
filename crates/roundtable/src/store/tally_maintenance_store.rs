//! Original-owner negative-state effects, retained through every yield.
use super::*;
use crate::{
    store::{proposal_journal::Record as Journal, tally_supply::Record as Supply},
    table::{nonce_marker::NonceMarker, nonce_windows, tally_supply::Error},
};
use roundtable_core::runtime::nonce_retirement::{self as core, Action, Request, Value};
use std::task::Poll;

enum Phase {
    Finish,
    Nonce,
    DropSql,
    Clean,
    Done,
}
enum Duty {
    Retired,
    Cleaned,
    Nonce(Request),
}
impl Duty {
    fn record(&self, header: Option<[u8; 32]>) -> Result<Journal, Error> {
        Ok(match self {
            Self::Retired => Journal::TallySupply(Supply::Retired {
                header: header.ok_or(Error::Binding)?,
            }),
            Self::Cleaned => Journal::TallySupply(Supply::Cleaned {
                header: header.ok_or(Error::Binding)?,
            }),
            Self::Nonce(request) => match request.action() {
                Action::Append(record) => Journal::NonceWindow(record.clone()),
                _ => return Err(Error::Binding),
            },
        })
    }
}
pub(crate) struct SupplyMaintenance {
    owner: Arc<Barriers>,
    read: ProtocolRead<()>,
    lease: Option<Arc<crate::store::lease::Lease>>,
    // None is an interrupted allocation, never a fabricated supply header.
    header: Option<[u8; 32]>,
    allocation: [u8; 16],
    cleanup: bool,
    retired: bool,
    phase: Phase,
    core: Option<core::Retirement>,
    lane: Option<journal_worker::Reservation>,
    pending: Option<(Duty, journal_worker::Pending)>,
    failed: Option<Error>,
    done: bool,
}
impl Ledger {
    pub(crate) fn tally_orphan_allocation_read(
        &self,
        id: [u8; 16],
        expected: &crate::motion::nonce_window::Scope,
    ) -> Result<ProtocolRead<crate::store::nonce_windows::Window>, LedgerError> {
        self.protocol_read(|ledger| {
            let window = ledger
                .nonce_windows()?
                .windows
                .get(&id)
                .cloned()
                .ok_or(LedgerError::ContextMismatch)?;
            if window.descriptor.scope != *expected
                || window.descriptor.id() != id
                || ledger
                    .tally_supply()?
                    .windows
                    .values()
                    .any(|w| w.allocation == id)
                || ledger.fixed_window_has_active_work(id)?
                || ledger.tally_allocation_needed(id)?
            {
                return Err(LedgerError::ContextMismatch);
            }
            Ok(window)
        })
    }

    pub(crate) fn prepare_orphan_maintenance(
        &mut self,
        expected: &crate::store::nonce_windows::Window,
        lane: journal_worker::Reservation,
    ) -> Result<SupplyMaintenance, Error> {
        let id = expected.descriptor.id();
        let witness = self.tally_orphan_allocation_read(id, &expected.descriptor.scope)?;
        if witness.current(self)? != expected {
            return Err(Error::Binding);
        }
        let core = core::Retirement::remove(
            self.history_identity(),
            expected,
            &expected.descriptor.scope,
        )
        .map_err(|_| Error::Binding)?;
        witness.current(self)?;
        Ok(SupplyMaintenance {
            owner: self.barriers.clone(),
            read: self.protocol_read(|_| Ok(()))?,
            lease: Some(self.store.lease.clone()),
            header: None,
            allocation: id,
            cleanup: true,
            retired: false,
            phase: Phase::Nonce,
            core: Some(core),
            lane: Some(lane),
            pending: None,
            failed: None,
            done: false,
        })
    }

    /// Called only after live admission and exact original-window validation.
    pub(crate) fn prepare_supply_maintenance(
        &mut self,
        header: [u8; 32],
        cleanup: bool,
        lane: journal_worker::Reservation,
    ) -> Result<SupplyMaintenance, Error> {
        let read = self.protocol_read(|_| Ok(()))?;
        let window = self
            .tally_supply()?
            .windows
            .get(&header)
            .cloned()
            .ok_or(Error::Binding)?;
        read.current(self)?;
        if cleanup && !window.retired {
            return Err(Error::Binding);
        }
        let mut job = SupplyMaintenance {
            owner: self.barriers.clone(),
            read,
            lease: Some(self.store.lease.clone()),
            header: Some(header),
            allocation: window.allocation,
            cleanup,
            retired: window.retired,
            phase: Phase::Finish,
            core: None,
            lane: Some(lane),
            pending: None,
            failed: None,
            done: false,
        };
        if !window.retired {
            job.dispatch(self, Duty::Retired)?;
        }
        Ok(job)
    }
}
fn marker_error(error: nonce_windows::Error) -> Error {
    match error {
        nonce_windows::Error::Store(error) => Error::Storage(error),
        _ => Error::Marker,
    }
}
impl SupplyMaintenance {
    pub(crate) fn retired(&self) -> bool {
        self.retired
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
    ) -> Poll<Result<(), Error>> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        }
        if let Some(error) = self.failed {
            return Poll::Ready(Err(error));
        }
        if self.done {
            return Poll::Ready(Err(Error::Binding));
        }
        let result = self.step(ledger, marker);
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(())) => {
                self.done = true;
                self.lease = None;
                self.lane = None;
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                self.failed = Some(error);
                self.lease = None;
                self.lane = None;
                Poll::Ready(Err(error))
            }
        }
    }
    fn dispatch(&mut self, ledger: &mut Ledger, duty: Duty) -> Result<(), Error> {
        let record = duty.record(self.header)?;
        if let Journal::NonceWindow(record) = &record {
            nonce_windows::retirement_before_append(record);
        }
        ledger.reserve_journal_records(std::slice::from_ref(&record))?;
        let append =
            ledger.prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?;
        let lane = self.lane.take().ok_or(Error::Binding)?;
        self.pending = Some((duty, lane.dispatch(append)));
        Ok(())
    }
    fn after_nonce(&mut self) {
        self.core = None;
        if self.header.is_none() {
            self.retired = true;
        }
        self.phase = if self.cleanup {
            Phase::DropSql
        } else {
            Phase::Done
        };
    }
    fn step(
        &mut self,
        ledger: &mut Ledger,
        marker: Option<&dyn NonceMarker>,
    ) -> Result<Poll<()>, Error> {
        if let Some((_, pending)) = &mut self.pending {
            let outcome = match pending.poll() {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(outcome) => outcome,
            };
            let (duty, _) = self.pending.take().ok_or(Error::Binding)?;
            let adopt = (|| {
                self.read.before_append_completion(ledger)?;
                let outcome = outcome?;
                self.lane = Some(outcome.lane);
                let receipt = outcome.receipt?;
                let record = duty
                    .record(self.header)
                    .map_err(|_| LedgerError::ContextMismatch)?;
                let matches = match record {
                    Journal::NonceWindow(record) => receipt.is_nonce_window(&record),
                    Journal::TallySupply(record) => receipt.is_tally_supply(&record),
                    _ => false,
                };
                if !matches {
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
            match duty {
                Duty::Retired => {
                    self.retired = true;
                    #[cfg(any(test, feature = "test-support"))]
                    crate::table::cut::Cut::TallySupplyRetired.reached();
                }
                Duty::Cleaned => {
                    #[cfg(any(test, feature = "test-support"))]
                    crate::table::cut::Cut::TallySupplyCleaned.reached();
                    self.phase = Phase::Done;
                }
                Duty::Nonce(request) => {
                    nonce_windows::retirement_completed(request.action());
                    if self
                        .core
                        .as_mut()
                        .ok_or(Error::Binding)?
                        .apply(request.complete(Value::Done))
                        .map_err(|_| Error::Binding)?
                    {
                        self.after_nonce();
                    }
                }
            }
            return Ok(Poll::Pending);
        }
        if let Err(error) = self.read.current(ledger) {
            ledger.require_reopen();
            return Err(error.into());
        }
        match self.phase {
            Phase::Finish => {
                let window = ledger
                    .tally_supply()?
                    .windows
                    .get(&self.header.ok_or(Error::Binding)?)
                    .cloned()
                    .ok_or(Error::Binding)?;
                if !window.retired || window.allocation != self.allocation {
                    return Err(Error::Binding);
                }
                let index = ledger.nonce_windows()?;
                if let Some(allocation) = index.windows.get(&self.allocation) {
                    let active = ledger.fixed_window_has_active_work(self.allocation)?;
                    let core = if active {
                        if self.cleanup {
                            return Err(Error::Binding);
                        }
                        core::Retirement::park(ledger.history_identity(), self.allocation)
                    } else {
                        if ledger.tally_allocation_needed(self.allocation)? {
                            return Err(Error::Binding);
                        }
                        core::Retirement::remove(
                            ledger.history_identity(),
                            allocation,
                            &crate::store::tally_supply::scope(
                                &window.decoded().map_err(|_| Error::Binding)?.header,
                            ),
                        )
                    }
                    .map_err(|_| Error::Binding)?;
                    self.core = Some(core);
                    self.phase = Phase::Nonce;
                } else {
                    self.after_nonce();
                }
            }
            Phase::Nonce => {
                let request = self
                    .core
                    .as_mut()
                    .ok_or(Error::Binding)?
                    .request()
                    .map_err(|_| Error::Binding)?;
                if matches!(request.action(), Action::Append(_)) {
                    self.dispatch(ledger, Duty::Nonce(request))?;
                } else {
                    let value = nonce_windows::retirement_effect(
                        ledger,
                        marker.ok_or(Error::Marker)?,
                        request.action(),
                    )
                    .map_err(marker_error)?;
                    if self
                        .core
                        .as_mut()
                        .ok_or(Error::Binding)?
                        .apply(request.complete(value))
                        .map_err(|_| Error::Binding)?
                    {
                        self.after_nonce();
                    }
                }
            }
            Phase::DropSql => {
                if ledger.fixed_window_has_active_work(self.allocation)? {
                    return Err(Error::Binding);
                }
                ledger.fixed_drop_retired_offer(self.allocation)?;
                #[cfg(any(test, feature = "test-support"))]
                crate::table::cut::Cut::TallySupplySqlRemoved.reached();
                self.read = ledger.protocol_read(|_| Ok(()))?;
                self.phase = if self.header.is_some() {
                    Phase::Clean
                } else {
                    Phase::Done
                };
            }
            Phase::Clean => self.dispatch(ledger, Duty::Cleaned)?,
            Phase::Done => return Ok(Poll::Ready(())),
        }
        Ok(Poll::Pending)
    }
}
