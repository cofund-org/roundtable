//! One original opening and reserved journal lane for an immutable claim vector.
//! Each consume is separately admitted; completed facts never authorize signing.
use super::*;
use crate::{
    motion::nonce_window::Descriptor,
    store::nonce_windows::Claim,
    table::{
        nonce_marker::NonceMarker,
        nonce_windows::{self, Error},
    },
};
use roundtable_core::runtime::{
    nonce_claim as core,
    nonce_evidence::{Action, Value},
};
use std::task::Poll;

pub(crate) struct ClaimSpec {
    pub(crate) descriptor: Descriptor,
    pub(crate) claim: Claim,
    pub(crate) act: Option<[u8; 32]>,
}
pub(crate) struct NonceClaims {
    owner: Arc<Barriers>,
    read: ProtocolRead<()>,
    lease: Option<Arc<crate::store::lease::Lease>>,
    specs: Vec<ClaimSpec>,
    at: usize,
    core: core::Claim,
    lane: Option<journal_worker::Reservation>,
    pending: Option<(core::Request, journal_worker::Pending)>,
    failed: Option<Error>,
    stopped: bool,
    done: bool,
}
impl Ledger {
    pub(crate) fn prepare_nonce_claims(
        &self,
        specs: Vec<ClaimSpec>,
        lane: journal_worker::Reservation,
    ) -> Result<NonceClaims, Error> {
        if specs.is_empty() || specs.len() > crate::store::nonce_windows::MAX_LIVE_WINDOWS {
            return Err(Error::Invalid);
        }
        let read = self.protocol_read(|_| Ok(()))?;
        let windows = self.nonce_windows()?;
        let mut ids = std::collections::BTreeSet::new();
        let first = &specs[0];
        for spec in &specs {
            if !spec.descriptor.valid()
                || !ids.insert(spec.descriptor.id())
                || spec.act != first.act
                || spec.claim.owner != first.claim.owner
                || spec.claim.transcript != first.claim.transcript
                || spec.act.is_some_and(|act| act != spec.claim.transcript)
                || spec.claim.mask == 0
                || spec.claim.mask & !spec.descriptor.full_mask() != 0
                || spec.claim.owner == [0; 32]
                || spec.claim.transcript == [0; 32]
            {
                return Err(Error::Invalid);
            }
            let window = windows
                .windows
                .get(&spec.descriptor.id())
                .ok_or(Error::Unknown)?;
            if window.descriptor != spec.descriptor {
                return Err(Error::WrongScope);
            }
            if window.retired.is_some() {
                return Err(Error::Retired);
            }
            if window.used() & spec.claim.mask != 0 {
                return Err(Error::Used);
            }
        }
        read.current(self)?;
        let core = core::Claim::new(
            self.history_identity(),
            first.descriptor.id(),
            first.descriptor.scope.clone(),
            first.claim,
            first.act,
        )?;
        Ok(NonceClaims {
            owner: self.barriers.clone(),
            read,
            lease: Some(self.store.lease.clone()),
            specs,
            at: 0,
            core,
            lane: Some(lane),
            pending: None,
            failed: None,
            stopped: false,
            done: false,
        })
    }
}
impl NonceClaims {
    pub(crate) fn owns(&self, ledger: &Ledger) -> bool {
        Arc::ptr_eq(&self.owner, &ledger.barriers)
    }
    pub(crate) fn ready(&mut self) -> bool {
        self.pending.as_mut().is_none_or(|(_, p)| p.ready())
    }
    pub(crate) fn needs_admission(&self) -> bool {
        self.pending.is_none() && self.core.consuming() && !self.stopped
    }
    pub(crate) fn stop(&mut self) {
        self.stopped = true;
        self.core.stop();
    }
    /// Only a completed fact hands back the original worker, never a new slot.
    pub(crate) fn take_lane(
        &mut self,
        ledger: &Ledger,
    ) -> Result<journal_worker::Reservation, Error> {
        if !self.owns(ledger) {
            return Err(LedgerError::ContextMismatch.into());
        }
        if !self.done || self.at != self.specs.len() || self.failed.is_some() {
            return Err(Error::ClaimState);
        }
        self.lane.take().ok_or(Error::ClaimState)
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
        marker: &dyn NonceMarker,
    ) -> Poll<Result<bool, Error>> {
        if !self.owns(ledger) {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        }
        if let Some(error) = self.failed {
            return Poll::Ready(Err(error));
        }
        if self.done {
            return Poll::Ready(Err(Error::ClaimState));
        }
        match self.step(ledger, marker) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(complete)) => {
                self.done = true;
                Poll::Ready(Ok(complete))
            }
            Err(Error::ClaimClosed) if self.stopped => {
                self.done = true;
                Poll::Ready(Ok(false))
            }
            Err(error) => {
                self.failed = Some(error);
                self.lease = None;
                self.lane = None;
                Poll::Ready(Err(error))
            }
        }
    }
    fn step(&mut self, ledger: &mut Ledger, marker: &dyn NonceMarker) -> Result<Poll<bool>, Error> {
        let (request, value) = if let Some((_, pending)) = &mut self.pending {
            let outcome = match pending.poll() {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(outcome) => outcome,
            };
            let (request, _) = self.pending.take().ok_or(Error::ClaimState)?;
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
            nonce_windows::claim_completed(request.action(), &Value::Done);
            (request, Value::Done)
        } else {
            if let Err(error) = self.read.current(ledger) {
                ledger.require_reopen();
                return Err(error.into());
            }
            let request = self.core.request()?;
            if let Action::Append(write) = request.action() {
                let record = super::nonce_evidence::journal(write);
                ledger.reserve_journal_records(std::slice::from_ref(&record))?;
                let append = ledger
                    .prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?;
                let lane = self.lane.take().ok_or(Error::ClaimState)?;
                self.pending = Some((request, lane.dispatch(append)));
                return Ok(Poll::Pending);
            }
            let value = nonce_windows::claim_effect(ledger, marker, request.action())?;
            (request, value)
        };
        if self.core.apply(request.complete(value))? {
            self.at += 1;
            if self.at == self.specs.len() {
                return Ok(Poll::Ready(true));
            }
            if self.stopped {
                return Ok(Poll::Ready(false));
            }
            let spec = &self.specs[self.at];
            self.core = core::Claim::new(
                ledger.history_identity(),
                spec.descriptor.id(),
                spec.descriptor.scope.clone(),
                spec.claim,
                spec.act,
            )?;
        }
        Ok(Poll::Pending)
    }
}

#[cfg(test)]
#[path = "nonce_claim_tests.rs"]
mod tests;
