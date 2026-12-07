//! Original-message persistence and release on one retained native owner.
use super::*;
use crate::{
    store::{
        fixed_acts,
        fixed_proposals::{Proposal, Record},
        proposal_journal::Record as Journal,
    },
    table::{fixed_proposing::Publication, fixed_signing::Error},
};
use roundtable_core::runtime::proposer_publication::{
    Action, Error as SequenceError, Request, Sequence,
};
use std::{sync::Weak, task::Poll};

/// Exact public originals survive an ambiguous write. Reconciliation only saves
/// these originals; it cannot release, enqueue, publish or enter a signer.
pub(crate) struct PublicPublication {
    history: [u8; 32],
    publication: Publication,
}
impl PublicPublication {
    pub(crate) fn reconcile(&self, ledger: &mut Ledger) -> Result<(), LedgerError> {
        if ledger.history_identity() != self.history {
            return Err(LedgerError::ContextMismatch);
        }
        ledger.fixed_save_proposer_publication(&self.publication)
    }
}
pub(crate) struct Flight {
    owner: Arc<Barriers>,
    _lease: Arc<crate::store::lease::Lease>,
    read: ProtocolRead<()>,
    live: Weak<()>,
    authority: crate::socket::hub::Authority,
    generation: u64,
    sequence: Sequence,
    public: Option<PublicPublication>,
    lane: Option<journal_worker::Reservation>,
    pending: Option<(Request, Journal, Proposal, journal_worker::Pending)>,
    finished: bool,
    #[cfg(test)]
    revoke_before_dispatch: bool,
}
impl Ledger {
    pub(crate) fn prepare_proposer_publication(
        &self,
        publication: Publication,
        lane: journal_worker::Reservation,
        live: Weak<()>,
        authority: crate::socket::hub::Authority,
    ) -> Result<Flight, Error> {
        let (p, _, _, _) = self.proposer_publication_bytes(&publication)?;
        let state = self
            .proposal_lifecycle(&Txid::from_byte_array(p.txid))?
            .ok_or(Error::Closed)?;
        if live.upgrade().is_none()
            || !authority.is_current()
            || !state.permits_dispatch()
            || state.chain_suppressed
        {
            return Err(Error::Closed);
        }
        if !self.musig2_chain_fresh(&Txid::from_byte_array(p.txid)) {
            return Err(Error::Chain);
        }
        Ok(Flight {
            owner: self.barriers.clone(),
            _lease: self.store.lease.clone(),
            read: self.protocol_read(|_| Ok(()))?,
            live,
            authority,
            generation: state.generation,
            sequence: Sequence::new(),
            public: Some(PublicPublication {
                history: self.history_identity(),
                publication,
            }),
            lane: Some(lane),
            pending: None,
            finished: false,
            #[cfg(test)]
            revoke_before_dispatch: false,
        })
    }
}
impl Flight {
    #[cfg(test)]
    pub(crate) fn revoke_before_dispatch(&mut self) {
        self.revoke_before_dispatch = true;
    }
    pub(crate) fn ready(&mut self) -> bool {
        self.pending.as_mut().is_none_or(|(_, _, _, p)| p.ready())
    }
    pub(crate) fn take_public(&mut self) -> Option<PublicPublication> {
        self.public.take()
    }
    #[cfg(test)]
    pub(crate) fn action(&self) -> Option<Action> {
        self.pending.as_ref().map(|(r, _, _, _)| r.action())
    }
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> Vec<u8> {
        self.public.as_ref().unwrap().publication.encode()
    }
    pub(crate) fn poll(&mut self, ledger: &mut Ledger) -> Poll<Result<(), Error>> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) || self.finished {
            return Poll::Ready(Err(Error::Binding));
        }
        match self.step(ledger) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(())) => {
                self.finished = true;
                self.public = None;
                self.lane = None;
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                self.finished = true;
                self.lane = None;
                ledger.require_reopen();
                Poll::Ready(Err(error))
            }
        }
    }
    fn step(&mut self, ledger: &mut Ledger) -> Result<Poll<()>, Error> {
        let live = self.live.upgrade().filter(|_| self.authority.is_current());
        if live.is_none() {
            self.sequence.stop();
        }
        if let Some((_, _, _, pending)) = &mut self.pending {
            let result = match pending.poll() {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(r) => r?,
            };
            let (request, record, expected, _) = self.pending.take().ok_or(Error::Binding)?;
            self.read.before_append_completion(ledger)?;
            let receipt = result.receipt?;
            if !receipt.is_preparation_record(&record) {
                return Err(Error::Binding);
            }
            ledger.complete_journal_append(receipt)?;
            if ledger.fixed_proposer(expected.id)? != expected {
                return Err(Error::Binding);
            }
            #[cfg(any(test, feature = "test-support"))]
            match request.action() {
                Action::Originals => crate::table::cut::Cut::FixedProposerOriginals.reached(),
                Action::Release => crate::table::cut::Cut::FixedProposerReleased.reached(),
            }
            self.lane = Some(result.lane);
            self.read = ledger.protocol_read(|_| Ok(()))?;
            return self.advance(request);
        }
        if live.is_none() {
            return Ok(Poll::Ready(()));
        }
        self.read.current(ledger)?;
        let public = self.public.as_ref().ok_or(Error::Binding)?;
        if public.history != ledger.history_identity() {
            return Err(Error::Binding);
        }
        let (p, blobs, reference, bytes) =
            ledger.proposer_publication_bytes(&public.publication)?;
        let state = ledger
            .proposal_lifecycle(&Txid::from_byte_array(p.txid))?
            .ok_or(Error::Closed)?;
        if state.generation != self.generation
            || !state.permits_dispatch()
            || state.chain_suppressed
        {
            return Err(Error::Closed);
        }
        if !ledger.musig2_chain_fresh(&Txid::from_byte_array(p.txid)) {
            return Err(Error::Chain);
        }
        let request = self.sequence.request().map_err(|_| Error::Binding)?;
        let action = request.action();
        let record = match action {
            Action::Originals => {
                if p.originals.is_some() {
                    blobs.read(&reference)?;
                    return self.advance(request);
                }
                Record::Publication {
                    id: p.id,
                    originals: reference,
                }
            }
            Action::Release => {
                ledger.fixed_read(p.manifest.as_ref().ok_or(Error::Binding)?)?;
                ledger.fixed_read(p.originals.as_ref().ok_or(Error::Binding)?)?;
                if p.released.is_some() {
                    return self.advance(request);
                }
                Record::Released {
                    id: p.id,
                    generation: self.generation,
                }
            }
        };
        let record = Journal::FixedAct(fixed_acts::Record::Proposer(record));
        let expected = ledger.with_journal_index(|index| {
            let mut projected = index.preview(std::slice::from_ref(&record));
            projected
                .absorb(record.clone())
                .ok_or(LedgerError::ContextMismatch)?;
            projected
                .fixed_acts
                .proposers
                .entries
                .get(&p.id)
                .cloned()
                .ok_or(LedgerError::ContextMismatch)
        })?;
        ledger.reserve_journal_records(std::slice::from_ref(&record))?;
        let mut append =
            ledger.prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?;
        if action == Action::Originals {
            append = append.with_proposer_publication_blob(blobs, bytes)?;
        }
        #[cfg(test)]
        if std::mem::take(&mut self.revoke_before_dispatch) {
            self.authority.revoke();
        }
        let lane = self.lane.take().ok_or(Error::Binding)?;
        // Serialize revocation with the nonblocking handoff, after all metadata
        // and file preparation. No durable work runs under the capability gate.
        // A refused prepared append requires reopen; it never grants a retry.
        let pending = crate::socket::hub::Authority::with_current(&[&self.authority], || {
            lane.dispatch(append)
        })
        .ok_or(Error::Closed)?;
        self.pending = Some((request, record, expected, pending));
        Ok(Poll::Pending)
    }
    fn advance(&mut self, request: Request) -> Result<Poll<()>, Error> {
        match self.sequence.apply(request.complete()) {
            Ok(true) | Err(SequenceError::Closed) => Ok(Poll::Ready(())),
            Ok(false) => Ok(Poll::Pending),
            Err(_) => Err(Error::Binding),
        }
    }
}
