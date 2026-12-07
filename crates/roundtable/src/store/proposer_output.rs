//! Exact public proposer output across file, host-fence and journal completion.
//! No private key, secret nonce or permission to compute crosses these waits.
use super::*;
use crate::{
    motion::signing_context::{Checked, PreparedProposal},
    store::{
        fixed_acts,
        fixed_proposals::{Proposal, Record},
        proposal_journal::Record as Journal,
        signing_blobs::{BlobRef, Blobs},
    },
    table::{fixed_proposing, fixed_signing::Error, nonce_marker::NonceMarker},
};
use std::task::Poll;

impl Ledger {
    pub(crate) fn proposer_output_read(&self) -> Result<ProtocolRead<()>, LedgerError> {
        self.protocol_read(|_| Ok(()))
    }
}

pub(crate) struct PublicOutput {
    history: [u8; 32],
    plan: PreparedProposal,
    signed: Checked,
    marker: Option<Arc<dyn NonceMarker>>,
}
impl PublicOutput {
    pub(crate) fn new(
        ledger: &Ledger,
        plan: PreparedProposal,
        signed: Checked,
        marker: Option<Arc<dyn NonceMarker>>,
    ) -> Self {
        Self {
            history: ledger.history_identity(),
            plan,
            signed,
            marker,
        }
    }
    fn validate(&self, ledger: &Ledger) -> Result<(), LedgerError> {
        if ledger.history_identity() != self.history {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(())
    }
    /// Explicit same-history recovery of exact public bytes. No signing callback
    /// exists here. Saved output is recognized before asking the host to bind.
    pub(crate) fn reconcile(&self, ledger: &mut Ledger) -> Result<(), Error> {
        self.validate(ledger)?;
        let (p, blobs, reference, _) = ledger.proposed_bytes(&self.plan, &self.signed)?;
        if p.manifest.is_some() {
            blobs.read(&reference)?;
            return Ok(());
        }
        ledger.fixed_stage_proposed(&self.plan, &self.signed)?;
        let bound = fixed_proposing::bind_with_marker(
            ledger,
            &self.plan,
            &self.signed,
            self.marker.as_deref(),
        )?;
        ledger.fixed_save_proposed(&self.plan, &self.signed, &bound)?;
        Ok(())
    }
}

pub(crate) struct FileStage {
    owner: Arc<Barriers>,
    _lease: Arc<crate::store::lease::Lease>,
    blobs: Blobs,
    reference: BlobRef,
    bytes: Vec<u8>,
    witness: Arc<()>,
}
pub(crate) struct FileReceipt {
    stage: FileStage,
}
impl FileStage {
    pub(crate) fn write(self) -> Result<FileReceipt, LedgerError> {
        let install = (|| {
            if self.blobs.read(&self.reference).is_ok() {
                return Ok(());
            }
            if self.blobs.read_candidate(&self.reference, true).is_ok() {
                return self.blobs.adopt_slot(&self.reference);
            }
            self.blobs
                .reset_unreferenced_owned(self.reference.execution, &[self.reference.kind])?;
            self.blobs.install(&self.reference, &self.bytes)
        })();
        install.map_err(|_| LedgerError::ReopenRequired)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedProposerStaged.reached();
        Ok(FileReceipt { stage: self })
    }
}
impl FileReceipt {
    fn complete(self, ledger: &mut Ledger, read: &ProtocolRead<()>) -> Result<(), LedgerError> {
        if !Arc::ptr_eq(&self.stage.owner, &ledger.barriers)
            || !ledger.journal_pending
            || ledger.poisoned.get()
            || !std::sync::Weak::ptr_eq(
                &ledger.journal_pending_owner,
                &Arc::downgrade(&self.stage.witness),
            )
        {
            return Err(LedgerError::ContextMismatch);
        }
        read.before_append_completion(ledger)?;
        ledger.journal_pending = false;
        read.current(ledger)?;
        ledger.barriers.charge();
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Phase {
    Files,
    Binding,
    Journal,
}
/// Once computation returned, these are owed public persistence duties even if
/// the application closes. Completion cannot publish or start private work.
pub(crate) struct Flight {
    owner: Arc<Barriers>,
    _lease: Arc<crate::store::lease::Lease>,
    read: ProtocolRead<()>,
    public: Option<PublicOutput>,
    phase: Phase,
    lane: Option<journal_worker::Reservation>,
    files: Option<journal_worker::ProposerPending>,
    journal: Option<(Journal, Proposal, journal_worker::Pending)>,
    binding: Option<fixed_proposing::BoundManifest>,
    finished: bool,
}
impl Flight {
    pub(crate) fn new(
        ledger: &Ledger,
        read: ProtocolRead<()>,
        public: PublicOutput,
        lane: journal_worker::Reservation,
    ) -> Self {
        Self {
            owner: ledger.barriers.clone(),
            _lease: ledger.store.lease.clone(),
            read,
            public: Some(public),
            phase: Phase::Files,
            lane: Some(lane),
            files: None,
            journal: None,
            binding: None,
            finished: false,
        }
    }
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> Vec<u8> {
        self.public
            .as_ref()
            .unwrap()
            .signed
            .manifest()
            .encode()
            .unwrap()
    }
    pub(crate) fn take_public(&mut self) -> Option<PublicOutput> {
        self.public.take()
    }
    pub(crate) fn ready(&mut self) -> bool {
        if let Some(p) = &mut self.files {
            return p.ready();
        }
        if let Some((_, _, p)) = &mut self.journal {
            return p.ready();
        }
        true
    }
    #[cfg(test)]
    pub(crate) fn phase(&self) -> &'static str {
        match self.phase {
            Phase::Files => "files",
            Phase::Binding => "binding",
            Phase::Journal => "journal",
        }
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
        if let Some(pending) = &mut self.files {
            let outcome = match pending.poll() {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(r) => r?,
            };
            self.files = None;
            outcome.receipt?.complete(ledger, &self.read)?;
            self.lane = Some(outcome.lane);
            self.read = ledger.protocol_read(|_| Ok(()))?;
            self.phase = Phase::Binding;
            return Ok(Poll::Pending);
        }
        if let Some((_, _, pending)) = &mut self.journal {
            let outcome = match pending.poll() {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(r) => r?,
            };
            let (record, expected, _) = self.journal.take().ok_or(Error::Binding)?;
            self.read.before_append_completion(ledger)?;
            let receipt = outcome.receipt?;
            if !receipt.is_preparation_record(&record) {
                return Err(Error::Binding);
            }
            ledger.complete_journal_append(receipt)?;
            if ledger.fixed_proposer(expected.id)? != expected {
                return Err(Error::Binding);
            }
            #[cfg(any(test, feature = "test-support"))]
            {
                let public = self.public.as_ref().ok_or(Error::Binding)?;
                crate::table::cut::proposer::saved(expected.seat, expected.id, public.signed.id());
                crate::table::cut::Cut::FixedProposerSaved.reached();
            }
            return Ok(Poll::Ready(()));
        }
        self.read.current(ledger)?;
        let public = self.public.as_ref().ok_or(Error::Binding)?;
        public.validate(ledger)?;
        match self.phase {
            Phase::Files => {
                let (p, blobs, reference, bytes) =
                    ledger.proposed_bytes(&public.plan, &public.signed)?;
                if p.manifest.is_some() {
                    blobs.read(&reference)?;
                    return Ok(Poll::Ready(()));
                }
                let witness = Arc::new(());
                ledger.journal_pending = true;
                ledger.journal_pending_owner = Arc::downgrade(&witness);
                let stage = FileStage {
                    owner: self.owner.clone(),
                    _lease: ledger.store.lease.clone(),
                    blobs,
                    reference,
                    bytes,
                    witness,
                };
                self.files = Some(
                    self.lane
                        .take()
                        .ok_or(Error::Binding)?
                        .dispatch_proposer(stage),
                );
            }
            Phase::Binding => {
                self.binding = Some(fixed_proposing::bind_with_marker(
                    ledger,
                    &public.plan,
                    &public.signed,
                    public.marker.as_deref(),
                )?);
                self.phase = Phase::Journal;
            }
            Phase::Journal => {
                let (p, blobs, manifest, _) =
                    ledger.proposed_bytes(&public.plan, &public.signed)?;
                if !self
                    .binding
                    .as_ref()
                    .is_some_and(|b| b.matches(p.id, public.signed.id(), p.host_binding))
                {
                    return Err(Error::Binding);
                }
                blobs.read(&manifest)?;
                let record = Journal::FixedAct(fixed_acts::Record::Proposer(Record::Produced {
                    id: p.id,
                    manifest_id: public.signed.id(),
                    manifest,
                }));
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
                let append = ledger
                    .prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?;
                self.journal = Some((
                    record,
                    expected,
                    self.lane.take().ok_or(Error::Binding)?.dispatch(append),
                ));
            }
        }
        Ok(Poll::Pending)
    }
}
