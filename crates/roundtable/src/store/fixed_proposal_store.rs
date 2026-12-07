//! Proposer F1 -> immutable plan -> one saved public result.
use super::*;
use crate::motion::signing_context::{Checked, PreparedProposal};
use crate::store::{
    fixed_acts::{Authority, Record as Fixed},
    fixed_proposals::{Proposal, Record},
    proposal_journal::Record as Journal,
    signing_blobs::{BlobRef, Kind},
};

// Public storage facts only; neither form conveys private signing permission.
#[expect(
    clippy::large_enum_variant,
    reason = "One original proposal is retained while selecting existing versus new work; no array of variants is allocated."
)]
enum ProposerInput {
    Existing(Proposal),
    New {
        id: [u8; 32],
        txid: Txid,
        body: Vec<u8>,
        auth: crate::store::proposals::ExactAuthorization,
    },
}
#[expect(
    clippy::large_enum_variant,
    reason = "The exact staged or existing proposal is moved through one durable operation without allocating on completion."
)]
pub(super) enum ProposerWrite {
    Existing(Proposal),
    Staged {
        record: Journal,
        blobs: crate::store::signing_blobs::Blobs,
        bytes: Vec<u8>,
    },
}

fn invalid() -> LedgerError {
    LedgerError::ContextMismatch
}
impl Ledger {
    pub(crate) fn fixed_waiting_proposer_host(
        &self,
        plan: &PreparedProposal,
    ) -> Result<[u8; 32], LedgerError> {
        let txid = plan.txid().map_err(|_| invalid())?;
        let p = self.fixed_payment(&txid)?.ok_or_else(invalid)?;
        let auth = self.exact_authorization(&txid)?.ok_or_else(invalid)?;
        let c = self.fixed_capacity(&txid)?.ok_or_else(invalid)?;
        let mut points = bitcoin::Psbt::deserialize(
            &crate::motion::sign_protocol::Manifest::decode(&plan.encode().map_err(|_| invalid())?)
                .map_err(|_| invalid())?
                .proposal
                .psbt,
        )
        .map_err(|_| invalid())?
        .unsigned_tx
        .input
        .into_iter()
        .map(|i| i.previous_output)
        .collect::<Vec<_>>();
        points.sort_unstable();
        if self.fixed_work_closed(&txid)?
            || p.completion.is_some()
            || p.private_work_retired
            || auth.recovered
            || auth.state == LatchState::Released
            || auth.outpoints != points
            || p.seat != plan.profile().proposer
            || c.author != p.seat
            || p.wallet != plan.profile().wallet
            || p.configuration != plan.profile().configuration
            || auth.baseline_commitment != plan.baseline()
            || p.baseline != plan.baseline()
            || auth.review_commitment != plan.review().map_err(|_| invalid())?
            || c.assigned.contains_key(&p.seat)
        {
            return Err(invalid());
        }
        p.proposer_host.ok_or_else(invalid)
    }
    /// Positive authenticated own originals can supply the public template
    /// missing from waiting F1. Stage every public file before host binding.
    pub(crate) fn fixed_stage_waiting_recovery(
        &mut self,
        plan: &PreparedProposal,
        signed: &Checked,
        originals: &[u8],
    ) -> Result<(), LedgerError> {
        self.fixed_waiting_proposer_host(plan)?;
        if !plan.matches(signed) {
            return Err(invalid());
        }
        let txid = plan.txid().map_err(|_| invalid())?;
        let c = self.fixed_capacity(&txid)?.ok_or_else(invalid)?;
        let owner = c.owner(plan.profile().proposer);
        let blobs = self.signing_blobs(false)?;
        let items = [
            (
                Kind::FixedProposerPlan,
                plan.encode().map_err(|_| invalid())?,
            ),
            (
                Kind::FixedProposedManifest,
                signed.manifest().encode().map_err(|_| invalid())?,
            ),
            (Kind::FixedProposerOriginals, originals.to_vec()),
        ];
        for (kind, body) in items {
            let (reference, bytes) = blobs.encode(owner, kind, &body)?;
            if blobs.read(&reference).is_ok() {
                continue;
            }
            if blobs.read_candidate(&reference, true).is_ok() {
                blobs.adopt_slot(&reference)?;
                continue;
            }
            blobs.reset_unreferenced_owned(owner, &[kind])?;
            if blobs.install(&reference, &bytes).is_err() {
                self.require_reopen();
                return Err(LedgerError::ReopenRequired);
            }
            #[cfg(any(test, feature = "test-support"))]
            match kind {
                Kind::FixedProposedManifest => {
                    crate::table::cut::Cut::FixedRecoveredManifest.reached()
                }
                Kind::FixedProposerOriginals => {
                    crate::table::cut::Cut::FixedRecoveredOriginals.reached()
                }
                _ => {}
            }
        }
        Ok(())
    }
    pub(crate) fn fixed_stage_recovered_proposal(
        &mut self,
        plan: &PreparedProposal,
        signed: &Checked,
        originals: &[u8],
    ) -> Result<(), LedgerError> {
        let p = self.fixed_proposer(plan.id().map_err(|_| invalid())?)?;
        self.fixed_check_proposer(&p)?;
        if !plan.matches(signed)
            || self.fixed_read(&p.plan)? != plan.encode().map_err(|_| invalid())?
            || p.manifest_id.is_some_and(|id| id != signed.id())
        {
            return Err(invalid());
        }
        let blobs = self.signing_blobs(false)?;
        let (manifest, body) = blobs.encode(
            p.plan.execution,
            Kind::FixedProposedManifest,
            &signed.manifest().encode().map_err(|_| invalid())?,
        )?;
        let (publication, bytes) =
            blobs.encode(p.plan.execution, Kind::FixedProposerOriginals, originals)?;
        if p.manifest.as_ref().is_some_and(|old| old != &manifest)
            || p.originals.as_ref().is_some_and(|old| old != &publication)
        {
            return Err(invalid());
        }
        // Reinstall only these independently verified, exact public bytes.
        // The immutable allocation template is never replaced or recreated.
        for (reference, data) in [
            (&manifest, body.as_slice()),
            (&publication, bytes.as_slice()),
        ] {
            if blobs.read(reference).is_ok() {
                continue;
            }
            if blobs.read_candidate(reference, true).is_ok() {
                blobs.adopt_slot(reference)?;
                continue;
            }
            blobs.reset_unreferenced_owned(p.plan.execution, &[reference.kind])?;
            if blobs.install(reference, data).is_err() {
                self.require_reopen();
                return Err(LedgerError::ReopenRequired);
            }
            #[cfg(any(test, feature = "test-support"))]
            match reference.kind {
                Kind::FixedProposedManifest => {
                    crate::table::cut::Cut::FixedRecoveredManifest.reached()
                }
                Kind::FixedProposerOriginals => {
                    crate::table::cut::Cut::FixedRecoveredOriginals.reached()
                }
                _ => {}
            }
        }
        Ok(())
    }
    pub(crate) fn fixed_recover_proposed(
        &mut self,
        plan: &PreparedProposal,
        signed: &Checked,
        recovery: &crate::table::fixed_proposing::RecoveredPublication,
    ) -> Result<(), LedgerError> {
        let id = plan.id().map_err(|_| invalid())?;
        let p = self.fixed_proposer(id)?;
        self.fixed_check_proposer(&p)?;
        if !recovery.matches(id, signed.id())
            || !plan.matches(signed)
            || self.fixed_read(&p.plan)? != plan.encode().map_err(|_| invalid())?
        {
            return Err(invalid());
        }
        let blobs = self.signing_blobs(false)?;
        let (manifest, _) = blobs.encode(
            p.plan.execution,
            Kind::FixedProposedManifest,
            &signed.manifest().encode().map_err(|_| invalid())?,
        )?;
        let (originals, _) = blobs.encode(
            p.plan.execution,
            Kind::FixedProposerOriginals,
            &recovery.encode(),
        )?;
        blobs.read(&manifest)?;
        blobs.read(&originals)?;
        if let Some(held) = &p.originals {
            return if *held == originals && p.manifest.as_ref() == Some(&manifest) {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        let record = Record::Recovered {
            id,
            manifest_id: signed.id(),
            manifest,
            originals,
        };
        self.reserve_journal_records(&[Journal::FixedAct(Fixed::Proposer(record.clone()))])?;
        self.fixed_proposer_record(record)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedRecoveredRecord.reached();
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn fixed_test_proposed_orphan(
        &self,
        plan: &PreparedProposal,
        signed: &Checked,
        staged: bool,
    ) -> Result<(), LedgerError> {
        let id = plan.id().map_err(|_| invalid())?;
        if !plan.matches(signed) {
            return Err(invalid());
        }
        let body = signed.manifest().encode().map_err(|_| invalid())?;
        let blobs = self.signing_blobs(false)?;
        let owner = self.fixed_proposer(id)?.plan.execution;
        let (reference, bytes) = blobs.encode(owner, Kind::FixedProposedManifest, &body)?;
        if staged {
            use std::io::{Seek, SeekFrom, Write};
            let name = format!(
                "{}.{}",
                crate::socket::event::lower_hex(&owner),
                Kind::FixedProposedManifest as u8
            );
            let mut f = crate::os::fs::OpenOptions::new()
                .write(true)
                .open(self.signing_path.join("slots").join(name))
                .map_err(|_| LedgerError::Io)?;
            f.seek(SeekFrom::Start(0)).map_err(|_| LedgerError::Io)?;
            f.write_all(&bytes).map_err(|_| LedgerError::Io)?;
            f.sync_all().map_err(|_| LedgerError::Io)
        } else {
            blobs.install(&reference, &bytes)
        }
    }
    pub(crate) fn fixed_proposer_for_payment(
        &self,
        txid: &Txid,
        seat: u8,
    ) -> Result<Option<Proposal>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .proposers
                .bindings
                .get(&(txid.to_byte_array(), seat))
                .and_then(|id| i.fixed_acts.proposers.entries.get(id))
                .cloned())
        })
    }
    pub(crate) fn fixed_proposer(&self, id: [u8; 32]) -> Result<Proposal, LedgerError> {
        self.with_journal_index(|i| {
            i.fixed_acts
                .proposers
                .entries
                .get(&id)
                .cloned()
                .ok_or_else(invalid)
        })
    }
    pub(crate) fn fixed_check_proposer(&self, p: &Proposal) -> Result<(), LedgerError> {
        if self.fixed_work_closed(&Txid::from_byte_array(p.txid))? {
            return Err(LedgerError::ProposalClosed);
        }
        let a = self
            .exact_authorization(&Txid::from_byte_array(p.txid))?
            .ok_or_else(invalid)?;
        if a.recovered
            || a.state == LatchState::Released
            || a.baseline_commitment != p.authority.baseline
            || a.review_commitment != p.authority.review
            || a.incarnation != p.authority.incarnation
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn fixed_prepare_proposer(
        &mut self,
        plan: &PreparedProposal,
        host_binding: [u8; 32],
    ) -> Result<Proposal, LedgerError> {
        self.fixed_prepare_proposer_inner(plan, None, host_binding)
    }
    /// Install all public plan bytes before committing consent and allocations
    /// in one journal frame. A torn frame grants neither effect.
    pub(crate) fn fixed_authorize_proposer(
        &mut self,
        plan: &PreparedProposal,
        authorization: &crate::store::proposals::ExactAuthorization,
        host_binding: [u8; 32],
    ) -> Result<Proposal, LedgerError> {
        let auth = self.checked_local_authorization(authorization)?;
        if self.exact_authorization(&auth.txid)?.is_some()
            || auth.recovered
            || auth.state != LatchState::Signing
        {
            return Err(invalid());
        }
        self.fixed_prepare_proposer_inner(plan, Some(auth), host_binding)
    }
    fn fixed_prepare_proposer_inner(
        &mut self,
        plan: &PreparedProposal,
        authorization: Option<crate::store::proposals::ExactAuthorization>,
        host_binding: [u8; 32],
    ) -> Result<Proposal, LedgerError> {
        let input = self.fixed_proposer_input(plan, &authorization, host_binding)?;
        if let ProposerInput::New { txid, .. } = &input {
            if self.fixed_capacity(txid)?.is_none() {
                self.fixed_prepare_signing_payment(
                    *txid,
                    plan.profile(),
                    plan.baseline(),
                    plan.profile().proposer,
                )?;
            }
        }
        match self.fixed_proposer_write(plan, authorization, host_binding, input)? {
            ProposerWrite::Existing(p) => Ok(p),
            ProposerWrite::Staged {
                record,
                blobs,
                bytes,
            } => {
                let reference = proposer_reference(&record)?;
                self.reserve_journal_records(std::slice::from_ref(&record))?;
                if blobs
                    .install(reference, &bytes)
                    .and_then(|()| {
                        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
                    })
                    .is_err()
                {
                    self.require_reopen();
                    return Err(LedgerError::ReopenRequired);
                }
                self.approved_headers
                    .insert(plan.txid().map_err(|_| invalid())?);
                self.fixed_proposer(plan.id().map_err(|_| invalid())?)
            }
        }
    }
    fn fixed_proposer_input(
        &self,
        plan: &PreparedProposal,
        authorization: &Option<crate::store::proposals::ExactAuthorization>,
        host_binding: [u8; 32],
    ) -> Result<ProposerInput, LedgerError> {
        self.check_durable()?;
        if host_binding == [0; 32] {
            return Err(invalid());
        }
        let id = plan.id().map_err(|_| invalid())?;
        let txid = plan.txid().map_err(|_| invalid())?;
        let body = plan.encode().map_err(|_| invalid())?;
        if let Some(p) =
            self.with_journal_index(|i| Ok(i.fixed_acts.proposers.entries.get(&id).cloned()))?
        {
            self.fixed_check_proposer(&p)?;
            if p.host_binding != host_binding
                || p.facts != plan.facts()
                || self.fixed_read(&p.plan)? != body
            {
                return Err(invalid());
            }
            return Ok(ProposerInput::Existing(p));
        }
        let auth = authorization
            .clone()
            .or(self.exact_authorization(&txid)?)
            .ok_or_else(invalid)?;
        let parsed =
            crate::motion::sign_protocol::Manifest::decode(&body).map_err(|_| invalid())?;
        let mut points = bitcoin::Psbt::deserialize(&parsed.proposal.psbt)
            .map_err(|_| invalid())?
            .unsigned_tx
            .input
            .into_iter()
            .map(|i| i.previous_output)
            .collect::<Vec<_>>();
        points.sort_unstable();
        if auth.txid != txid
            || auth.outpoints != points
            || auth.recovered
            || !matches!(auth.state, LatchState::Signing | LatchState::Signed)
            || auth.baseline_commitment != plan.baseline()
            || auth.review_commitment != plan.review().map_err(|_| invalid())?
            || self.current_configuration_id()? != Some(plan.profile().configuration)
        {
            return Err(invalid());
        }
        Ok(ProposerInput::New {
            id,
            txid,
            body,
            auth,
        })
    }

    /// Candidate only: capacity and child-slot duties must already be complete.
    /// The async caller pins the original revision and validates its exact receipt.
    pub(super) fn prepare_proposer_write(
        &self,
        plan: &PreparedProposal,
        authorization: Option<crate::store::proposals::ExactAuthorization>,
        host_binding: [u8; 32],
    ) -> Result<ProposerWrite, LedgerError> {
        let input = self.fixed_proposer_input(plan, &authorization, host_binding)?;
        self.fixed_proposer_write(plan, authorization, host_binding, input)
    }
    fn fixed_proposer_write(
        &self,
        plan: &PreparedProposal,
        authorization: Option<crate::store::proposals::ExactAuthorization>,
        host_binding: [u8; 32],
        input: ProposerInput,
    ) -> Result<ProposerWrite, LedgerError> {
        let (id, txid, body, auth) = match input {
            ProposerInput::Existing(p) => return Ok(ProposerWrite::Existing(p)),
            ProposerInput::New {
                id,
                txid,
                body,
                auth,
            } => (id, txid, body, auth),
        };
        let capacity = match self.fixed_capacity(&txid)? {
            Some(c)
                if c.wallet == plan.profile().wallet
                    && c.configuration == plan.profile().configuration
                    && c.author == plan.profile().proposer =>
            {
                c
            }
            Some(_) => return Err(invalid()),
            None => return Err(invalid()),
        };
        let owner = capacity.owner(plan.profile().proposer);
        if authorization.is_none()
            && self.fixed_payment(&txid)?.and_then(|p| p.proposer_host) != Some(host_binding)
        {
            return Err(invalid());
        }
        let blobs = self.signing_blobs(true)?;
        let (reference, bytes) = blobs.encode(owner, Kind::FixedProposerPlan, &body)?;
        let record = Record::Prepared {
            id,
            txid: txid.to_byte_array(),
            seat: plan.profile().proposer,
            facts: plan.facts(),
            payment_facts: plan.payment_facts(),
            host_binding,
            authority: Authority {
                baseline: auth.baseline_commitment,
                review: auth.review_commitment,
                incarnation: auth.incarnation,
            },
            plan: reference.clone(),
            allocations: plan.allocations().map_err(|_| invalid())?,
        };
        let protected = match &authorization {
            Some(auth) => Journal::FixedProposerAuthorization {
                authorization: auth.clone(),
                prepared: Box::new(record.clone()),
            },
            None => Journal::FixedAct(Fixed::Proposer(record.clone())),
        };
        Ok(ProposerWrite::Staged {
            record: protected,
            blobs,
            bytes,
        })
    }
    /// Stage verified public bytes before binding their digest on the host.
    /// This creates no Produced/release authority by itself.
    pub(super) fn proposed_bytes(
        &self,
        plan: &PreparedProposal,
        signed: &Checked,
    ) -> Result<
        (
            Proposal,
            crate::store::signing_blobs::Blobs,
            BlobRef,
            Vec<u8>,
        ),
        LedgerError,
    > {
        let id = plan.id().map_err(|_| invalid())?;
        let p = self.fixed_proposer(id)?;
        self.fixed_check_proposer(&p)?;
        if !plan.matches(signed)
            || p.facts != plan.facts()
            || p.allocations != plan.allocations().map_err(|_| invalid())?
            || self.fixed_read(&p.plan)? != plan.encode().map_err(|_| invalid())?
        {
            return Err(invalid());
        }
        let blobs = self.signing_blobs(false)?;
        let (reference, bytes) = blobs.encode(
            p.plan.execution,
            Kind::FixedProposedManifest,
            &signed.manifest().encode().map_err(|_| invalid())?,
        )?;
        if p.manifest.as_ref().is_some_and(|r| r != &reference) {
            return Err(invalid());
        }
        Ok((p, blobs, reference, bytes))
    }
    pub(crate) fn fixed_stage_proposed(
        &mut self,
        plan: &PreparedProposal,
        signed: &Checked,
    ) -> Result<(), LedgerError> {
        let (p, blobs, reference, bytes) = self.proposed_bytes(plan, signed)?;
        if blobs.read(&reference).is_ok() {
            return Ok(());
        }
        if blobs.read_candidate(&reference, true).is_ok() {
            return blobs.adopt_slot(&reference);
        }
        blobs.reset_unreferenced_owned(p.plan.execution, &[Kind::FixedProposedManifest])?;
        if blobs.install(&reference, &bytes).is_err() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(())
    }

    pub(crate) fn fixed_save_proposed(
        &mut self,
        plan: &PreparedProposal,
        signed: &Checked,
        binding: &crate::table::fixed_proposing::BoundManifest,
    ) -> Result<Proposal, LedgerError> {
        let (p, blobs, manifest, bytes) = self.proposed_bytes(plan, signed)?;
        let id = p.id;
        if !binding.matches(id, signed.id(), p.host_binding) {
            return Err(invalid());
        }
        if let Some(reference) = &p.manifest {
            blobs.read(reference)?;
            return Ok(p);
        }
        let record = Record::Produced {
            id,
            manifest_id: signed.id(),
            manifest: manifest.clone(),
        };
        self.reserve_journal_records(&[Journal::FixedAct(Fixed::Proposer(record.clone()))])?;
        // A valid installed orphan is already the desired result. Staged
        // orphans are adopted by the verified recovery operation below.
        if blobs.read(&manifest).is_err() {
            blobs.reset_unreferenced_owned(p.plan.execution, &[Kind::FixedProposedManifest])?;
        }
        if blobs
            .install(&manifest, &bytes)
            .and_then(|()| self.fixed_proposer_record(record))
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::proposer::saved(p.seat, id, signed.id());
        self.fixed_proposer(id)
    }
    pub(crate) fn fixed_proposed_candidates(
        &self,
        id: [u8; 32],
    ) -> Result<Vec<(BlobRef, bool)>, LedgerError> {
        let p = self.fixed_proposer(id)?;
        if p.manifest.is_some() {
            return Ok(Vec::new());
        }
        Ok(self
            .signing_blobs(false)?
            .candidates()?
            .into_iter()
            .filter(|(r, _)| {
                r.execution == p.plan.execution && r.kind == Kind::FixedProposedManifest
            })
            .collect())
    }
    pub(crate) fn fixed_read_proposed_candidate(
        &self,
        r: &BlobRef,
        staged: bool,
    ) -> Result<Vec<u8>, LedgerError> {
        if r.kind != Kind::FixedProposedManifest {
            return Err(invalid());
        }
        self.signing_blobs(false)?.read_candidate(r, staged)
    }
    pub(crate) fn fixed_publication_candidates(
        &self,
        id: [u8; 32],
    ) -> Result<Vec<(BlobRef, bool)>, LedgerError> {
        let p = self.fixed_proposer(id)?;
        if p.originals.is_some() {
            return Ok(Vec::new());
        }
        Ok(self
            .signing_blobs(false)?
            .candidates()?
            .into_iter()
            .filter(|(r, _)| {
                r.execution == p.plan.execution && r.kind == Kind::FixedProposerOriginals
            })
            .collect())
    }
    pub(crate) fn fixed_read_publication_candidate(
        &self,
        r: &BlobRef,
        staged: bool,
    ) -> Result<Vec<u8>, LedgerError> {
        if r.kind != Kind::FixedProposerOriginals {
            return Err(invalid());
        }
        self.signing_blobs(false)?.read_candidate(r, staged)
    }
    pub(super) fn proposer_publication_bytes(
        &self,
        publication: &crate::table::fixed_proposing::Publication,
    ) -> Result<
        (
            Proposal,
            crate::store::signing_blobs::Blobs,
            BlobRef,
            Vec<u8>,
        ),
        LedgerError,
    > {
        let p = self.fixed_proposer(publication.id())?;
        self.fixed_check_proposer(&p)?;
        if p.manifest.is_none() {
            return Err(invalid());
        }
        let blobs = self.signing_blobs(false)?;
        let (reference, bytes) = blobs.encode(
            p.plan.execution,
            Kind::FixedProposerOriginals,
            &publication.encode(),
        )?;
        if p.originals.as_ref().is_some_and(|r| r != &reference) {
            return Err(invalid());
        }
        Ok((p, blobs, reference, bytes))
    }
    pub(crate) fn fixed_save_proposer_publication(
        &mut self,
        publication: &crate::table::fixed_proposing::Publication,
    ) -> Result<(), LedgerError> {
        let (p, blobs, originals, bytes) = self.proposer_publication_bytes(publication)?;
        if p.originals.is_some() {
            blobs.read(&originals)?;
            return Ok(());
        }
        let record = Record::Publication {
            id: p.id,
            originals: originals.clone(),
        };
        self.reserve_journal_records(&[Journal::FixedAct(Fixed::Proposer(record.clone()))])?;
        if blobs
            .install_proposer_originals(&originals, &bytes)
            .and_then(|()| self.fixed_proposer_record(record))
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(())
    }
    pub(crate) fn fixed_release_proposer(
        &mut self,
        id: [u8; 32],
        generation: u64,
    ) -> Result<(), LedgerError> {
        let p = self.fixed_proposer(id)?;
        self.fixed_check_proposer(&p)?;
        if p.released.is_some() {
            return Ok(());
        }
        self.fixed_read(p.manifest.as_ref().ok_or_else(invalid)?)?;
        self.fixed_read(p.originals.as_ref().ok_or_else(invalid)?)?;
        self.fixed_proposer_record(Record::Released { id, generation })
    }
    pub(crate) fn fixed_proposer_artifact_projected(
        &self,
        id: [u8; 32],
        logical: [u8; 32],
    ) -> Result<bool, LedgerError> {
        let p = self.fixed_proposer(id)?;
        let generation = 1u64;
        self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM retained_artifacts r
            JOIN musig2_delivery d ON d.logical=r.logical_id JOIN local_delivery_consumption c ON c.event_id=d.event
            WHERE r.logical_id=?1 AND r.txid=?2 AND c.scope=?3 AND c.generation=?4 AND c.txid=?2)",
            rusqlite::params![logical.as_slice(),p.txid.as_slice(),p.plan.execution.as_slice(),generation],|r|r.get(0)).map_err(|_|LedgerError::Io)
    }
    pub(crate) fn fixed_enqueue_proposer(
        &mut self,
        id: [u8; 32],
        row: OutboxRow<'_>,
        a: &RetainedArtifact,
        now: u64,
    ) -> Result<(), LedgerError> {
        let p = self.fixed_proposer(id)?;
        self.fixed_check_proposer(&p)?;
        let txid = Txid::from_byte_array(p.txid);
        if p.released.is_none() || a.txid != txid {
            return Err(invalid());
        }
        let bytes = self.fixed_read(p.originals.as_ref().ok_or_else(invalid)?)?;
        let originals =
            crate::table::fixed_proposing::decode_originals(&bytes).map_err(|_| invalid())?;
        if !originals.contains(&a.seal_json) {
            return Err(invalid());
        }
        let state = self.proposal_lifecycle(&txid)?.ok_or_else(invalid)?;
        if !state.permits_dispatch() || state.chain_suppressed {
            return Err(LedgerError::ProposalClosed);
        }
        self.enqueue_contribution_wrap_scoped(&txid, row, a, now, Some(p.plan.execution))
    }

    fn fixed_proposer_record(&mut self, record: Record) -> Result<(), LedgerError> {
        let record = Journal::FixedAct(Fixed::Proposer(record));
        self.reserve_journal_records(&[record.clone()])?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
    }
}

pub(super) fn proposer_reference(record: &Journal) -> Result<&BlobRef, LedgerError> {
    let proposer = match record {
        Journal::FixedAct(Fixed::Proposer(record)) => record,
        Journal::FixedProposerAuthorization { prepared, .. } => prepared.as_ref(),
        _ => return Err(invalid()),
    };
    match proposer {
        Record::Prepared { plan, .. } if plan.kind == Kind::FixedProposerPlan => Ok(plan),
        _ => Err(invalid()),
    }
}
