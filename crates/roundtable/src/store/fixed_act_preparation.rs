//! Bounded public input for fixed-act preparation. These facts carry neither
//! consent nor private permission; an owned operation must retain its original
//! revision and recheck authority before admitting each effect.
use super::*;
use crate::{
    motion::{sign_protocol::Plan, signing_context::Checked, signing_layout::Profile},
    store::{
        fixed_acts::{Act, Authority, Record},
        proposals::ExactAuthorization,
        signing_blobs::{Blobs, Kind},
    },
};

pub(super) struct Input {
    pub(super) plan: Plan,
    pub(super) id: [u8; 32],
    pub(super) profile: Profile,
    pub(super) txid: Txid,
    pub(super) baseline: [u8; 32],
    review: [u8; 32],
    payment_facts: [u8; 32],
    manifest_id: [u8; 32],
    participants: u32,
    tally: bool,
    manifest: Vec<u8>,
    evidence: Vec<u8>,
}
pub(super) struct Prepared {
    pub(super) record: Record,
    pub(super) blobs: Blobs,
    pub(super) manifest: Vec<u8>,
    pub(super) evidence: Vec<u8>,
}
impl Input {
    pub(super) fn capture(
        checked: &Checked,
        author: u8,
        groups: &[u32],
        evidence: &[u8],
    ) -> Result<Self, LedgerError> {
        if evidence.len() > Kind::FixedEvidence.limit() {
            return Err(LedgerError::Capacity);
        }
        let invalid = || LedgerError::ContextMismatch;
        let plan = checked.plan(author, groups).map_err(|_| invalid())?;
        Ok(Self {
            id: plan.id().map_err(|_| invalid())?,
            plan,
            profile: checked.profile().clone(),
            txid: checked.manifest().proposal.txid().map_err(|_| invalid())?,
            baseline: checked.baseline(),
            review: checked.review_commitment(),
            payment_facts: checked.payment_facts(),
            manifest_id: checked.id(),
            participants: checked.manifest().groups.iter().fold(0, |m, g| m | g.mask),
            tally: checked.manifest().version().map_err(|_| invalid())? == 2,
            manifest: checked.manifest_bytes().to_vec(),
            evidence: evidence.to_vec(),
        })
    }
    pub(super) fn accepts_authorization(&self, authorization: &ExactAuthorization) -> bool {
        authorization.txid == self.txid
            && authorization.baseline_commitment == self.baseline
            && authorization.review_commitment == self.review
            && !authorization.recovered
            && authorization.state == LatchState::Signing
    }
    pub(super) fn tally_profile(&self) -> bool {
        self.tally
    }
    pub(super) fn matches(&self, checked: &Checked) -> Result<(), LedgerError> {
        let groups = self.plan.groups.as_slice();
        let plan = checked
            .plan(self.plan.author, groups)
            .map_err(|_| LedgerError::ContextMismatch)?;
        if plan != self.plan
            || checked.profile() != &self.profile
            || checked.baseline() != self.baseline
            || checked.review_commitment() != self.review
            || checked.payment_facts() != self.payment_facts
            || checked.id() != self.manifest_id
        {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(())
    }
    pub(super) fn existing(&self, ledger: &Ledger) -> Result<Option<Act>, LedgerError> {
        ledger.check_durable()?;
        let held = ledger.fixed_act_lookup(self.id)?;
        if let Some(held) = &held {
            if held.payment_facts != self.payment_facts
                || held.plan != self.plan
                || held.txid != self.txid.to_byte_array()
                || held.proposer != self.profile.proposer
                || held.participants != self.participants
            {
                return Err(LedgerError::ContextMismatch);
            }
            ledger.fixed_check_authority(held)?;
            // The exact canonical bytes and plan came from Checked. Authenticate
            // the current object and compare it, rather than decoding the same
            // public curve points again. No file, binding or consent is cached.
            if ledger.fixed_read(&held.manifest)? != self.manifest {
                return Err(LedgerError::ContextMismatch);
            }
        }
        Ok(held)
    }
    pub(super) fn authority(&self, ledger: &Ledger) -> Result<ExactAuthorization, LedgerError> {
        let invalid = || LedgerError::ContextMismatch;
        if let Some((expected, held)) =
            ledger.fixed_session_manifest_observation(&self.txid, self.profile.proposer)?
        {
            // Input::capture owns the exact canonical encoding and identifier
            // of Checked. Both current protected binding and authenticated bytes
            // must match it; current consent/configuration still follow below.
            if expected != self.manifest_id || held != self.manifest {
                return Err(invalid());
            }
        }
        let auth = ledger
            .exact_authorization(&self.txid)?
            .ok_or_else(invalid)?;
        if auth.recovered
            || auth.state == LatchState::Released
            || auth.baseline_commitment != self.baseline
            || auth.review_commitment != self.review
            || ledger.current_configuration_id()? != Some(self.profile.configuration)
            || self.evidence.is_empty()
        {
            return Err(invalid());
        }
        Ok(auth)
    }
    pub(super) fn prepare(&self, ledger: &Ledger) -> Result<Prepared, LedgerError> {
        let auth = self.authority(ledger)?;
        let (capacity, pending) = ledger.fixed_capacity_reservation(
            self.txid,
            &self.profile,
            self.baseline,
            self.plan.author,
        )?;
        if pending.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        let owner = capacity.owner(self.profile.proposer);
        let blobs = ledger.signing_blobs(true)?;
        let retained_evidence = capacity
            .roots
            .get(&self.profile.proposer)
            .map(|root| ledger.fixed_read(&root.evidence))
            .transpose()?;
        let evidence = retained_evidence.as_deref().unwrap_or(&self.evidence);
        let (manifest, manifest_bytes) =
            blobs.encode(owner, Kind::FixedManifest, &self.manifest)?;
        let (source, source_bytes) = blobs.encode(owner, Kind::FixedEvidence, evidence)?;
        Ok(Prepared {
            record: Record::Prepared {
                tally_profile: self.tally,
                txid: self.txid.to_byte_array(),
                proposer: self.profile.proposer,
                participants: self.participants,
                payment_facts: self.payment_facts,
                plan: self.plan.clone(),
                authority: Authority {
                    baseline: auth.baseline_commitment,
                    review: auth.review_commitment,
                    incarnation: auth.incarnation,
                },
                manifest,
                evidence: source,
            },
            blobs,
            manifest: manifest_bytes,
            evidence: source_bytes,
        })
    }
}
