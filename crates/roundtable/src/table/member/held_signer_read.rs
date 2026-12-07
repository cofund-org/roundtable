//! Public proofs for the session records retained by a live proposal.
//! Selection and list rotation have separate, bounded slots. Only an ordinary
//! read can deliver a result, after checking the current originals again.
use super::{Member, Root, Roots, SpendError, Votes};
use crate::table::member::fixed_session::measure_public_work;
use crate::{
    app::observations::{TallyStatus, TallyWorkState},
    motion::{
        sign_protocol::Manifest,
        signing_context::{Checked, VerifiedApproval},
    },
    store::LedgerError,
    table::seams::WalletView,
};
use bitcoin::{
    hashes::{sha256, Hash},
    Txid,
};
use std::{collections::BTreeMap, sync::Arc, task::Poll};

type Proofs = BTreeMap<[u8; 32], Vec<VerifiedApproval>>;
#[derive(Default)]
pub(in crate::table::member) struct Displays {
    selected: Option<Box<Read>>,
    background: Option<Box<Read>>,
}

impl Displays {
    fn focus(&mut self, txid: Txid) {
        if self.selected.as_ref().is_some_and(|read| read.txid == txid) {
            return;
        }
        self.selected = self.background.take_if(|read| read.txid == txid);
    }
}

// Immutable parsing products only. Every delivery reopens the protected
// records, recomputes their byte digests, and resolves wallet and policy anew.
enum Original {
    Queued(Vec<u8>),
    Parsed(Arc<Manifest>),
    Invalid,
}

struct Read {
    txid: Txid,
    identity: crate::table::member::Identity,
    originals: BTreeMap<[u8; 32], Original>,
    roots: Roots,
    votes: Option<Votes>,
    verified: Option<Arc<Proofs>>,
    delivered: bool,
}

impl Read {
    fn parsing(&self) -> bool {
        self.originals
            .values()
            .any(|original| matches!(original, Original::Queued(_)))
    }

    fn pending(&self) -> bool {
        self.parsing() || self.roots.pending() || self.votes.as_ref().is_some_and(Votes::pending)
    }

    fn step(&mut self) -> bool {
        for original in self.originals.values_mut() {
            if let Original::Queued(bytes) = original {
                *original =
                    measure_public_work("held-manifest-decode", || match Manifest::decode(bytes) {
                        Ok(manifest) => Original::Parsed(Arc::new(manifest)),
                        Err(_) => Original::Invalid,
                    });
                return true;
            }
        }
        if self.roots.pending() {
            measure_public_work("held-manifest-step", || self.roots.step(true));
            return true;
        }
        if let Some(votes) = self.votes.as_mut().filter(|v| v.pending()) {
            measure_public_work("held-approval-step", || votes.step(&self.roots.checked));
            return true;
        }
        false
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::table::member) enum ProofUse {
    Display,
    Discovery,
    ScopeRoots,
}

#[derive(Default)]
pub(in crate::table::member) struct Evidence {
    pub(in crate::table::member) sessions: Vec<Arc<Checked>>,
    proofs: Arc<Proofs>,
    unassessed: std::collections::BTreeSet<[u8; 32]>,
}

/// One owned proof of retained originals, used by repair and inbox approval.
/// Only a fresh read of the authenticated sources can deliver its result.
#[derive(Default)]
pub(in crate::table::member) struct HeldProof(Option<Box<Read>>);

impl HeldProof {
    pub(in crate::table::member) fn pending(&self) -> bool {
        self.0.as_ref().is_some_and(|read| read.pending())
    }

    pub(in crate::table::member) fn step(&mut self) -> bool {
        self.0.as_mut().is_some_and(|read| read.step())
    }
}

impl Member {
    pub(in crate::table::member) fn observe_owned_held_proofs(
        &self,
        wallet: &impl WalletView,
        txid: &Txid,
        owner: &mut HeldProof,
        purpose: ProofUse,
    ) -> Result<Poll<Evidence>, SpendError> {
        if owner
            .0
            .as_ref()
            .is_some_and(|r| r.txid != *txid || r.identity != self.identity)
        {
            owner.0 = None;
        }
        self.read_held_proofs(wallet, txid, &mut owner.0, purpose)
    }

    pub(in crate::table::member) fn missing_repair_manifests(
        &self,
        evidence: &Evidence,
    ) -> Vec<[u8; 32]> {
        evidence
            .sessions
            .iter()
            .filter(|checked| !evidence.unassessed.contains(&checked.id()))
            .filter_map(|checked| {
                let proofs = evidence
                    .proofs
                    .get(&checked.id())
                    .map_or(&[][..], Vec::as_slice);
                self.tally_assess_proofs(checked, proofs)
                    .is_ok_and(|assessment| assessment.authors.iter().any(|author| author.unknown))
                    .then(|| checked.id())
            })
            .collect()
    }

    #[cfg(test)]
    /// Read a current Tally display sample. A pending sample has no verified
    /// group or approval advice; a durable final receipt remains visible.
    pub fn observe_tally_payment_status(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
        selected: bool,
    ) -> Result<Option<TallyStatus>, SpendError> {
        Ok(self
            .assess_tally_payment_status(wallet, txid, selected)?
            .map(|(status, _)| status))
    }

    /// The sample, and whether approval was refused in it for want of a
    /// current chain reading alone.
    pub(in crate::table::member) fn assess_tally_payment_status(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
        selected: bool,
    ) -> Result<Option<(TallyStatus, bool)>, SpendError> {
        if self.tally.is_none() {
            return Ok(None);
        }
        let evidence = match self.observe_held_proofs(wallet, txid, selected)? {
            Poll::Ready(evidence) => evidence,
            Poll::Pending => {
                let mut sample = self.assess_pending_tally_payment(wallet, txid)?;
                if let Some((status, _)) = &mut sample {
                    status.work = TallyWorkState::Verifying;
                }
                return Ok(sample);
            }
        };
        Ok(self
            .status_from_sessions(wallet, txid, &evidence.sessions, false, |checked| {
                let proofs = evidence
                    .proofs
                    .get(&checked.id())
                    .map_or(&[][..], Vec::as_slice);
                self.tally_assess_proofs(checked, proofs)
            })?
            .map(|status| {
                let wants_reading = status.wants_reading;
                (status.into_observation(), wants_reading)
            }))
    }

    #[cfg(test)]
    /// Withdraw verified groups and approval advice when the projection is
    /// pending or its current evidence is unreadable. Only local durable facts,
    /// including an already known final transaction, can survive this read.
    pub fn pending_tally_payment_status(
        &self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<Option<TallyStatus>, SpendError> {
        Ok(self
            .assess_pending_tally_payment(wallet, txid)?
            .map(|(status, _)| status))
    }

    /// The same withdrawn sample, and whether the local facts it does read
    /// refuse approval for want of a current chain reading and for nothing
    /// before that. Where they do, the sample was taken between two readings
    /// and says nothing new about approval, as in
    /// [`Member::assess_tally_payment_with_chain`]; under a current reading it
    /// is a refusal.
    pub fn assess_pending_tally_payment(
        &self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<Option<(TallyStatus, bool)>, SpendError> {
        Ok(self
            .status_from_sessions(wallet, txid, &[], true, |_| Err(SpendError::InvalidPayment))?
            .map(|status| {
                let wants_reading = status.wants_reading;
                let mut value = status.into_observation();
                value.expire();
                (value, wants_reading)
            }))
    }

    /// An overview without a focus may be polled while a detail is open,
    /// even when a confirmed payment has left the active page. Keep the
    /// bounded detail job across those reads. Only another explicit focus,
    /// new source facts, or dropping the wallet can replace that selection.
    pub fn retain_tally_display_interests(&mut self, selected: Option<Txid>, visible: &[Txid]) {
        if let Some(txid) = selected {
            self.held_display.focus(txid);
            if self
                .retired_signer_read
                .as_ref()
                .is_some_and(|read| read.txid != txid)
            {
                self.retired_signer_read = None;
            }
        }
        if self
            .held_display
            .background
            .as_ref()
            .is_some_and(|r| !visible.contains(&r.txid))
        {
            self.held_display.background = None;
        }
    }

    pub(super) fn observe_held_proofs(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
        selected: bool,
    ) -> Result<Poll<Evidence>, SpendError> {
        if selected {
            self.held_display.focus(*txid);
        }
        // A list observation for this same payment joins the detail job.
        // It cannot create a competing owner or start the proof a second time.
        let selected = selected
            || self
                .held_display
                .selected
                .as_ref()
                .is_some_and(|r| r.txid == *txid);
        let slot = if selected {
            &mut self.held_display.selected
        } else {
            &mut self.held_display.background
        };
        if !selected
            && slot
                .as_ref()
                .is_some_and(|r| r.txid != *txid && !r.delivered)
        {
            // The rotating list must let its current item receive the proof.
            // Drafts without a session have no public proof to wait for.
            return Ok(if self.ledger.fixed_session_proposers(txid)?.is_empty() {
                Poll::Ready(Evidence::default())
            } else {
                Poll::Pending
            });
        }
        let mut read = slot
            .take()
            .filter(|r| r.txid == *txid && r.identity == self.identity);
        let result = measure_public_work("held-signer-read", || {
            self.read_held_proofs(wallet, txid, &mut read, ProofUse::Display)
        })?;
        if selected {
            self.held_display.selected = read;
        } else {
            self.held_display.background = read;
        }
        Ok(result)
    }

    fn read_held_proofs(
        &self,
        wallet: &impl WalletView,
        txid: &Txid,
        read: &mut Option<Box<Read>>,
        purpose: ProofUse,
    ) -> Result<Poll<Evidence>, SpendError> {
        if read.as_ref().is_some_and(|r| r.pending()) {
            if self
                .proposal_inputs(txid)?
                .iter()
                .any(|coin| wallet.resolve(coin).is_none())
            {
                return Err(SpendError::UnknownInput);
            }
            return Ok(Poll::Pending);
        }
        let sources = measure_public_work("held-protected-sources", || self.held_sources(txid))?;
        if sources.is_empty() {
            *read = None;
            return Ok(Poll::Ready(Evidence::default()));
        }
        let read = read.get_or_insert_with(|| {
            Box::new(Read {
                txid: *txid,
                identity: self.identity.clone(),
                originals: BTreeMap::new(),
                roots: Roots::default(),
                votes: None,
                verified: None,
                delivered: false,
            })
        });
        let digests: Vec<_> = sources
            .iter()
            .map(|source| sha256::Hash::hash(&source.bytes).to_byte_array())
            .collect();
        read.originals.retain(|key, _| digests.contains(key));
        for (source, digest) in sources.iter().zip(&digests) {
            read.originals.entry(*digest).or_insert_with(|| {
                match self.fixed_manifest_cache.get(&source.bytes, source.author) {
                    Some((_, checked)) => Original::Parsed(Arc::new(checked.manifest().clone())),
                    None => Original::Queued(source.bytes.clone()),
                }
            });
        }
        if read.parsing() {
            read.roots = Roots::default();
            read.votes = None;
            read.verified = None;
            read.delivered = false;
            return Ok(Poll::Pending);
        }
        let inputs = measure_public_work("held-source-contexts", || {
            let mut inputs = Vec::with_capacity(sources.len());
            for (source, digest) in sources.iter().zip(&digests) {
                let Some(Original::Parsed(manifest)) = read.originals.get(digest) else {
                    return Err(LedgerError::ContextMismatch.into());
                };
                let cached = self.fixed_manifest_cache.get(&source.bytes, source.author);
                let context = self.fixed_context(wallet, &manifest.proposal.psbt, source.author)?;
                let policy = self
                    .observed_manifest_policy(manifest)?
                    .ok_or(SpendError::InvalidPayment)?;
                let warm = cached.and_then(|(previous, checked)| {
                    (policy == previous && context.matches_checked_context(&checked))
                        .then_some(checked)
                });
                inputs.push(Root {
                    author: source.author,
                    object: *digest,
                    policy,
                    context,
                    manifest: Arc::clone(manifest),
                    warm,
                });
            }
            Ok::<_, SpendError>(inputs)
        })?;
        if read.roots.inputs.len() != inputs.len()
            || !read
                .roots
                .inputs
                .iter()
                .zip(&inputs)
                .all(|(a, b)| a.matches(b))
        {
            #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!(
                    "Tally display sources: protected={} proposer={} warm={} reason={}",
                    sources.len(),
                    sources.iter().filter(|s| s.id.is_none()).count(),
                    inputs.iter().filter(|r| r.warm.is_some()).count(),
                    if read.roots.inputs.is_empty() {
                        "new"
                    } else {
                        "changed"
                    }
                );
            }
            let checked: Vec<_> = inputs.iter().map_while(|r| r.warm.clone()).collect();
            let next = checked.len();
            read.roots = Roots {
                inputs,
                next,
                checked,
                work: None,
                failed: false,
            };
            read.votes = None;
            read.verified = None;
            read.delivered = false;
        }
        if read.roots.pending() {
            return Ok(Poll::Pending);
        }
        if read.roots.failed || sources.len() != read.roots.checked.len() {
            return Err(SpendError::InvalidPayment);
        }
        let mut held = BTreeMap::new();
        for ((source, checked), root) in sources
            .iter()
            .zip(&read.roots.checked)
            .zip(&read.roots.inputs)
        {
            source.validate(txid, checked)?;
            // Share only mathematics. Every other reader of this existing
            // cache must authenticate its own current source and context.
            self.fixed_manifest_cache.put(
                &source.bytes,
                source.author,
                root.policy.clone(),
                Arc::clone(checked),
            );
            held.insert(source.author, Arc::clone(checked));
        }
        let sessions: Vec<_> = held.into_values().collect();
        if purpose == ProofUse::ScopeRoots {
            return Ok(Poll::Ready(Evidence {
                sessions,
                ..Evidence::default()
            }));
        }
        let mut unassessed = std::collections::BTreeSet::new();
        let approvals = measure_public_work("held-approval-origins", || {
            let mut approvals = Vec::new();
            for checked in &sessions {
                match self.tally_approval_inputs(checked) {
                    Ok(inputs) => approvals.extend(inputs),
                    Err(_) if purpose == ProofUse::Discovery => {
                        // Failure to assess one root cannot suppress a repair
                        // needed by an independently authenticated session.
                        unassessed.insert(checked.id());
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok::<_, SpendError>(approvals)
        })?;
        let votes = match &mut read.votes {
            Some(v) if v.inputs == approvals => v,
            slot => {
                read.verified = None;
                read.delivered = false;
                slot.insert(Votes::new(approvals, &sessions, self.identity.members))
            }
        };
        if votes.pending() {
            return Ok(Poll::Pending);
        }
        let proofs = read.verified.get_or_insert_with(|| {
            let mut by_manifest = Proofs::new();
            for proof in votes.proofs.drain(..) {
                by_manifest
                    .entry(proof.approval().manifest)
                    .or_default()
                    .push(proof);
            }
            Arc::new(by_manifest)
        });
        read.delivered = true;
        Ok(Poll::Ready(Evidence {
            sessions,
            proofs: Arc::clone(proofs),
            unassessed,
        }))
    }

    pub(in crate::table::member) fn display_step_ready(&self) -> bool {
        self.retired_signer_step_ready()
            || self
                .held_display
                .selected
                .as_ref()
                .is_some_and(|r| r.pending())
            || self
                .held_display
                .background
                .as_ref()
                .is_some_and(|r| r.pending())
    }

    pub(in crate::table::member) fn step_display(&mut self) -> bool {
        self.held_display
            .selected
            .as_mut()
            .is_some_and(|r| r.step())
            || self.step_retired_signer_read()
            || self
                .held_display
                .background
                .as_mut()
                .is_some_and(|r| r.step())
    }
}
