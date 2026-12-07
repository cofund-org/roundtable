//! Shared Member adapters for the fixed protocol. Execution cutover follows
//! complete intake/signing qualification; no private work occurs in offer intake.
use super::spending::{ReviewedPayment, SpendReceipt};
use super::{Member, SpendError};
use crate::elapsed::Deadline as NativeDeadline;
use crate::motion::signing_context::{Checked, Secret};
use crate::store::orderings::{admission::ProtocolPlan, CommitBatch, RetainedArtifact, Sighting};
use crate::{
    envelope::{build, open, payload::Payload},
    motion::{
        nonce_window::{Scheme, Scope},
        sign_protocol,
        signing_context::Preprocessor,
    },
    socket::seams::Entropy,
    store::orderings::{fixed_inbox::Table, LedgerError, OutboxRow},
    table::{nonce_marker, nonce_windows},
};
use bitcoin::{hashes::Hash, Txid};
use std::sync::{Arc, Mutex};
use std::task::Poll;

/// One bounded public proof per authenticated proposer in this table. Never
/// serialized or copied across Member opens. Lookup is only a parsing hint:
/// current wallet/context and protected policy must still match before reuse.
#[derive(Default)]
pub(super) struct ManifestCache(Mutex<std::collections::BTreeMap<u8, CachedManifest>>);
struct CachedManifest {
    policy: crate::table::fixed_proposing::PublicPolicy,
    checked: Arc<Checked>,
}
impl ManifestCache {
    pub(super) fn get(
        &self,
        bytes: &[u8],
        author: u8,
    ) -> Option<(crate::table::fixed_proposing::PublicPolicy, Arc<Checked>)> {
        let guard = self.0.lock().ok()?;
        let entry = guard.get(&author)?;
        (entry.checked.manifest_bytes() == bytes)
            .then(|| (entry.policy.clone(), Arc::clone(&entry.checked)))
    }
    pub(super) fn put(
        &self,
        bytes: &[u8],
        author: u8,
        policy: crate::table::fixed_proposing::PublicPolicy,
        checked: Arc<Checked>,
    ) {
        if checked.profile().proposer != author || checked.manifest_bytes() != bytes {
            return;
        }
        if let Ok(mut entries) = self.0.lock() {
            entries.insert(author, CachedManifest { policy, checked });
        }
    }
}

pub(super) struct HeldSource {
    pub(super) author: u8,
    pub(super) id: Option<[u8; 32]>,
    pub(super) bytes: Vec<u8>,
}
impl HeldSource {
    pub(super) fn validate(&self, txid: &Txid, checked: &Checked) -> Result<(), SpendError> {
        if self.id.is_some_and(|expected| checked.id() != expected)
            || checked.profile().proposer != self.author
            || checked
                .manifest()
                .proposal
                .txid()
                .map_err(|_| LedgerError::ContextMismatch)?
                != *txid
        {
            return Err(LedgerError::ContextMismatch.into());
        }
        Ok(())
    }
}

/// Exactly one protected inbox original owns the member's public proof work.
pub(super) struct InboxCheck {
    object: crate::store::orderings::fixed_inbox::Object,
    proof: InboxProof,
}

struct ManifestProof {
    policy: crate::table::fixed_proposing::PublicPolicy,
    work: crate::motion::signing_context::ManifestCheck,
}

enum InboxProof {
    Manifest(Box<ManifestProof>),
    Approval(Box<inbox_approval::IncomingApproval>),
}

#[path = "inbox_approval.rs"]
mod inbox_approval;

#[path = "completion_work.rs"]
mod completion_work;
pub(super) use completion_work::PendingCompletion;

struct ManifestInput {
    manifest: sign_protocol::Manifest,
    terms: crate::store::proposals::OriginTerms,
    context: crate::motion::signing_context::Context,
    policy: crate::table::fixed_proposing::PublicPolicy,
}

/// Opt-in local cost diagnosis. The closure runs once, with unchanged return
/// value and authority. Nested durations overlap; they must not be added.
pub(super) fn measure_public_work<T>(phase: &'static str, work: impl FnOnce() -> T) -> T {
    #[cfg(debug_assertions)]
    let started = std::env::var_os("MDK_TALLY_TRACE")
        .is_some()
        .then(crate::clock::Instant::now);
    let value = work();
    #[cfg(debug_assertions)]
    if let Some(started) = started {
        // Call sites use fixed labels only; no payment, key or remote payload.
        eprintln!(
            "Tally public work: phase={phase} work_us={}",
            started.elapsed().as_micros()
        );
    }
    let _ = phase;
    value
}

fn execution_error(e: crate::table::fixed_signing::Error) -> SpendError {
    use crate::table::fixed_signing::Error;
    match e {
        Error::Store(e) => e.into(),
        Error::Chain => SpendError::StaleChain,
        Error::Complete => SpendError::SigningUnnecessary,
        _ => SpendError::Signing,
    }
}

pub(crate) struct FixedProgress {
    pub signatures: usize,
    pub pending: bool,
    #[cfg(test)]
    pub complete: bool,
}

impl FixedProgress {
    fn pending() -> Self {
        Self {
            signatures: 0,
            pending: true,
            #[cfg(test)]
            complete: false,
        }
    }
}

fn marker_error(error: nonce_windows::Error) -> SpendError {
    match error {
        nonce_windows::Error::Store(e) => SpendError::Store(e),
        _ => SpendError::Signing,
    }
}
impl Member {
    /// Publish only this installation's currently usable fixed nonce offers.
    /// An unavailable host marker waits; peer claims never reset the window.
    pub(super) fn nonce_window_send_allowed(&self, event: &[u8; 32]) -> Result<bool, LedgerError> {
        if self
            .negotiated_configuration()
            .is_some_and(|c| c.choice.tally())
            && self.ledger.tally_policy()?.is_none()
        {
            return Ok(false);
        }
        if self.tally.is_some() && self.ledger.tally_notice_send_allowed(event)? {
            return Ok(true);
        }
        if let Some(window) = self.ledger.fixed_offer_window(event)? {
            if self.ledger.tally_policy()?.is_some() {
                return self.tally_offer_send_allowed(window);
            }
            let Some(marker) = nonce_marker::installed() else {
                return Ok(false);
            };
            return match crate::table::nonce_windows::advertisable(
                &self.ledger,
                marker.as_ref(),
                window,
            ) {
                Ok(usable) => Ok(usable),
                Err(crate::table::nonce_windows::Error::Store(error)) => Err(error),
                Err(_) => Ok(false),
            };
        }
        Ok(false)
    }

    pub(super) fn fixed_profile(
        &self,
        proposer: u8,
        inputs: usize,
    ) -> Result<crate::motion::signing_layout::Profile, SpendError> {
        let scheme = self.fixed_scheme()?;
        let configuration = self
            .ledger
            .current_configuration_id()?
            .ok_or(SpendError::NotFormed)?;
        if self.joins.len() != self.identity.members
            || self
                .joins
                .keys()
                .enumerate()
                .any(|(i, seat)| i != usize::from(*seat))
        {
            return Err(SpendError::InvalidPayment);
        }
        Ok(crate::motion::signing_layout::Profile {
            wallet: self.identity.wallet_id,
            configuration,
            owners: self
                .joins
                .values()
                .map(|(key, _)| key.serialize())
                .collect(),
            scheme,
            threshold: u8::try_from(self.identity.threshold)
                .map_err(|_| SpendError::InvalidPayment)?,
            proposer,
            inputs: u8::try_from(inputs).map_err(|_| SpendError::TooLarge)?,
        })
    }
    pub(super) fn fixed_check_manifest(
        &self,
        wallet: &impl super::WalletView,
        manifest: sign_protocol::Manifest,
        author: u8,
    ) -> Result<Checked, SpendError> {
        let context = self.fixed_context(wallet, &manifest.proposal.psbt, author)?;
        measure_public_work("manifest", || {
            crate::table::fixed_proposing::check_manifest(&self.ledger, &context, manifest, author)
        })
        .map_err(|_| SpendError::InvalidPayment)
    }
    pub(super) fn fixed_checked_bytes(
        &self,
        wallet: &impl super::WalletView,
        bytes: &[u8],
        author: u8,
    ) -> Result<Arc<Checked>, SpendError> {
        let cached = self.fixed_manifest_cache.get(bytes, author);
        let manifest = match &cached {
            Some((_, checked)) => checked.manifest().clone(),
            // This reader resolves current protected storage, not an incoming
            // peer object. Keep an unreadable encoding a storage refusal so
            // cached public work cannot cause an inbox object to be discarded.
            None => {
                sign_protocol::Manifest::decode(bytes).map_err(|_| LedgerError::ContextMismatch)?
            }
        };
        self.fixed_check_public_bytes(wallet, bytes, author, manifest, cached)?
            .ok_or(SpendError::InvalidPayment)
    }

    /// Every fragment has already been opened under the current table. Skip
    /// malformed, unrelated or unverified candidates independently. A wallet
    /// lookup failure still propagates to the caller.
    pub(super) fn fixed_checked_fragments(
        &self,
        wallet: &impl super::WalletView,
        bytes: &[u8],
        author: u8,
        txid: &Txid,
    ) -> Result<Option<Arc<Checked>>, SpendError> {
        let cached = self.fixed_manifest_cache.get(bytes, author);
        let manifest = match &cached {
            Some((_, proof)) => proof.manifest().clone(),
            None => match sign_protocol::Manifest::decode(bytes) {
                Ok(manifest) => manifest,
                Err(_) => return Ok(None),
            },
        };
        if manifest.proposal.txid().ok() != Some(*txid) {
            return Ok(None);
        }
        self.fixed_check_public_bytes(wallet, bytes, author, manifest, cached)
    }

    fn fixed_check_public_bytes(
        &self,
        wallet: &impl super::WalletView,
        bytes: &[u8],
        author: u8,
        manifest: sign_protocol::Manifest,
        cached: Option<(crate::table::fixed_proposing::PublicPolicy, Arc<Checked>)>,
    ) -> Result<Option<Arc<Checked>>, SpendError> {
        // Never reuse wallet holding, the operating envelope, current engine
        // choice or historical policy lookup. Even an exact byte hit can fail
        // here after local facts change or protected storage becomes unreadable.
        let context = self.fixed_context(wallet, &manifest.proposal.psbt, author)?;
        let Some(policy) = self.observed_manifest_policy(&manifest)? else {
            return Ok(None);
        };
        if let Some((previous_policy, checked)) = cached {
            if previous_policy == policy && context.matches_checked_context(&checked) {
                return measure_public_work("manifest-reused", || Ok(Some(checked)));
            }
        }
        let Ok(checked) =
            measure_public_work("manifest", || policy.check(&context, manifest, author))
        else {
            return Ok(None);
        };
        let checked = Arc::new(checked);
        self.fixed_manifest_cache
            .put(bytes, author, policy, Arc::clone(&checked));
        Ok(Some(checked))
    }
    pub(super) fn observed_manifest_policy(
        &self,
        manifest: &sign_protocol::Manifest,
    ) -> Result<Option<crate::table::fixed_proposing::PublicPolicy>, SpendError> {
        match crate::table::fixed_proposing::PublicPolicy::load(&self.ledger, manifest) {
            Ok(policy) => Ok(Some(policy)),
            Err(crate::table::fixed_signing::Error::Store(error))
                if error != LedgerError::ContextMismatch =>
            {
                Err(error.into())
            }
            Err(_) => Ok(None),
        }
    }

    pub(crate) fn fixed_context(
        &self,
        wallet: &impl super::WalletView,
        bytes: &[u8],
        proposer: u8,
    ) -> Result<crate::motion::signing_context::Context, SpendError> {
        use crate::motion::signing_context::Context;
        self.fixed_scheme()?;
        let psbt = bitcoin::Psbt::deserialize(bytes).map_err(|_| SpendError::InvalidPayment)?;
        let txid = psbt.unsigned_tx.compute_txid();
        let profile = self.fixed_profile(proposer, psbt.unsigned_tx.input.len())?;
        let policy = self.key_path_policy()?;
        if self.plane != crate::crypto::stream::Plane::Table {
            return Err(SpendError::NotFormed);
        }
        let held = measure_public_work("key-path-hold", || policy.hold(wallet, bytes, &txid))
            .map_err(super::spending::map_merge)?;
        self.check_key_path_operation(&held)?;
        measure_public_work("key-path-context", || {
            Context::for_policy(profile, self.identity.network, policy.clone(), &held)
        })
        .map_err(|_| SpendError::InvalidPayment)
    }
    pub(super) fn check_key_path_operation(
        &self,
        held: &crate::motion::HeldKeyPath,
    ) -> Result<(), SpendError> {
        if let Some(configuration) = self.negotiated_configuration() {
            measure_public_work("key-path-envelope", || {
                crate::table::negotiation::check_operating_key_path(&configuration, held)
            })
            .map_err(|_| SpendError::InvalidPayment)?;
        }
        Ok(())
    }
    /// Reauthenticate original messages and reconstruct current wallet/policy
    /// inputs. This is not the expensive proposer-component verification loop.
    fn fixed_manifest_input(
        &self,
        wallet: &impl super::WalletView,
        object: &crate::store::orderings::fixed_inbox::Object,
        now: u64,
    ) -> Result<ManifestInput, SpendError> {
        if object.kind != 2 {
            return Err(SpendError::InvalidPayment);
        }
        let owners = self.joins.values().map(|(key, _)| *key).collect::<Vec<_>>();
        let configuration = self
            .ledger
            .current_configuration_id()?
            .ok_or(SpendError::NotFormed)?;
        object.verify_origins(
            &self.stream,
            &Table {
                wallet: self.identity.wallet_id,
                configuration,
                scheme: self.fixed_scheme()?,
                owners: &owners,
                local: Some(self.identity.my_slot),
            },
        )?;
        let manifest = crate::motion::sign_protocol::Manifest::decode(&object.body)
            .map_err(|_| SpendError::InvalidPayment)?;
        let txid = manifest
            .proposal
            .txid()
            .map_err(|_| SpendError::InvalidPayment)?;
        if txid != object.txid || manifest.proposal.proposer != object.author {
            return Err(SpendError::InvalidPayment);
        }
        let roster = self
            .joins
            .iter()
            .map(|(seat, (key, _))| (*seat, *key))
            .collect::<Vec<_>>();
        let stamp = crate::table::proposal_lifecycle::OriginStamp::verify_for_profile(
            &manifest.proposal.origin_stamp,
            &self.context,
            &roster,
            now,
            Some(configuration),
        )
        .map_err(|_| SpendError::InvalidPayment)?;
        let header = crate::motion::header::Header {
            txid,
            proposer_slot: object.author,
            memo: manifest.proposal.memo.clone(),
            replaces: manifest.proposal.replaces,
        };
        if !stamp.matches_header(&header) {
            return Err(SpendError::InvalidPayment);
        }
        let terms = crate::store::proposals::OriginTerms {
            proof: manifest.proposal.origin_stamp.clone(),
            terms_id: stamp.terms_id(),
            header_digest: stamp.header_digest(),
        };
        let context = self.fixed_context(wallet, &manifest.proposal.psbt, object.author)?;
        let policy = crate::table::fixed_proposing::PublicPolicy::load(&self.ledger, &manifest)
            .map_err(|_| SpendError::InvalidPayment)?;
        Ok(ManifestInput {
            manifest,
            terms,
            context,
            policy,
        })
    }

    #[cfg(test)]
    pub(crate) fn fixed_verified_manifest(
        &self,
        wallet: &impl super::WalletView,
        slot: [u8; 32],
        now: u64,
    ) -> Result<(Checked, crate::store::proposals::OriginTerms), SpendError> {
        let object = self.ledger.fixed_read_object(slot)?;
        let input = self.fixed_manifest_input(wallet, &object, now)?;
        let checked = input
            .policy
            .check(&input.context, input.manifest, object.author)
            .map_err(|_| SpendError::InvalidPayment)?;
        Ok((checked, input.terms))
    }

    /// One public unit per inbox turn. All acceptance effects wait for the
    /// complete proof and a fresh reconstruction under the current local owner.
    fn fixed_progress_manifest(
        &mut self,
        wallet: &impl super::WalletView,
        object: &crate::store::orderings::fixed_inbox::Object,
        now: u64,
    ) -> Result<Poll<Txid>, SpendError> {
        // Taking first closes this owner on every error, including stale input.
        let pending = self.fixed_inbox_check.take();
        self.ensure_usable()?;
        let Some(mut pending) = pending else {
            let input = self.fixed_manifest_input(wallet, object, now)?;
            let work = input
                .policy
                .begin_check(&input.context, input.manifest, object.author)
                .map_err(|_| SpendError::InvalidPayment)?;
            self.fixed_inbox_check = Some(Box::new(InboxCheck {
                object: object.clone(),
                proof: InboxProof::Manifest(Box::new(ManifestProof {
                    policy: input.policy,
                    work,
                })),
            }));
            return Ok(Poll::Pending);
        };
        if pending.object != *object {
            return Err(LedgerError::ContextMismatch.into());
        }
        let step = match &mut pending.proof {
            InboxProof::Manifest(proof) => {
                measure_public_work("manifest-step", || proof.work.step())
            }
            InboxProof::Approval(_) => return Err(LedgerError::ContextMismatch.into()),
        };
        let checked = match step.map_err(|_| SpendError::InvalidPayment)? {
            Poll::Pending => {
                self.fixed_inbox_check = Some(pending);
                return Ok(Poll::Pending);
            }
            Poll::Ready(checked) => checked,
        };
        let input = self.fixed_manifest_input(wallet, object, now)?;
        let original_policy = match &pending.proof {
            InboxProof::Manifest(proof) => &proof.policy,
            InboxProof::Approval(_) => return Err(LedgerError::ContextMismatch.into()),
        };
        if input.policy != *original_policy || !input.context.matches_checked_context(&checked) {
            return Err(SpendError::ReviewChanged);
        }
        let checked = Arc::new(checked);
        let txid = self.fixed_admit_checked(wallet, pending.object, &checked, input.terms, now)?;
        // This remains a public proof cache, never a saved wallet/policy check.
        self.fixed_manifest_cache
            .put(&object.body, object.author, input.policy, checked);
        Ok(Poll::Ready(txid))
    }
    /// Admit the verified complete session through the same protected F3
    /// boundary as other payments. The ticket pins the session, not an approval.
    #[cfg(test)]
    pub(crate) fn fixed_admit_manifest(
        &mut self,
        wallet: &impl super::WalletView,
        slot: [u8; 32],
        now: u64,
    ) -> Result<Txid, SpendError> {
        let (checked, terms) = self.fixed_verified_manifest(wallet, slot, now)?;
        let object = self.ledger.fixed_read_object(slot)?;
        self.fixed_admit_checked(wallet, object, &checked, terms, now)
    }

    fn fixed_admit_checked(
        &mut self,
        wallet: &impl super::WalletView,
        object: crate::store::orderings::fixed_inbox::Object,
        checked: &Checked,
        terms: crate::store::proposals::OriginTerms,
        now: u64,
    ) -> Result<Txid, SpendError> {
        use crate::motion::header::Header;
        use crate::store::proposals::{MotionIndexUpdate, ProposalControlUpdate};
        let slot = object.slot;
        let txid = object.txid;
        if object.author == self.identity.my_slot {
            if let Some(p) = self
                .ledger
                .fixed_proposer_for_payment(&txid, object.author)?
            {
                if p.originals.is_none() {
                    let context = self.fixed_context(
                        wallet,
                        &checked.manifest().proposal.psbt,
                        object.author,
                    )?;
                    let plan = crate::table::fixed_proposing::restore_plan(
                        &self.ledger,
                        &context,
                        &self.ledger.fixed_read(&p.plan)?,
                    )
                    .map_err(|_| SpendError::InvalidPayment)?;
                    crate::table::fixed_proposing::recover_originals(
                        &mut self.ledger,
                        &context,
                        &plan,
                        checked,
                        &self.stream,
                        &object.originals,
                    )
                    .map_err(execution_error)?;
                    self.ledger.fixed_inbox_outcome(slot, true)?;
                    self.ledger.musig2_set_status(&txid, None)?;
                    return Ok(txid);
                }
            } else if self.ledger.exact_authorization(&txid)?.is_some_and(|a| {
                !a.recovered && a.state != crate::store::latch::LatchState::Released
            }) && self
                .ledger
                .fixed_payment(&txid)?
                .and_then(|p| p.proposer_host)
                .is_some()
            {
                let context =
                    self.fixed_context(wallet, &checked.manifest().proposal.psbt, object.author)?;
                let plan = crate::table::fixed_proposing::template_from_checked(
                    &self.ledger,
                    &context,
                    checked,
                )
                .map_err(|_| SpendError::InvalidPayment)?;
                crate::table::fixed_proposing::recover_originals(
                    &mut self.ledger,
                    &context,
                    &plan,
                    checked,
                    &self.stream,
                    &object.originals,
                )
                .map_err(execution_error)?;
                self.ledger.fixed_inbox_outcome(slot, true)?;
                self.ledger.musig2_set_status(&txid, None)?;
                return Ok(txid);
            }
        }
        if let Some(manifest) = self.ledger.fixed_session_manifest(&txid, object.author)? {
            if manifest != object.body {
                return Err(SpendError::ReviewChanged);
            }
            if self
                .ledger
                .fixed_session_proposers(&txid)?
                .contains(&object.author)
            {
                self.ledger.fixed_inbox_outcome(slot, true)?;
                return Ok(txid);
            }
        }
        if self.ledger.fixed_capacity(&txid)?.is_some()
            && self.ledger.exact_authorization(&txid)?.is_some_and(|a| {
                !a.recovered
                    && a.state != crate::store::latch::LatchState::Released
                    && a.baseline_commitment == checked.baseline()
                    && a.review_commitment == checked.review_commitment()
            })
        {
            self.ledger
                .fixed_register_child_manifest(checked, &object.originals)?;
            self.ledger.fixed_inbox_outcome(slot, true)?;
            return Ok(txid);
        }
        let proposal = &checked.manifest().proposal;
        let header = Header {
            txid,
            proposer_slot: proposal.proposer,
            memo: proposal.memo.clone(),
            replaces: proposal.replaces,
        };
        let (psbt, evidence) = match self.fixed_scheme()? {
            Scheme::Musig2 => {
                let h = self.musig2_hold(wallet, &proposal.psbt, &txid)?;
                (h.psbt_bytes(), h.evidence)
            }
            Scheme::Frost => {
                {
                    let h = self.frost_hold(wallet, &proposal.psbt, &txid)?;
                    (h.psbt_bytes(), h.evidence)
                }
            }
        };
        let opened = open::open_seal(&self.stream, &self.identity.wallet_id, &object.originals[0])
            .map_err(|_| SpendError::InvalidPayment)?;
        let artifact = RetainedArtifact::from_opened(&opened).ok_or(SpendError::InvalidPayment)?;
        let roster = self
            .joins
            .iter()
            .map(|(seat, (key, _))| (*seat, *key))
            .collect::<Vec<_>>();
        let origin_slot = crate::table::proposal_lifecycle::OriginStamp::verify_for_profile(
            &terms.proof,
            &self.context,
            &roster,
            now,
            Some(checked.profile().configuration),
        )
        .map_err(|_| SpendError::InvalidPayment)?
        .slot();
        let ticket = self.ledger.prepare_admission(
            self.identity.wallet_id,
            object.author,
            self.identity.members as u8,
            &header,
            &psbt,
            &artifact,
            &evidence,
            &ProtocolPlan::Fixed {
                manifest: object.body,
            },
            false,
        )?;
        // A decline can arrive before the manifest it declines, and was staged
        // then. Verify it again against this table's roster and apply it with
        // the admission, so a declined payment never reads as approvable here.
        let mut declines = Vec::new();
        for staged in self.ledger.staged_proposal_controls(&txid)? {
            if let crate::store::proposals::StagedProposalControl::Decline(proof) = staged {
                if let Ok(decision) = crate::table::proposal_lifecycle::DeclineStatement::verify(
                    &proof.proof,
                    &self.context,
                    &roster,
                ) {
                    if decision.txid() == txid && decision.slot() == proof.slot {
                        declines.push(proof);
                    }
                }
            }
        }
        let control = ProposalControlUpdate {
            origin_carried: true,
            txid,
            origin: Some(terms),
            origin_slot,
            declines,
            now,
            members: self.identity.members as u8,
            threshold: self.identity.threshold as u8,
            my_slot: self.identity.my_slot,
            artifact: None,
        };
        let existing = self.ledger.proposal_lifecycle(&txid)?;
        let complete = existing.as_ref().is_some_and(|s| s.quorum_complete);
        let own_publication = object.author == self.identity.my_slot;
        let recovered_authorization =
            if own_publication && self.ledger.exact_authorization(&txid)?.is_none() {
                Some(crate::store::proposals::ExactAuthorization {
                    txid,
                    outpoints: evidence.iter().map(|e| e.outpoint()).collect(),
                    baseline_commitment: checked.baseline(),
                    review_commitment: sign_protocol::digest(
                        b"recovered-own-publication",
                        &checked.id(),
                    ),
                    terms_id: None,
                    incarnation: existing.as_ref().map_or(1, |s| s.incarnation),
                    recovered: true,
                    state: crate::store::latch::LatchState::Signed,
                })
            } else {
                None
            };
        let index = MotionIndexUpdate {
            txid,
            inputs: evidence.iter().map(|e| e.outpoint()).collect(),
            amount_sat: None,
            recipient: None,
            signatures: if complete {
                u32::from(self.identity.threshold)
            } else {
                1
            },
            threshold: u32::from(self.identity.threshold),
            own_cells: own_publication || existing.as_ref().is_some_and(|s| s.own_cells),
            own_complete: own_publication || existing.as_ref().is_some_and(|s| s.own_complete),
            quorum_complete: complete,
            details_available: true,
            summary: None,
            recovered_authorization,
        };
        self.ledger.commit_inbound(CommitBatch {
sighted: &[Sighting {
                    signing_complete: false,
                    header: &header,
                    psbt: &psbt,
                }],
artifacts: &[artifact],
controls: &[control],
indices: &[index],
introducers: [(txid, object.author)].into_iter().collect(),
tickets: &[ticket],
..Default::default()
})?;
        self.ledger.fixed_inbox_outcome(slot, true)?;
        Ok(txid)
    }

    pub(crate) fn fixed_protocol_payment(&self, txid: &Txid) -> Result<bool, SpendError> {
        Ok(self.ledger.fixed_payment(txid)?.is_some()
            || self
                .ledger
                .fixed_proposer_for_payment(txid, self.identity.my_slot)?
                .is_some()
            || !self.ledger.fixed_session_proposers(txid)?.is_empty())
    }

    /// A retained inbox proof or final signature vector has another public step. This is
    /// scheduling advice only: it grants no signing or network authority, and a
    /// current protected-object/wallet/policy check still precedes admission.
    pub fn public_inbox_continuation_ready(&self) -> bool {
        if self.ensure_usable().is_err() {
            return false;
        }
        if self.repair_proof_ready() {
            return true;
        }
        self.inbox_proof_ready() || self.display_step_ready()
    }

    fn inbox_proof_ready(&self) -> bool {
        if let Some(owner) = &self.fixed_inbox_check {
            return match &owner.proof {
                InboxProof::Manifest(_) => true,
                InboxProof::Approval(approval) => approval.checking(),
            };
        }
        if let Some(state) = &self.tally {
            return !state.inbox_resume_pending()
                && state
                    .aggregation
                    .as_ref()
                    .is_some_and(|work| work.checking());
        }
        false
    }

    /// Advance one step of the already-retained public inbox proof. A stale hint
    /// cannot select another inbox object, refill nonces, drive the courier or
    /// enter signing. The ordinary inbox path still reopens the exact protected
    /// source on every step and rechecks current wallet/policy before adoption.
    /// Final admission may own storage work or queue bounded evidence repair;
    /// the host must capture/drain that completion before further work. A
    /// completed approval stays pinned for the next ordinary reduction of
    /// that same protected inbox slot. Final aggregation may advance one Bitcoin
    /// input here. Saving its result still requires an ordinary turn that reopens
    /// the current wallet facts, policy and authenticated contribution sources.
    ///
    /// For an explicitly selected retired signer observation the same lane
    /// can instead advance one public check. Only a later observation that
    /// reopens the original fragments, approval sources and funding context
    /// can expose any resulting signer rows.
    /// An active finite relay repair can also own a replayed approval here.
    /// Its partials are checked individually before the pump may admit that
    /// exact authenticated replay. Expiry or signing handoff drops the work.
    ///
    /// The deadline bounds new work only. `true` means an existing step was
    /// attempted, not that the object was accepted or a signature was made.
    pub fn continue_public_inbox_until(
        &mut self,
        wallet: &impl super::WalletView,
        now: u64,
        deadline: NativeDeadline,
    ) -> Result<bool, SpendError> {
        if !self.poll_tally_storage_completion()? {
            return Ok(false);
        }
        if deadline.remaining().is_err() || !self.public_inbox_continuation_ready() {
            return Ok(false);
        }
        self.ensure_usable()?;
        if !self.inbox_proof_ready() {
            // Display work observes public mathematics only. It must
            // never enter inbox adoption or initialize payment configuration.
            if deadline.remaining().is_err() {
                return Ok(false);
            }
            if self.step_display() {
                return Ok(true);
            }
            return self.step_repair_proof_until(now, deadline);
        }
        self.ensure_payment_configuration()?;
        if deadline.remaining().is_err() {
            return Ok(false);
        }
        self.fixed_inbox_turn(wallet, now, true)?;
        Ok(true)
    }

    /// One authenticated sender per turn. Missing wallet/session data waits
    /// without blocking that sender's later independent payments.
    pub(crate) fn fixed_progress_inbox(
        &mut self,
        wallet: &impl super::WalletView,
        now: u64,
    ) -> Result<bool, SpendError> {
        self.fixed_inbox_turn(wallet, now, false)
    }

    fn fixed_inbox_turn(
        &mut self,
        wallet: &impl super::WalletView,
        now: u64,
        public_step_only: bool,
    ) -> Result<bool, SpendError> {
        if self
            .tally
            .as_ref()
            .is_some_and(|state| state.completion_pending())
        {
            return Ok(false);
        }
        if self.fixed_inbox_check.is_none() {
            if let Some(state) = &mut self.tally {
                if state.inbox_resume_pending() {
                    // A completed writer owns its exact original first. The
                    // aggregate's triggering approval remains queued until save.
                    state.aggregation = None;
                } else if state.aggregation.is_some() {
                    return self.progress_completion_work(wallet, now, public_step_only);
                }
            }
        }
        let pending = self.fixed_inbox_check.as_ref().map(|job| job.object.slot);
        // Taking a recovery resume consumes it. Leave it with its original
        // owner while the retained inbox proof finishes or is refused.
        let repaired = if pending.is_none() {
            self.tally_take_approval_recovery_resume()
        } else {
            None
        };
        let resume = pending.or_else(|| {
            repaired
                .as_ref()
                .map(|object| object.slot)
                .or_else(|| self.tally_take_own_use_resume())
        });
        let slots = match resume {
            Some(slot) => vec![slot],
            None => self
                .ledger
                .fixed_ready_objects(self.fixed_inbox_after, 20)?,
        };
        for slot in slots {
            let object = match self.ledger.fixed_read_object(slot) {
                Ok(object) => object,
                Err(LedgerError::ContextMismatch) => {
                    self.fixed_inbox_check = None;
                    self.ledger.fixed_inbox_outcome(slot, false)?;
                    continue;
                }
                Err(e) => {
                    self.fixed_inbox_check = None;
                    return Err(e.into());
                }
            };
            if self
                .fixed_inbox_check
                .as_ref()
                .is_some_and(|job| job.object != object)
            {
                self.fixed_inbox_check = None;
                return Err(LedgerError::ContextMismatch.into());
            }
            if object.kind == 3 {
                continue;
            }
            if repaired
                .as_deref()
                .is_some_and(|original| original != &object)
            {
                return Err(LedgerError::ContextMismatch.into());
            }
            let settled = match self.ledger.is_settled(&object.txid) {
                Ok(value) => value,
                Err(error) => {
                    self.fixed_inbox_check = None;
                    return Err(error.into());
                }
            };
            if settled {
                self.fixed_inbox_check = None;
                // S17: it arrived before the payment settled. The payment is
                // history, so drop the object and its charge.
                self.ledger.fixed_inbox_outcome(slot, false)?;
                continue;
            }
            self.fixed_inbox_after = object.author;
            // Every outcome of this one object is decided below; none of them
            // stops intake of other objects unless the store itself failed.
            let result = if object.kind == 2 {
                match self.fixed_progress_manifest(wallet, &object, now) {
                    Ok(Poll::Pending) => return Ok(false),
                    Ok(Poll::Ready(_)) => Ok(()),
                    Err(error) => Err(error),
                }
            } else {
                match self.fixed_reduce_approval(wallet, &object, now, public_step_only) {
                    Ok(Poll::Pending) => return Ok(false),
                    Ok(Poll::Ready(())) => Ok(()),
                    Err(error) => Err(error),
                }
            };
            match result {
                Ok(()) => {
                    if object.kind == 2 {
                        self.tally_note_repair_admission(object.txid);
                    }
                    // The decision uses verified contributions plus existing F1,
                    // never the sender's claim that a group can finish. Persist
                    // preparation only; the normal executor consumes and signs.
                    if object.kind == 1 {
                        match self.fixed_prepare_useful_proposer(wallet, &object.txid) {
                            Ok(_)
                            | Err(SpendError::Signing)
                            | Err(SpendError::SigningUnnecessary)
                            | Err(SpendError::SigningRouteBlocked) => {}
                            Err(SpendError::Store(LedgerError::Capacity)) => {
                                self.ledger
                                    .musig2_set_status(&object.txid, Some("local_capacity"))?;
                            }
                            Err(error) if error.payment_scoped() => {
                                self.ledger.fixed_payment_fault(&object.txid, true)?;
                            }
                            Err(error) => return Err(error),
                        }
                        if self.storage_pending() {
                            return Ok(false);
                        }
                    }
                }
                Err(SpendError::InvalidPayment) => self.ledger.fixed_inbox_outcome(slot, false)?,
                Err(error @ SpendError::Store(e))
                    if e != LedgerError::Capacity && !error.payment_scoped() =>
                {
                    return Err(error)
                }
                Err(_) => self.ledger.fixed_defer_object(slot)?,
            }
            return Ok(true);
        }
        // No incoming object used this turn. An ordinary relay drive can
        // service a selected display without changing the inbox result that
        // receive, offer promotion and signing progress rely on.
        if !public_step_only {
            self.step_display();
        }
        Ok(true)
    }

    fn fixed_reduce_approval(
        &mut self,
        wallet: &impl super::WalletView,
        object: &crate::store::orderings::fixed_inbox::Object,
        now: u64,
        public_step_only: bool,
    ) -> Result<Poll<()>, SpendError> {
        if self.tally.is_some() {
            return self.fixed_progress_incoming_approval(wallet, object, now, public_step_only);
        }
        let _ = public_step_only;
        let approval = sign_protocol::Approval::decode(&object.body)
            .map_err(|_| SpendError::InvalidPayment)?;
        let checked = self
            .fixed_held_sessions(wallet, &object.txid)?
            .into_iter()
            .find(|s| s.id() == approval.manifest)
            .ok_or(SpendError::NoSuchMotion)?;
        let progress = self.fixed_complete_session(wallet, &checked, now)?;
        Ok(if progress.pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        })
    }

    /// Each peer slot and the optional local original are independently
    /// authenticated by the store. The local original supersedes a peer
    /// slot for the same proposer only after both have been checked.
    fn visit_held_sources(
        &self,
        txid: &Txid,
        mut visit: impl FnMut(HeldSource) -> Result<(), SpendError>,
    ) -> Result<(), SpendError> {
        for author in self.ledger.fixed_session_proposers(txid)? {
            let (id, bytes) = self
                .ledger
                .fixed_session_manifest_observation(txid, author)?
                .ok_or(SpendError::InvalidPayment)?;
            visit(HeldSource {
                author,
                id: Some(id),
                bytes,
            })?;
        }
        if let Some(record) = self
            .ledger
            .fixed_proposer_for_payment(txid, self.identity.my_slot)?
        {
            if let Some(reference) = record.manifest {
                visit(HeldSource {
                    author: record.seat,
                    id: None,
                    bytes: self.ledger.fixed_read(&reference)?,
                })?;
            }
        }
        Ok(())
    }

    pub(super) fn held_sources(&self, txid: &Txid) -> Result<Vec<HeldSource>, SpendError> {
        let mut sources = Vec::new();
        self.visit_held_sources(txid, |source| {
            sources.push(source);
            Ok(())
        })?;
        Ok(sources)
    }

    #[cfg_attr(debug_assertions, track_caller)]
    pub(crate) fn fixed_held_sessions(
        &self,
        wallet: &impl super::WalletView,
        txid: &Txid,
    ) -> Result<Vec<Arc<Checked>>, SpendError> {
        #[cfg(debug_assertions)]
        let diagnostic = std::env::var_os("MDK_TALLY_TRACE")
            .is_some()
            .then(crate::clock::Instant::now);
        let mut sessions = std::collections::BTreeMap::new();
        self.visit_held_sources(txid, |source| {
            let checked = self.fixed_checked_bytes(wallet, &source.bytes, source.author)?;
            source.validate(txid, &checked)?;
            sessions.insert(source.author, checked);
            Ok(())
        })?;
        #[cfg(debug_assertions)]
        if let Some(start) = diagnostic {
            let elapsed = start.elapsed().as_micros();
            if elapsed >= 50_000 {
                let caller = std::panic::Location::caller();
                let module = caller.file().rsplit('/').next().unwrap_or("unknown");
                eprintln!(
                    "Tally held lookup: caller={module}:{} work_us={elapsed}",
                    caller.line()
                );
            }
        }
        Ok(sessions.into_values().collect())
    }

    #[cfg(test)]
    pub(crate) fn fixed_held_session(
        &self,
        wallet: &impl super::WalletView,
        txid: &Txid,
    ) -> Result<Option<Checked>, SpendError> {
        let manifest = if let Some(p) = self
            .ledger
            .fixed_proposer_for_payment(txid, self.identity.my_slot)?
        {
            let Some(reference) = p.manifest else {
                return Ok(None);
            };
            Some(
                sign_protocol::Manifest::decode(&self.ledger.fixed_read(&reference)?)
                    .map_err(|_| SpendError::InvalidPayment)?,
            )
        } else if let Some(ProtocolPlan::Fixed { manifest }) =
            self.ledger.admission_protocol_plan(txid)?
        {
            Some(
                sign_protocol::Manifest::decode(&manifest)
                    .map_err(|_| SpendError::InvalidPayment)?,
            )
        } else {
            None
        };
        manifest
            .map(|m| {
                let author = m.proposal.proposer;
                self.fixed_check_manifest(wallet, m, author)
            })
            .transpose()
    }

    /// Explicit proposer approval fixes all groups and allocations before any
    /// signature is released. A retry restores the same saved plan.
    pub(crate) fn fixed_commit_proposer(
        &mut self,
        wallet: &impl super::WalletView,
        chain: &impl crate::table::seams::ChainView,
        review: &ReviewedPayment,
        overlap_acknowledgement: Option<[u8; 32]>,
        now: u64,
    ) -> Result<SpendReceipt, SpendError> {
        use crate::store::{latch::LatchState, proposals::ExactAuthorization};
        self.ensure_proposal_review_authority(wallet, chain, review, overlap_acknowledgement)?;
        let stored = self
            .ledger
            .motion(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?;
        let context = self.fixed_context(wallet, &stored.psbt, self.identity.my_slot)?;
        // New Tally originations bind consent only with an executable exact
        // plan. Previously saved approvals keep the existing continuation path.
        let new_tally =
            self.tally.is_some() && self.ledger.exact_authorization(&review.txid())?.is_none();
        let candidate = if new_tally {
            Some(self.tally_select_proposer_plan(&context, &stored)?)
        } else {
            self.fixed_proposer_plan(&context, &stored)?
        };
        let Some(plan) = candidate else {
            self.ledger.fixed_prepare_signing_payment(
                review.txid(),
                context.profile(),
                review.baseline_commitment,
                self.identity.my_slot,
            )?;
            let authorization = ExactAuthorization {
                txid: review.txid(),
                outpoints: review.inputs.clone(),
                baseline_commitment: review.baseline_commitment,
                review_commitment: context.payment_review(),
                terms_id: review.terms_id,
                incarnation: review.incarnation,
                recovered: false,
                state: LatchState::Signing,
            };
            crate::table::fixed_proposing::authorize_payment(&mut self.ledger, &authorization)
                .map_err(execution_error)?;
            return Ok(SpendReceipt {
                txid: review.txid(),
                signatures: 0,
                event_id: None,
                broadcast: None,
                progress_error: None,
            });
        };
        if self.tally.is_some()
            && self
                .ledger
                .fixed_proposer_for_payment(&review.txid(), self.identity.my_slot)?
                .is_none()
        {
            self.tally_prepare_proposer(&plan, Some(review))?;
            return Ok(SpendReceipt {
                txid: review.txid(),
                signatures: 0,
                event_id: None,
                broadcast: None,
                progress_error: None,
            });
        }
        let commitment = plan.review().map_err(|_| SpendError::InvalidPayment)?;
        if self.ledger.exact_authorization(&review.txid())?.is_none() {
            let authorized = crate::table::fixed_proposing::authorize(
                &mut self.ledger,
                &plan,
                &ExactAuthorization {
                    txid: review.txid(),
                    outpoints: review.inputs.clone(),
                    baseline_commitment: review.baseline_commitment,
                    review_commitment: commitment,
                    terms_id: review.terms_id,
                    incarnation: review.incarnation,
                    recovered: false,
                    state: LatchState::Signing,
                },
            );
            self.fixed_proposer_outcome(&review.txid(), authorized)?;
        }
        let progress = self.fixed_finish_proposer(wallet, &context, &plan, now)?;
        Ok(SpendReceipt {
            txid: review.txid(),
            signatures: progress.signatures,
            event_id: None,
            broadcast: None,
            progress_error: None,
        })
    }

    pub(super) fn fixed_proposer_plan(
        &mut self,
        context: &crate::motion::signing_context::Context,
        stored: &crate::store::orderings::StoredMotion,
    ) -> Result<Option<crate::motion::signing_context::PreparedProposal>, SpendError> {
        if self.tally.is_some() {
            return self.tally_proposer_plan(context, stored);
        }
        if let Some(p) = self
            .ledger
            .fixed_proposer_for_payment(&stored.header.txid, self.identity.my_slot)?
        {
            return context
                .restore_proposal(&self.ledger.fixed_read(&p.plan)?)
                .map(Some)
                .map_err(|_| SpendError::InvalidPayment);
        }
        let Some(selection) = crate::motion::nonce_selection::select(
            context.profile(),
            &self.ledger.fixed_held_offers()?,
        )
        .map_err(|_| SpendError::InvalidPayment)?
        else {
            return Ok(None);
        };
        let origin = self
            .ledger
            .proposal_lifecycle(&stored.header.txid)?
            .and_then(|s| s.origin)
            .ok_or(SpendError::InvalidPayment)?;
        context
            .prepare_proposal(
                sign_protocol::Proposal {
                    proposer: self.identity.my_slot,
                    psbt: stored.psbt.clone(),
                    origin_stamp: origin.proof,
                    memo: if stored.first_seen_from == crate::motion::header::FirstSeenFrom::Mine {
                        stored.header.memo.clone()
                    } else {
                        String::new()
                    },
                    replaces: stored.header.replaces,
                },
                selection.offers,
                selection.groups,
            )
            .map(Some)
            .map_err(|_| SpendError::InvalidPayment)
    }

    pub(in crate::table::member) fn fixed_proposer_outcome<T>(
        &self,
        txid: &Txid,
        outcome: Result<T, crate::table::fixed_signing::Error>,
    ) -> Result<T, SpendError> {
        match outcome {
            Ok(value) => Ok(value),
            Err(error) => {
                match &error {
                    crate::table::fixed_signing::Error::Window(nonce_windows::Error::Marker(
                        nonce_marker::MarkerError::Unavailable,
                    )) => self.ledger.fixed_marker_wait(txid, true)?,
                    crate::table::fixed_signing::Error::Window(nonce_windows::Error::Marker(
                        nonce_marker::MarkerError::Refused,
                    )) => self
                        .ledger
                        .musig2_set_status(txid, Some("public_evidence_unavailable"))?,
                    _ => {}
                }
                Err(execution_error(error))
            }
        }
    }
    fn fixed_finish_proposer(
        &mut self,
        wallet: &impl super::WalletView,
        context: &crate::motion::signing_context::Context,
        plan: &crate::motion::signing_context::PreparedProposal,
        now: u64,
    ) -> Result<FixedProgress, SpendError> {
        let checked = if let Some(checked) =
            crate::table::fixed_proposing::saved(&self.ledger, context, plan)
                .map_err(execution_error)?
        {
            checked
        } else {
            if self.tally.is_some() {
                self.tally_prepare_proposer_output(context, plan)?;
                return Ok(FixedProgress::pending());
            }
            let secret = match self.fixed_scheme()? {
                Scheme::Musig2 => Secret::Musig2(self.account.wallet_signer()),
                Scheme::Frost => {
                    {
                        Secret::Frost(self.frost_share.as_deref().ok_or(SpendError::Signing)?)
                    }
                }
            };
            match crate::table::fixed_proposing::produce(
                &mut self.ledger,
                context,
                plan,
                secret,
                &mut self.runtime,
            ) {
                Ok(checked) => checked,
                Err(crate::table::fixed_signing::Error::Window(nonce_windows::Error::Marker(
                    error,
                ))) => {
                    match error {
                        nonce_marker::MarkerError::Unavailable => self.ledger.fixed_marker_wait(
                            &plan.txid().map_err(|_| SpendError::InvalidPayment)?,
                            true,
                        )?,
                        nonce_marker::MarkerError::Refused => self.ledger.musig2_set_status(
                            &plan.txid().map_err(|_| SpendError::InvalidPayment)?,
                            Some("public_evidence_unavailable"),
                        )?,
                    }
                    return Err(SpendError::Signing);
                }
                Err(error) => return Err(execution_error(error)),
            }
        };
        if self.tally.is_some()
            && self.tally_prepare_proposer_publication(
                &checked,
                plan.id().map_err(|_| SpendError::InvalidPayment)?,
                now,
            )?
        {
            return Ok(FixedProgress::pending());
        }
        self.ledger
            .musig2_set_status(&plan.txid().map_err(|_| SpendError::InvalidPayment)?, None)?;
        if self.tally.is_some() {
            if self.tally_prepare_proposer_queue(
                &checked,
                plan.id().map_err(|_| SpendError::InvalidPayment)?,
                now,
            )? {
                return Ok(FixedProgress::pending());
            }
            return self.fixed_complete_session(wallet, &checked, now);
        }
        crate::table::fixed_proposing::queue(
            &mut self.ledger,
            &checked,
            plan.id().map_err(|_| SpendError::InvalidPayment)?,
            &self.stream,
            &self.seal,
            &self.publisher,
            &self.relay_list_hash,
            now,
            8,
            &mut self.runtime,
        )
        .map_err(execution_error)?;
        self.fixed_complete_session(wallet, &checked, now)
    }

    /// Progress retained key-path signing and public completion after fresh
    /// chain evidence. This never creates a new payment approval.
    pub fn progress_signing_pending(
        &mut self,
        wallet: &impl super::WalletView,
        now: u64,
    ) -> Result<(), SpendError> {
        if !self.poll_tally_storage_completion()? {
            return Ok(());
        }
        self.fixed_scheme()?;
        if !self.fixed_progress_inbox(wallet, now)? {
            return Ok(());
        }
        match self.fixed_progress_pending(wallet, now) {
            Ok(())
            | Err(SpendError::SigningUnnecessary)
            | Err(SpendError::SigningRouteBlocked)
            | Err(SpendError::StaleChain)
            | Err(SpendError::Signing) => {}
            Err(error) => return Err(error),
        }
        if self.storage_pending() {
            return Ok(());
        }
        match self.fixed_repair_completed(wallet, now) {
            Err(SpendError::StaleChain)
            | Err(SpendError::SigningUnnecessary)
            | Err(SpendError::SigningRouteBlocked) => Ok(()),
            result => result,
        }
    }

    /// This seat's own verified approval, read back from the relays, used the
    /// positions of `groups`. Mark them used in the marker and the journal
    /// whatever this copy's consent says, so a rollback that lost the local
    /// record can't lend them to another context. The evidence is this seat's
    /// own signature, so no other member's claim is trusted.
    fn fixed_burn_own_positions(
        &mut self,
        checked: &Checked,
        groups: &[u32],
    ) -> Result<(), SpendError> {
        let marker = nonce_marker::installed();
        let plan = checked
            .plan(self.identity.my_slot, groups)
            .map_err(|_| SpendError::InvalidPayment)?;
        let act = plan.id().map_err(|_| SpendError::InvalidPayment)?;
        for (window, mask) in &plan.claims {
            let offer = checked
                .manifest()
                .offers
                .iter()
                .find(|o| o.id().ok() == Some(*window))
                .ok_or(SpendError::InvalidPayment)?;
            let (allocation, scope) = match offer {
                crate::motion::sign_protocol::ManifestOffer::Legacy(offer) => {
                    (*window, offer.descriptor.scope.clone())
                }
                crate::motion::sign_protocol::ManifestOffer::Tally(offer) => {
                    let id = offer.header.id().map_err(|_| SpendError::InvalidPayment)?;
                    let Some(local) = self.ledger.tally_supply()?.windows.get(&id).cloned() else {
                        continue;
                    };
                    (
                        local.allocation,
                        crate::store::tally_supply::scope(&offer.header),
                    )
                }
            };
            match nonce_windows::burn_optional(
                &mut self.ledger,
                marker.as_deref(),
                allocation,
                &scope,
                *mask,
                plan.manifest,
                act,
            ) {
                Err(nonce_windows::Error::Store(e)) => return Err(SpendError::Store(e)),
                Err(nonce_windows::Error::Invalid) => return Err(SpendError::InvalidPayment),
                // Nothing else here stops the evidence being counted: a host
                // that can't answer still gets the journal mark.
                _ => {}
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn fixed_test_burn_own_positions(
        &mut self,
        checked: &Checked,
        groups: &[u32],
    ) -> Result<(), SpendError> {
        self.fixed_burn_own_positions(checked, groups)
    }

    pub(super) fn fixed_local_run_unusable(&self, checked: &Checked) -> Result<bool, SpendError> {
        let author = self.identity.my_slot;
        if author == checked.profile().proposer {
            return Ok(false);
        }
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & (1u32 << author) != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        if groups.is_empty() {
            return Ok(false);
        }
        let plan = checked
            .plan(author, &groups)
            .map_err(|_| SpendError::InvalidPayment)?;
        let id = plan.id().map_err(|_| SpendError::InvalidPayment)?;
        if let Some(act) = self
            .ledger
            .fixed_act_lookup(id)?
            .filter(|a| a.result.is_some())
        {
            // A released result is done. An unreleased one is still usable
            // only while its positions stand for this context: recovery may
            // since have found another claim on them or retired a window.
            return Ok(act.released.is_none() && !self.ledger.fixed_claims_stand(&act, id)?);
        }
        if self.tally.is_some() {
            return self.tally_run_unusable(checked, &plan, id);
        }
        let windows = self.ledger.nonce_windows()?;
        Ok(plan.claims.iter().any(|(window, mask)| {
            windows.windows.get(window).is_none_or(|w| {
                w.retired.is_some()
                    || w.used() & mask != 0
                        && !w.claimed_by(crate::store::nonce_windows::Claim {
                            mask: *mask,
                            owner: checked.id(),
                            transcript: id,
                        })
            })
        }))
    }

    fn fixed_prepare_useful_proposer(
        &mut self,
        wallet: &impl super::WalletView,
        txid: &Txid,
    ) -> Result<Option<crate::store::fixed_proposals::Proposal>, SpendError> {
        let state = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        if !state.permits_dispatch()
            || state.chain_suppressed
            || state.quorum_complete
            || !self.ledger.musig2_chain_fresh(txid)
            || self
                .ledger
                .fixed_payment(txid)?
                .is_some_and(|p| p.completion.is_some())
        {
            return Ok(None);
        }
        let mut own = self
            .ledger
            .fixed_proposer_for_payment(txid, self.identity.my_slot)?;
        if own.is_none() {
            if let Some(auth) = self
                .ledger
                .exact_authorization(txid)?
                .filter(|a| !a.recovered && a.state != crate::store::latch::LatchState::Released)
            {
                let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
                let context = self.fixed_context(wallet, &stored.psbt, self.identity.my_slot)?;
                if auth.review_commitment == context.payment_review()
                    && auth.incarnation == state.incarnation
                {
                    let sessions = self.fixed_held_sessions(wallet, txid)?;
                    let covered = sessions
                        .iter()
                        .flat_map(|s| s.manifest().groups.iter().map(|g| g.mask))
                        .collect::<std::collections::BTreeSet<_>>();
                    // Start an alternative only if every held route for this
                    // seat is unusable. A conflict is scoped to its own root.
                    let mut usable = false;
                    for session in &sessions {
                        if !session
                            .manifest()
                            .groups
                            .iter()
                            .any(|group| group.mask & (1u32 << self.identity.my_slot) != 0)
                            || self.fixed_local_run_unusable(session)?
                        {
                            continue;
                        }
                        if self.tally.is_some()
                            && !self.tally_has_inflight_vector()
                            && self.tally_session_assessment(session).is_ok_and(|a| {
                                a.state == crate::motion::tally_readiness::State::Blocked
                            })
                        {
                            continue;
                        }
                        usable = true;
                        break;
                    }
                    let initial = stored.first_seen_from
                        == crate::motion::header::FirstSeenFrom::Mine
                        || !usable;
                    let signed = if initial {
                        0
                    } else {
                        self.fixed_contributions(wallet, txid)?
                            .iter()
                            .filter(|(_, _, signed)| *signed)
                            .fold(0u32, |mask, (seat, _, _)| mask | (1u32 << seat))
                    };
                    let missing = context
                        .profile()
                        .groups()
                        .map_err(|_| SpendError::InvalidPayment)?
                        .into_iter()
                        .filter(|group| group & signed == *group && !covered.contains(group))
                        .collect::<Vec<_>>();
                    if initial || !missing.is_empty() {
                        if let Some(plan) = self.fixed_proposer_plan(&context, &stored)? {
                            // Extra work must actually add a group of verified
                            // signers. Do not allocate a different incomplete
                            // layout merely because a useful group is missing.
                            if initial || plan.group_masks().any(|mask| missing.contains(&mask)) {
                                if self.tally.is_some() {
                                    self.tally_prepare_proposer(&plan, None)?;
                                    return Ok(None);
                                }
                                let prepared =
                                    crate::table::fixed_proposing::prepare(&mut self.ledger, &plan);
                                own = Some(self.fixed_proposer_outcome(txid, prepared)?);
                            }
                        }
                    }
                }
            }
        }
        self.ledger.fixed_planning_checked(txid)?;
        Ok(own)
    }

    pub(crate) fn fixed_progress_pending(
        &mut self,
        wallet: &impl super::WalletView,
        now: u64,
    ) -> Result<(), SpendError> {
        if !self.poll_tally_storage_completion()? {
            return Ok(());
        }
        if self.tally_delivery_read_pending(now)? {
            // Chain refresh also reaches this dispatcher. Rechecking an
            // already-saved contribution must not crowd out its original
            // finite public read. Receipt adoption above and actual retained
            // payment continuations keep priority; this predicate releases on
            // completion, expiry or lost read ownership, without moving the
            // fair payment cursor or granting any new signing authority.
            return Ok(());
        }
        let active = self.take_tally_payment_turn()?;
        // Service a retained private operation first. A successful public
        // receipt earns its own payment one turn before ordinary rotation.
        let target = active.map(|(txid, _)| txid);
        let target = target.or_else(|| self.tally.as_mut()?.proposer_to_publish.take());
        let next = match target {
            Some(txid) => Some(txid),
            None => self.ledger.fixed_pending_payment(self.fixed_work_after)?,
        };
        let Some(txid) = next else {
            return Ok(());
        };
        // The fair cursor moves first, so one payment's failure never takes
        // another payment's turn.
        self.fixed_work_after = Some(txid);
        #[cfg(debug_assertions)]
        let started = crate::clock::Instant::now();
        let progress =
            self.fixed_progress_payment(wallet, txid, active.map(|(_, proposer)| proposer), now);
        #[cfg(debug_assertions)]
        if self.tally.is_some() && std::env::var_os("MDK_TALLY_TRACE").is_some() {
            // Closed local facts only; no transaction, key or remote payload.
            let outcome = match progress {
                Ok(()) => "ready",
                Err(error) if error.payment_scoped() => "payment-refused",
                Err(_) => "store-refused",
            };
            eprintln!(
                "Tally payment progress: seat={} active={} pending={} outcome={outcome} work_us={}",
                self.identity.my_slot,
                active.is_some(),
                self.storage_pending(),
                started.elapsed().as_micros()
            );
            if let Err(error) = progress {
                if error.payment_scoped() {
                    eprintln!("Tally payment refusal: {error:?}");
                }
            }
        }
        match progress {
            Ok(()) if self.storage_pending() => Ok(()),
            Ok(()) => Ok(self.ledger.fixed_payment_fault(&txid, false)?),
            Err(
                e @ (SpendError::SigningUnnecessary
                | SpendError::SigningRouteBlocked
                | SpendError::StaleChain
                | SpendError::Signing),
            ) => Err(e),
            // A failure that belongs to this payment is shown on it; the pass
            // continues. Store-level failures still stop it.
            Err(e) if e.payment_scoped() => Ok(self.ledger.fixed_payment_fault(&txid, true)?),
            Err(e) => Err(e),
        }
    }

    fn fixed_progress_payment(
        &mut self,
        wallet: &impl super::WalletView,
        txid: bitcoin::Txid,
        active: Option<u8>,
        now: u64,
    ) -> Result<(), SpendError> {
        if self.ledger.fixed_closed_cleanup_pending(&txid)? {
            self.ledger.fixed_finish_closed_work(&txid)?;
            self.fixed_session_turn.remove(&txid);
            return Ok(());
        }
        if !self.ledger.musig2_chain_fresh(&txid) {
            return Ok(());
        }
        let state = self
            .ledger
            .proposal_lifecycle(&txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        if !state.permits_dispatch() || state.chain_suppressed {
            return Ok(());
        }
        if state.quorum_complete
            && self
                .ledger
                .fixed_payment(&txid)?
                .is_some_and(|p| p.completion.is_none())
        {
            let stored = self.ledger.motion(&txid)?.ok_or(SpendError::NoSuchMotion)?;
            let context = self.fixed_context(wallet, &stored.psbt, stored.header.proposer_slot)?;
            let psbt =
                bitcoin::Psbt::deserialize(&stored.psbt).map_err(|_| SpendError::InvalidPayment)?;
            let complete = context
                .verify_completion(&psbt)
                .map_err(|_| SpendError::InvalidPayment)?;
            self.ledger
                .fixed_save_completion(&complete, self.identity.my_slot)?;
        }
        if self
            .ledger
            .fixed_payment(&txid)?
            .is_some_and(|p| p.completion.is_some())
        {
            let stored = self.ledger.motion(&txid)?.ok_or(SpendError::NoSuchMotion)?;
            let context = self.fixed_context(wallet, &stored.psbt, stored.header.proposer_slot)?;
            crate::table::fixed_completion::queue(
                &mut self.ledger,
                &context,
                &txid,
                &self.stream,
                &self.seal,
                &self.publisher,
                &self.relay_list_hash,
                now,
                &mut self.runtime,
            )
            .map_err(execution_error)?;
            self.ledger.fixed_retire_private_work(&txid)?;
            self.fixed_session_turn.remove(&txid);
            return Ok(());
        }
        // An entered vector has priority over speculative preparation of a
        // different proposer, which could change the checkpoint it just read.
        let own = if active.is_some() {
            None
        } else {
            self.fixed_prepare_useful_proposer(wallet, &txid)?
        };
        if self.storage_pending() {
            return Ok(());
        }
        let mut proposers = self.ledger.fixed_session_proposers(&txid)?;
        if let Some(p) = &own {
            if !proposers.contains(&p.seat) {
                proposers.push(p.seat);
            }
        }
        proposers.sort_unstable();
        let after = self.fixed_session_turn.get(&txid).copied().unwrap_or(19);
        let Some(proposer) = active.or_else(|| {
            proposers
                .iter()
                .copied()
                .find(|seat| *seat > after)
                .or_else(|| proposers.first().copied())
        }) else {
            return Ok(());
        };
        self.fixed_session_turn.insert(txid, proposer);
        if let Some(p) = own.filter(|p| p.seat == proposer) {
            let body = self.ledger.fixed_read(&p.plan)?;
            let template =
                sign_protocol::Manifest::decode(&body).map_err(|_| SpendError::InvalidPayment)?;
            let context = self.fixed_context(wallet, &template.proposal.psbt, p.seat)?;
            let plan = crate::table::fixed_proposing::restore_plan(&self.ledger, &context, &body)
                .map_err(|_| SpendError::InvalidPayment)?;
            self.fixed_finish_proposer(wallet, &context, &plan, now)?;
        } else {
            self.fixed_continue_approval(wallet, txid, proposer, now, None)?;
        }
        Ok(())
    }

    pub(in crate::table::member) fn fixed_continue_approval(
        &mut self,
        wallet: &impl super::WalletView,
        txid: bitcoin::Txid,
        proposer: u8,
        now: u64,
        original: Option<([u8; 32], NativeDeadline)>,
    ) -> Result<bool, SpendError> {
        let Some(checked) = measure_public_work("continuation-held", || {
            self.fixed_held_sessions(wallet, &txid)
        })?
        .into_iter()
        .find(|s| s.profile().proposer == proposer) else {
            return Ok(false);
        };
        let Some(auth) = self.ledger.exact_authorization(&txid)? else {
            return Ok(false);
        };
        if auth.recovered
            || auth.state == crate::store::latch::LatchState::Released
            || auth.review_commitment != checked.review_commitment()
            || auth.baseline_commitment != checked.baseline()
        {
            return Ok(false);
        }
        if let Some((id, _)) = original {
            let author = self.identity.my_slot;
            let groups = checked
                .manifest()
                .groups
                .iter()
                .filter(|group| group.mask & (1u32 << author) != 0)
                .map(|group| group.mask)
                .collect::<Vec<_>>();
            let selected = checked
                .plan(author, &groups)
                .and_then(|plan| {
                    plan.id()
                        .map_err(|_| crate::motion::signing_context::Error::Binding)
                })
                .map_err(|_| SpendError::InvalidPayment)?;
            if selected != id {
                return Err(SpendError::Signing);
            }
        }
        let review =
            measure_public_work("continuation-review", || self.review_motion(wallet, &txid))?;
        // Public wallet/manifest review can consume this bounded host turn.
        // Recheck immediately before the shared approval/signing entry; an
        // expired turn cannot use its earlier eligibility as permission.
        if original.is_some_and(|(_, end)| end.remaining().is_err()) {
            return Ok(false);
        }
        measure_public_work("continuation-approval", || {
            self.fixed_commit_approval(wallet, &review, &checked, now)
        })?;
        Ok(true)
    }

    /// Rebuild a public completion from its protected admission, including an
    /// interrupted F3 projection. Wallet facts and the original seal/stamp are
    /// verified again; this never creates a local signing authorization.
    fn fixed_recover_received_completion(
        &mut self,
        wallet: &impl super::WalletView,
        txid: &Txid,
        now: u64,
    ) -> Result<(), SpendError> {
        let Some(bundle) = self.ledger.fixed_completion_carrier(txid)? else {
            return Ok(());
        };
        let opened = open::open_seal(
            &self.stream,
            &self.identity.wallet_id,
            &bundle.artifact.seal_json,
        )
        .map_err(|_| SpendError::InvalidPayment)?;
        let roster = self
            .joins
            .iter()
            .map(|(seat, (key, _))| (*seat, *key))
            .collect::<Vec<_>>();
        if opened.author != bundle.artifact.author
            || !roster.iter().any(|(_, key)| *key == opened.author)
        {
            return Err(SpendError::InvalidPayment);
        }
        let Payload::PsbtWithTerms {
            wallet_id,
            unsigned_txid,
            origin_stamp,
            ..
        } = opened.payload
        else {
            return Err(SpendError::InvalidPayment);
        };
        if wallet_id != self.identity.wallet_id || unsigned_txid != *txid {
            return Err(SpendError::InvalidPayment);
        }
        let context = self.fixed_context(wallet, &bundle.psbt, self.identity.my_slot)?;
        let psbt =
            bitcoin::Psbt::deserialize(&bundle.psbt).map_err(|_| SpendError::InvalidPayment)?;
        let complete = context
            .verify_completion(&psbt)
            .map_err(|_| SpendError::InvalidPayment)?;
        if self
            .ledger
            .proposal_lifecycle(txid)?
            .and_then(|p| p.origin)
            .is_none()
        {
            let stamp = crate::table::proposal_lifecycle::OriginStamp::verify_for_profile(
                &origin_stamp,
                &self.context,
                &roster,
                now,
                Some(context.profile().configuration),
            )
            .map_err(|_| SpendError::InvalidPayment)?;
            if !stamp.matches_header(&bundle.header) {
                return Err(SpendError::InvalidPayment);
            }
            self.ledger.pin_proposal_origin(
                txid,
                &crate::store::proposals::OriginTerms {
                    proof: origin_stamp,
                    terms_id: stamp.terms_id(),
                    header_digest: stamp.header_digest(),
                },
            )?;
        }
        self.ledger
            .fixed_save_completion(&complete, self.identity.my_slot)?;
        Ok(())
    }

    /// One public recovery item alongside active signing work. Old completed
    /// history cannot occupy the live-payment cursor or request a private key.
    pub(crate) fn fixed_repair_completed(
        &mut self,
        wallet: &impl super::WalletView,
        now: u64,
    ) -> Result<(), SpendError> {
        let Some(txid) = self
            .ledger
            .fixed_public_recovery_payment(self.fixed_public_after)
        else {
            return Ok(());
        };
        self.fixed_public_after = Some(txid);
        match self.fixed_repair_payment(wallet, txid, now) {
            Ok(()) => Ok(self.ledger.fixed_payment_fault(&txid, false)?),
            Err(e @ (SpendError::StaleChain | SpendError::SigningUnnecessary)) => Err(e),
            Err(e) if e.payment_scoped() => Ok(self.ledger.fixed_payment_fault(&txid, true)?),
            Err(e) => Err(e),
        }
    }

    fn fixed_repair_payment(
        &mut self,
        wallet: &impl super::WalletView,
        txid: bitcoin::Txid,
        now: u64,
    ) -> Result<(), SpendError> {
        if self
            .ledger
            .fixed_payment(&txid)?
            .and_then(|p| p.completion)
            .is_none_or(|r| self.ledger.fixed_read(&r).is_err())
        {
            self.fixed_recover_received_completion(wallet, &txid, now)?;
        }
        self.ledger.fixed_project_completion(&txid)?;
        if self.ledger.fixed_work_closed(&txid)? {
            self.ledger.fixed_settle_closed_completion(&txid)?;
            return Ok(());
        }
        if !self.ledger.musig2_chain_fresh(&txid) {
            return Ok(());
        }
        let stored = self.ledger.motion(&txid)?.ok_or(SpendError::NoSuchMotion)?;
        let context = self.fixed_context(wallet, &stored.psbt, stored.header.proposer_slot)?;
        crate::table::fixed_completion::queue(
            &mut self.ledger,
            &context,
            &txid,
            &self.stream,
            &self.seal,
            &self.publisher,
            &self.relay_list_hash,
            now,
            &mut self.runtime,
        )
        .map_err(execution_error)?;
        self.ledger.fixed_retire_private_work(&txid)?;
        self.fixed_session_turn.remove(&txid);
        Ok(())
    }

    /// Historical command reconciliation is read-only. A saved intent or a
    /// transaction signed only by other members is not our signature material.
    pub(super) fn fixed_retained_approval_material(
        &self,
        wallet: &impl super::WalletView,
        txid: &Txid,
        token: [u8; 32],
    ) -> Result<bool, SpendError> {
        let Some(auth) = self.ledger.exact_authorization(txid)? else {
            return Ok(false);
        };
        if auth.recovered
            || !matches!(
                auth.state,
                crate::store::latch::LatchState::Signed | crate::store::latch::LatchState::Released
            )
        {
            return Ok(false);
        }
        let review = self.review_motion(wallet, txid)?;
        if self.review_authority_id(&review) != token
            || auth.incarnation != review.incarnation
            || auth.baseline_commitment != review.baseline_commitment
            || Some(auth.review_commitment) != review.payment_commitment
        {
            return Ok(false);
        }
        if let Some(payment) = self
            .ledger
            .fixed_payment(txid)?
            .filter(|p| p.private_work_retired)
        {
            if !self.ledger.fixed_has_consumption(txid)? {
                return Ok(false);
            }
            let Payload::PsbtWithTerms { psbt, .. } = self.ledger.fixed_completion_payload(txid)?
            else {
                return Ok(false);
            };
            let context = self.fixed_context(wallet, &psbt, payment.display.proposer)?;
            return Ok(context.payment_review() == auth.review_commitment
                && context
                    .verify_completion(
                        &bitcoin::Psbt::deserialize(&psbt)
                            .map_err(|_| SpendError::InvalidPayment)?,
                    )
                    .is_ok());
        }
        // The first saved signature decides; every later one binds the same review.
        let Some((manifest, result)) = self
            .ledger
            .fixed_owned_signatures(txid, self.identity.my_slot)?
            .into_iter()
            .next()
        else {
            return Ok(false);
        };
        let m = sign_protocol::Manifest::decode(&self.ledger.fixed_read(&manifest)?)
            .map_err(|_| SpendError::InvalidPayment)?;
        let proposer = m.proposal.proposer;
        let checked = self.fixed_check_manifest(wallet, m, proposer)?;
        if checked.review_commitment() != auth.review_commitment {
            return Err(SpendError::ReviewChanged);
        }
        if let Some(result) = result {
            let approval = sign_protocol::Approval::decode(&self.ledger.fixed_read(&result)?)
                .map_err(|_| SpendError::InvalidPayment)?;
            checked
                .verify_approval(approval, self.identity.my_slot)
                .map_err(|_| SpendError::InvalidPayment)?;
        } else if proposer != self.identity.my_slot {
            return Err(SpendError::InvalidPayment);
        }
        Ok(true)
    }

    /// Dispatch uses the protected final witness and local Bitcoin facts. It
    /// never asks a retired signing round to authorize a valid fixed result.
    pub(super) fn fixed_completion_matches(
        &mut self,
        wallet: &impl super::WalletView,
        txid: &Txid,
        psbt: &bitcoin::Psbt,
    ) -> Result<bool, SpendError> {
        if self
            .ledger
            .fixed_payment(txid)?
            .and_then(|p| p.completion)
            .is_none_or(|r| self.ledger.fixed_read(&r).is_err())
        {
            self.fixed_recover_received_completion(wallet, txid, self.runtime.now_unix())?;
            if self
                .ledger
                .fixed_payment(txid)?
                .is_some_and(|p| p.completion.is_some())
            {
                self.ledger.fixed_project_completion(txid)?;
            }
        }
        let Some(p) = self
            .ledger
            .fixed_payment(txid)?
            .filter(|p| p.completion.is_some())
        else {
            return Ok(false);
        };
        let Payload::PsbtWithTerms { psbt: saved, .. } =
            self.ledger.fixed_completion_payload(txid)?
        else {
            return Ok(false);
        };
        let saved = bitcoin::Psbt::deserialize(&saved).map_err(|_| SpendError::InvalidPayment)?;
        if Self::extract_musig2_tx(&saved)? != Self::extract_musig2_tx(psbt)? {
            return Ok(false);
        }
        let context = self.fixed_context(wallet, &saved.serialize(), p.display.proposer)?;
        Ok(context.verify_completion(psbt).is_ok())
    }

    pub(crate) fn fixed_completed_receipt(
        &self,
        wallet: &impl super::WalletView,
        review: &ReviewedPayment,
    ) -> Result<Option<SpendReceipt>, SpendError> {
        let Some(p) = self
            .ledger
            .fixed_payment(&review.txid())?
            .filter(|p| p.completion.is_some())
        else {
            return Ok(None);
        };
        let Payload::PsbtWithTerms { psbt, .. } =
            self.ledger.fixed_completion_payload(&review.txid())?
        else {
            return Err(SpendError::InvalidPayment);
        };
        let context = self.fixed_context(wallet, &psbt, p.display.proposer)?;
        let verified = context
            .verify_completion(
                &bitcoin::Psbt::deserialize(&psbt).map_err(|_| SpendError::InvalidPayment)?,
            )
            .map_err(|_| SpendError::InvalidPayment)?;
        let Some(auth) = self.ledger.exact_authorization(&review.txid())? else {
            return Err(SpendError::SigningUnnecessary);
        };
        if auth.recovered
            || auth.review_commitment != context.payment_review()
            || auth.baseline_commitment != verified.baseline()
            || auth.incarnation != review.incarnation
        {
            return Err(SpendError::SigningUnnecessary);
        }
        Ok(Some(SpendReceipt {
            txid: review.txid(),
            signatures: usize::from(self.identity.threshold),
            event_id: None,
            broadcast: None,
            progress_error: None,
        }))
    }

    /// One payment consent may produce independent contributions for different
    /// authenticated proposers. A locally unusable root cannot veto another.
    pub(crate) fn fixed_commit_payment(
        &mut self,
        wallet: &impl super::WalletView,
        review: &ReviewedPayment,
        sessions: &[Arc<Checked>],
        now: u64,
    ) -> Result<SpendReceipt, SpendError> {
        if self
            .ledger
            .fixed_payment(&review.txid())?
            .is_some_and(|p| p.completion.is_some())
        {
            let auth = self.ledger.exact_authorization(&review.txid())?;
            if auth.is_some_and(|a| {
                !a.recovered
                    && a.baseline_commitment == review.baseline_commitment
                    && a.incarnation == review.incarnation
                    && sessions
                        .iter()
                        .any(|s| s.review_commitment() == a.review_commitment)
            }) {
                return Ok(SpendReceipt {
                    txid: review.txid(),
                    signatures: usize::from(self.identity.threshold),
                    event_id: None,
                    broadcast: None,
                    progress_error: None,
                });
            }
            return Err(SpendError::SigningUnnecessary);
        }
        if !sessions.iter().any(|s| {
            s.manifest()
                .groups
                .iter()
                .any(|g| g.mask & (1u32 << self.identity.my_slot) != 0)
        }) {
            use crate::store::{latch::LatchState, proposals::ExactAuthorization};
            let context = self.fixed_context(
                wallet,
                &self
                    .ledger
                    .motion(&review.txid())?
                    .ok_or(SpendError::NoSuchMotion)?
                    .psbt,
                self.identity.my_slot,
            )?;
            if Some(context.payment_review()) != review.payment_commitment {
                return Err(SpendError::ReviewChanged);
            }
            self.ledger.fixed_prepare_signing_payment(
                review.txid(),
                context.profile(),
                review.baseline_commitment,
                self.identity.my_slot,
            )?;
            crate::table::fixed_proposing::authorize_payment(
                &mut self.ledger,
                &ExactAuthorization {
                    txid: review.txid(),
                    outpoints: review.inputs.clone(),
                    baseline_commitment: review.baseline_commitment,
                    review_commitment: context.payment_review(),
                    terms_id: review.terms_id,
                    incarnation: review.incarnation,
                    recovered: false,
                    state: LatchState::Signing,
                },
            )
            .map_err(execution_error)?;
            // The approved member can publish its one own immutable session
            // when its proposer-reserved supply arrives. No round is replaced.
            return Ok(SpendReceipt {
                txid: review.txid(),
                signatures: 0,
                event_id: None,
                broadcast: None,
                progress_error: None,
            });
        }
        let mut saved = None;
        let mut waiting = None;
        for checked in sessions {
            if checked.profile().proposer == self.identity.my_slot {
                continue;
            }
            match self.fixed_commit_approval(wallet, review, checked, now) {
                Ok(receipt) => saved = Some(receipt),
                Err(
                    e @ (SpendError::Signing
                    | SpendError::SigningUnnecessary
                    | SpendError::SigningRouteBlocked),
                ) => {
                    waiting.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
            if self.storage_pending() {
                break;
            }
            if self
                .ledger
                .fixed_payment(&review.txid())?
                .is_some_and(|p| p.completion.is_some())
            {
                break;
            }
        }
        saved.ok_or_else(|| waiting.unwrap_or(SpendError::SigningUnnecessary))
    }

    pub(super) fn fixed_local_approval_recovery(
        &self,
        review: &ReviewedPayment,
        checked: &Checked,
        id: [u8; 32],
    ) -> Result<Option<crate::table::fixed_signing::RecoveredApproval>, SpendError> {
        let author = self.identity.my_slot;
        let needs_public_repair = self.ledger.fixed_act_lookup(id)?.is_none_or(|a| {
            a.result
                .as_ref()
                .is_none_or(|r| self.ledger.fixed_read(r).is_err())
                || a.publication
                    .as_ref()
                    .is_none_or(|r| self.ledger.fixed_read(r).is_err())
        });
        if needs_public_repair {
            if let Some(object) =
                self.ledger
                    .fixed_approval_original(&review.txid(), checked.id(), author)?
            {
                let original = object.originals.first().ok_or(SpendError::InvalidPayment)?;
                return crate::table::fixed_signing::authenticate_approval(
                    checked,
                    author,
                    &self.stream,
                    original,
                )
                .map(Some)
                .map_err(execution_error);
            }
        }
        Ok(None)
    }

    pub(super) fn fixed_repair_local_approval(
        &mut self,
        review: &ReviewedPayment,
        checked: &Checked,
        id: [u8; 32],
    ) -> Result<(), SpendError> {
        if let Some(recovery) = self.fixed_local_approval_recovery(review, checked, id)? {
            self.ledger.fixed_recover_approval(checked, &recovery)?;
        }
        Ok(())
    }

    pub(crate) fn fixed_commit_approval(
        &mut self,
        wallet: &impl super::WalletView,
        review: &ReviewedPayment,
        checked: &Checked,
        now: u64,
    ) -> Result<SpendReceipt, SpendError> {
        use crate::store::{latch::LatchState, proposals::ExactAuthorization};
        if self
            .ledger
            .fixed_payment(&review.txid())?
            .is_some_and(|p| p.completion.is_some())
            || self
                .ledger
                .proposal_lifecycle(&review.txid())?
                .is_some_and(|p| p.quorum_complete)
        {
            return Err(SpendError::SigningUnnecessary);
        }

        let author = self.identity.my_slot;
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & (1u32 << author) != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        if groups.is_empty() || author == checked.profile().proposer {
            return Err(SpendError::SigningUnnecessary);
        }
        if self.tally.is_some() && !self.tally_new_action_useful(checked)? {
            return Err(SpendError::SigningRouteBlocked);
        }
        // Only the legacy path uses this encoding. Produce it before that
        // path's durable effects, while Tally retains its own checked input.
        let needs_legacy_evidence = self.tally.is_none();
        let evidence = if needs_legacy_evidence {
            Some(
                checked
                    .manifest()
                    .encode()
                    .map_err(|_| SpendError::InvalidPayment)?,
            )
        } else {
            None
        };
        let prepare_legacy =
            |this: &mut Self| -> Result<crate::store::fixed_acts::Act, SpendError> {
                let evidence = evidence.as_deref().ok_or(SpendError::Signing)?;
                this.ledger.fixed_prepare_signing_payment(
                    review.txid(),
                    checked.profile(),
                    checked.baseline(),
                    author,
                )?;
                if this
                    .ledger
                    .exact_authorization(&review.txid())?
                    .is_none_or(|a| a.recovered)
                {
                    crate::table::fixed_proposing::authorize_payment(
                        &mut this.ledger,
                        &ExactAuthorization {
                            txid: review.txid(),
                            outpoints: review.inputs.clone(),
                            baseline_commitment: review.baseline_commitment,
                            review_commitment: checked.review_commitment(),
                            terms_id: review.terms_id,
                            incarnation: review.incarnation,
                            recovered: false,
                            state: LatchState::Signing,
                        },
                    )
                    .map_err(execution_error)?;
                }
                let plan = checked
                    .plan(author, &groups)
                    .map_err(|_| SpendError::InvalidPayment)?;
                let plan_id = plan.id().map_err(|_| SpendError::InvalidPayment)?;
                this.fixed_repair_local_approval(review, checked, plan_id)?;
                if this.fixed_local_run_unusable(checked)? {
                    return Err(SpendError::Signing);
                }
                this.ledger
                    .fixed_prepare_act(checked, author, &groups, evidence)
                    .map_err(Into::into)
            };
        let prepared = if self.tally.is_some() {
            match measure_public_work("continuation-consent", || {
                self.tally_prepare_approval(review, checked, &groups, now)
            })? {
                Some(act) => act,
                None => {
                    return Ok(SpendReceipt {
                        txid: review.txid(),
                        signatures: 0,
                        event_id: None,
                        broadcast: None,
                        progress_error: None,
                    })
                }
            }
        } else {
            prepare_legacy(self)?
        };
        #[cfg(debug_assertions)]
        if self.tally.is_some() && std::env::var_os("MDK_TALLY_TRACE").is_some() {
            let vector = prepared.tally.as_ref();
            eprintln!("Tally approval progress: seat={author} proposer={} bound={} components={} entered={} saved={} confirmed={} complete={} result={} released={}",
                checked.profile().proposer, vector.is_some(),
                vector.map_or(0, |v| v.components.len()), vector.map_or(0, |v| v.entered),
                vector.map_or(0, |v| v.saved.len()), vector.is_some_and(|v| v.confirmed.is_some()),
                vector.is_some_and(|v| v.complete()), prepared.result.is_some(), prepared.released.is_some());
        }
        let legacy = |this: &mut Self| -> Result<crate::store::fixed_acts::Act, SpendError> {
            let evidence = evidence.as_deref().ok_or(SpendError::Signing)?;
            let act = if let Some(reference) = &prepared.result {
                this.ledger.fixed_read(reference)?;
                this.ledger.fixed_marker_wait(&review.txid(), false)?;
                prepared
            } else {
                let marker = match nonce_marker::installed() {
                    Some(marker) => marker,
                    None => {
                        this.ledger.fixed_marker_wait(&review.txid(), true)?;
                        return Err(SpendError::Signing);
                    }
                };
                let musig_policy = this.musig2_policy().cloned();
                let frost_policy = this.frost_policy().cloned();
                let source = match this.fixed_scheme()? {
                    Scheme::Musig2 => Preprocessor::musig2(
                        musig_policy.as_ref().ok_or(SpendError::NotFormed)?,
                        author,
                        &this.seal.secret,
                        this.account.wallet_signer(),
                    ),
                    Scheme::Frost => {
                        {
                            Preprocessor::frost(
                                frost_policy.as_ref().ok_or(SpendError::NotFormed)?,
                                author,
                                &this.seal.secret,
                                this.frost_share.as_deref().ok_or(SpendError::Signing)?,
                            )
                        }
                    }
                };
                // Split the immutable policy/secret borrows from the mutable ledger.
                let result = crate::table::fixed_signing::approve(
                    &mut this.ledger,
                    marker.as_ref(),
                    checked,
                    author,
                    &groups,
                    evidence,
                    &source,
                );
                this.ledger.fixed_marker_wait(
                    &review.txid(),
                    matches!(
                        &result,
                        Err(crate::table::fixed_signing::Error::Window(
                            nonce_windows::Error::Marker(nonce_marker::MarkerError::Unavailable)
                        ))
                    ),
                )?;
                result.map_err(execution_error)?
            };
            Ok(act)
        };
        let act = if self.tally.is_some() {
            match measure_public_work("continuation-signing", || {
                self.tally_approval(checked, &groups, now)
            })? {
                Some(act) => act,
                None => {
                    return Ok(SpendReceipt {
                        txid: review.txid(),
                        signatures: 0,
                        event_id: None,
                        broadcast: None,
                        progress_error: None,
                    })
                }
            }
        } else {
            legacy(self)?
        };
        let id = act.plan.id().map_err(|_| SpendError::InvalidPayment)?;
        let proof = if self.tally.is_some() {
            Some(self.tally_take_approval_proof(id)?)
        } else {
            None
        };
        let event = if let Some(proof) = &proof {
            crate::table::fixed_signing::queue_verified_approval(
                &mut self.ledger,
                checked,
                id,
                &self.stream,
                &self.seal,
                &self.publisher,
                &self.relay_list_hash,
                now,
                &mut self.runtime,
                proof,
            )
        } else {
            crate::table::fixed_signing::queue_approval(
                &mut self.ledger,
                checked,
                id,
                &self.stream,
                &self.seal,
                &self.publisher,
                &self.relay_list_hash,
                now,
                &mut self.runtime,
            )
        }
        .map_err(execution_error)?;
        if self.tally.is_some() {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally public approval: seat={author} phase=queued");
            }
            self.tally_queue_dependency(id, now)?;
        }
        let progress = self.fixed_complete_session(wallet, checked, now)?;
        Ok(SpendReceipt {
            txid: review.txid(),
            signatures: progress.signatures,
            event_id: Some(event),
            broadcast: None,
            progress_error: None,
        })
    }

    fn fixed_recover_inbox_approval(
        &mut self,
        checked: &Checked,
        object: &crate::store::orderings::fixed_inbox::Object,
    ) -> Result<(), SpendError> {
        let original = object.originals.first().ok_or(SpendError::InvalidPayment)?;
        crate::table::fixed_signing::recover_approval(
            &mut self.ledger,
            checked,
            self.identity.my_slot,
            &self.stream,
            original,
        )
        .map_err(execution_error)?;
        Ok(())
    }

    // The caller has either read the original released result or authenticated
    // the current inbox seals. A cache hit only supplies their public math.
    pub(super) fn verify_authenticated_approval(
        &self,
        checked: &Checked,
        approval: sign_protocol::Approval,
        author: u8,
    ) -> Option<crate::motion::signing_context::VerifiedApproval> {
        if self.tally.is_some() {
            return checked.verify_observed_approval(approval, author).ok();
        }
        checked.verify_approval(approval, author).ok()
    }

    pub(crate) fn fixed_complete_session(
        &mut self,
        wallet: &impl super::WalletView,
        checked: &Checked,
        now: u64,
    ) -> Result<FixedProgress, SpendError> {
        self.fixed_complete_with_approval(wallet, checked, now, None)
    }

    fn fixed_complete_with_approval(
        &mut self,
        wallet: &impl super::WalletView,
        checked: &Checked,
        now: u64,
        mut incoming: Option<(
            &crate::store::orderings::fixed_inbox::Object,
            crate::motion::signing_context::VerifiedApproval,
        )>,
    ) -> Result<FixedProgress, SpendError> {
        if self
            .tally
            .as_ref()
            .is_some_and(|state| state.completion_pending())
        {
            return Ok(FixedProgress::pending());
        }
        let txid = checked
            .manifest()
            .proposal
            .txid()
            .map_err(|_| SpendError::InvalidPayment)?;
        if incoming.is_none() && self.fixed_inbox_check.as_ref().is_some_and(|job| {
            matches!(&job.proof, InboxProof::Approval(approval) if approval.checks_manifest(checked.id()))
        }) {
            // Another normal entry cannot synchronously verify or apply the
            // same original while its inbox owner still has work.
            return Ok(FixedProgress::pending());
        }
        let owners = self.joins.values().map(|(key, _)| *key).collect::<Vec<_>>();
        let table = Table {
            wallet: self.identity.wallet_id,
            configuration: checked.profile().configuration,
            scheme: self.fixed_scheme()?,
            owners: &owners,
            local: Some(self.identity.my_slot),
        };
        let mut sources = completion_work::Sources::default();
        let mut pending_slots = Vec::new();
        let mut approvals = Vec::new();
        let author = self.identity.my_slot;
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & (1u32 << author) != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        if author != checked.profile().proposer && !groups.is_empty() {
            let plan = checked
                .plan(author, &groups)
                .map_err(|_| SpendError::InvalidPayment)?;
            // Only a released result counts here. An unreleased one has not
            // passed the release checks, and a completion built from it would
            // publish it past them; its public original, once out, arrives
            // through the inbox below like any other approval.
            if let Some(act) = self
                .ledger
                .fixed_act_lookup(plan.id().map_err(|_| SpendError::InvalidPayment)?)?
                .filter(|a| a.released.is_some())
            {
                if let Some(r) = act.result {
                    let saved = self
                        .ledger
                        .fixed_read(&r)
                        .ok()
                        .and_then(|bytes| sign_protocol::Approval::decode(&bytes).ok())
                        .and_then(|a| self.verify_authenticated_approval(checked, a, author));
                    if let Some(saved) = saved {
                        if let Some(released) = act.released {
                            sources.released = Some((r.digest, released));
                        }
                        approvals.push(saved);
                    } else {
                        // Continue verifying public inputs: an authentic own
                        // original can repair this capsule, or another group
                        // can provide complete Bitcoin evidence. Never re-sign.
                        self.ledger
                            .musig2_set_status(&txid, Some("local_evidence_unavailable"))?;
                    }
                }
            }
        }
        for slot in self.ledger.fixed_session_approvals(&txid, checked.id())? {
            let object = self.ledger.fixed_read_object(slot)?;
            // Another anchor's contribution is a dependency wait, not bad
            // signing data for this anchor. Preserve it for that exact session.
            if sign_protocol::Approval::decode(&object.body)
                .is_ok_and(|a| a.manifest != checked.id())
            {
                self.ledger.fixed_defer_object(slot)?;
                continue;
            }
            if incoming
                .as_ref()
                .is_some_and(|(original, _)| original.slot == slot && **original != object)
            {
                return Err(LedgerError::ContextMismatch.into());
            }
            let verified = (|| {
                object.verify_origins(&self.stream, &table).ok()?;
                if incoming
                    .as_ref()
                    .is_some_and(|(original, _)| original.slot == slot)
                {
                    return incoming.take().map(|(_, proof)| proof);
                }
                let approval = sign_protocol::Approval::decode(&object.body).ok()?;
                self.verify_authenticated_approval(checked, approval, object.author)
            })();
            if let Some(approval) = verified {
                if approval.approval().author == author && author != checked.profile().proposer {
                    if self.tally.is_some() {
                        if !self.tally_record_own_use(checked, &approval, &object)? {
                            return Ok(FixedProgress::pending());
                        }
                    } else {
                        self.fixed_burn_own_positions(checked, &approval.approval().selected())?;
                    }
                }
                if approval.approval().author == author
                    && self.ledger.exact_authorization(&txid)?.is_some_and(|a| {
                        !a.recovered && a.state != crate::store::latch::LatchState::Released
                    })
                    && self
                        .ledger
                        .fixed_payment(&txid)?
                        .is_some_and(|p| p.completion.is_none())
                    && !self.ledger.fixed_work_closed(&txid)?
                {
                    let expected = checked
                        .manifest()
                        .groups
                        .iter()
                        .filter(|g| g.mask & (1u32 << author) != 0)
                        .map(|g| g.mask)
                        .collect::<Vec<_>>();
                    if approval.approval().selected() == expected {
                        if self.tally.is_some() {
                            if !self.tally_repair_own_approval(checked, &object, &approval)? {
                                return Ok(FixedProgress::pending());
                            }
                        } else {
                            self.fixed_recover_inbox_approval(checked, &object)?;
                        }
                        self.ledger.musig2_set_status(&txid, None)?;
                    }
                }
                approvals.push(approval);
                if self.tally.is_some() && checked.profile().inputs > 1 {
                    sources.inbox.push(object);
                    // A never-signing observer has no local act to wake it
                    // after a restart. Leave its original eligible until the
                    // final evidence is saved or there is no complete group.
                    pending_slots.push(slot);
                    continue;
                }
                self.ledger.fixed_inbox_outcome(slot, true)?;
            } else {
                self.ledger.fixed_inbox_outcome(slot, false)?;
            }
        }
        let mut counts = checked
            .manifest()
            .groups
            .iter()
            .map(|g| {
                (
                    g.mask,
                    std::collections::BTreeSet::from([checked.profile().proposer]),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        for verified in &approvals {
            let approval = verified.approval();
            for contribution in &approval.contributions {
                if let Some(seats) = counts.get_mut(&contribution.group) {
                    seats.insert(approval.author);
                }
            }
        }
        let saved_completion = self
            .ledger
            .fixed_payment(&txid)?
            .is_some_and(|p| p.completion.is_some());
        let signatures = if saved_completion {
            usize::from(self.identity.threshold)
        } else {
            counts.values().map(|seats| seats.len()).max().unwrap_or(1)
        };
        #[cfg(debug_assertions)]
        if self.tally.is_some() && std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!("Tally quorum progress: seat={author} signatures={signatures} threshold={} completion={saved_completion}",
                self.identity.threshold);
        }
        let own_cells = counts.values().any(|seats| seats.contains(&author));
        let own_complete = counts
            .iter()
            .filter(|(mask, _)| **mask & (1u32 << author) != 0)
            .all(|(_, seats)| seats.contains(&author))
            && own_cells;
        let tx = bitcoin::Psbt::deserialize(&checked.manifest().proposal.psbt)
            .map_err(|_| SpendError::InvalidPayment)?
            .unsigned_tx;
        let recovered_authorization =
            if own_cells && self.ledger.exact_authorization(&txid)?.is_none() {
                Some(crate::store::proposals::ExactAuthorization {
                    txid,
                    outpoints: tx.input.iter().map(|i| i.previous_output).collect(),
                    baseline_commitment: checked.baseline(),
                    review_commitment: sign_protocol::digest(
                        b"recovered-own-publication",
                        &checked.id(),
                    ),
                    terms_id: None,
                    incarnation: self
                        .ledger
                        .proposal_lifecycle(&txid)?
                        .map_or(1, |s| s.incarnation),
                    recovered: true,
                    state: crate::store::latch::LatchState::Signed,
                })
            } else {
                None
            };
        self.ledger
            .update_motion_index(&crate::store::proposals::MotionIndexUpdate {
                txid,
                inputs: tx.input.iter().map(|i| i.previous_output).collect(),
                amount_sat: None,
                recipient: None,
                signatures: signatures as u32,
                threshold: u32::from(self.identity.threshold),
                own_cells,
                own_complete,
                quorum_complete: false,
                details_available: true,
                summary: None,
                recovered_authorization,
            })?;
        if !saved_completion {
            let completion = if self.tally.is_some()
                && checked.profile().inputs > 1
                && counts
                    .values()
                    .any(|seats| seats.len() >= usize::from(checked.profile().threshold))
            {
                match self.progress_quorum(wallet, checked, &approvals, sources)? {
                    Poll::Pending => {
                        return Ok(FixedProgress {
                            signatures,
                            pending: true,
                            #[cfg(test)]
                            complete: false,
                        })
                    }
                    Poll::Ready(result) => result,
                }
            } else {
                checked
                    .complete(&approvals)
                    .map_err(|_| SpendError::InvalidPayment)?
            };
            let Some(completion) = completion else {
                for slot in pending_slots {
                    self.ledger.fixed_inbox_outcome(slot, true)?;
                }
                return Ok(FixedProgress {
                    signatures,
                    pending: false,
                    #[cfg(test)]
                    complete: false,
                });
            };
            #[cfg(any(test, feature = "test-support"))]
            crate::table::cut::completion::record(checked, &approvals, &completion);
            self.ledger.fixed_save_completion(&completion, author)?;
        }
        for slot in pending_slots {
            self.ledger.fixed_inbox_outcome(slot, true)?;
        }
        self.ledger.fixed_project_completion(&txid)?;
        #[cfg(debug_assertions)]
        if self.tally.is_some() && std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!("Tally public completion: seat={author} phase=projected");
        }
        self.ledger.musig2_set_status(&txid, None)?;
        let context = self.fixed_context(
            wallet,
            &checked.manifest().proposal.psbt,
            checked.profile().proposer,
        )?;
        if self.ledger.fixed_work_closed(&txid)? {
            self.ledger.fixed_settle_closed_completion(&txid)?;
            return Ok(FixedProgress {
                signatures,
                pending: false,
                #[cfg(test)]
                complete: true,
            });
        }
        // Completion persists even if fresh chain facts are unavailable for
        // publication; the ordinary driver can retry that public obligation.
        match crate::table::fixed_completion::queue(
            &mut self.ledger,
            &context,
            &txid,
            &self.stream,
            &self.seal,
            &self.publisher,
            &self.relay_list_hash,
            now,
            &mut self.runtime,
        ) {
            Ok(_) => {
                self.ledger.fixed_retire_private_work(&txid)?;
                self.fixed_session_turn.remove(&txid);
            }
            Err(crate::table::fixed_signing::Error::Chain) => {}
            Err(e) => return Err(execution_error(e)),
        }
        Ok(FixedProgress {
            signatures,
            pending: false,
            #[cfg(test)]
            complete: true,
        })
    }

    pub(crate) fn fixed_scheme(&self) -> Result<Scheme, SpendError> {
        if self
            .negotiated_configuration()
            .is_some_and(|c| c.choice.tally())
            && self.ledger.tally_policy()?.is_none()
        {
            return Err(SpendError::Signing);
        }
        self.fixed_backend_scheme()
    }
    pub(super) fn fixed_backend_scheme(&self) -> Result<Scheme, SpendError> {
        Ok(self.key_path_policy()?.scheme())
    }
    fn key_path_policy(&self) -> Result<&super::KeyPathPolicy, SpendError> {
        match self.visible_operating_policy() {
            Some(super::OperatingPolicy::KeyPath(policy)) => Ok(policy),
            _ => Err(SpendError::NotFormed),
        }
    }
    /// One public window per call, reserved to exactly one other proposer.
    /// Retry reuses an unpublished descriptor instead of leaking host markers.
    pub(crate) fn fixed_publish_window(
        &mut self,
        proposer: u8,
        now: u64,
    ) -> Result<[u8; 16], SpendError> {
        if self.ledger.tally_policy()?.is_some() {
            return Err(SpendError::Signing);
        }
        self.ensure_payment_configuration()?;
        let scheme = self.fixed_scheme()?;
        if proposer == self.identity.my_slot || proposer as usize >= self.identity.members {
            return Err(SpendError::InvalidPayment);
        }
        let configuration = self
            .ledger
            .current_configuration_id()?
            .ok_or(SpendError::NotFormed)?;
        let scope = Scope {
            wallet: self.identity.wallet_id,
            configuration,
            owner: self.seal.public().serialize(),
            proposer,
            scheme,
        };
        let marker = nonce_marker::installed().ok_or(SpendError::Signing)?;
        let windows = self.ledger.nonce_windows()?;
        let live = windows
            .windows
            .values()
            .filter(|w| w.descriptor.scope == scope && w.retired.is_none())
            .collect::<Vec<_>>();
        let mut unpublished = None;
        for window in &live {
            if !self.ledger.fixed_own_offer_queued(window.descriptor.id())? {
                unpublished = Some(window.descriptor.clone());
                break;
            }
        }
        let descriptor = match unpublished {
            Some(d) => d,
            None => {
                // A noisy requester cannot fill the device's entire window
                // budget; other proposers retain their own supply allowance.
                if live.len() >= 8 {
                    return Err(SpendError::Store(LedgerError::Capacity));
                }
                let mut salt = [0; 32];
                self.runtime.fill(&mut salt).ok_or(SpendError::Signing)?;
                nonce_windows::open(&mut self.ledger, marker.as_ref(), scope.clone(), salt, 32)
                    .map_err(marker_error)?
            }
        };
        nonce_windows::reconcile(&mut self.ledger, marker.as_ref(), descriptor.id(), &scope)
            .map_err(marker_error)?;
        if !nonce_windows::advertisable(&self.ledger, marker.as_ref(), descriptor.id())
            .map_err(marker_error)?
        {
            return Err(SpendError::Signing);
        }
        self.fixed_publish_descriptor(descriptor, now)
    }

    fn fixed_publish_descriptor(
        &mut self,
        descriptor: crate::motion::nonce_window::Descriptor,
        now: u64,
    ) -> Result<[u8; 16], SpendError> {
        let marker = nonce_marker::installed().ok_or(SpendError::Signing)?;
        if !nonce_windows::advertisable(&self.ledger, marker.as_ref(), descriptor.id())
            .map_err(marker_error)?
        {
            return Err(SpendError::Signing);
        }
        let saved = self.ledger.fixed_own_offer(descriptor.id())?;
        let body = if let Some((body, _)) = &saved {
            let offer =
                sign_protocol::decode_offer(body).map_err(|_| SpendError::InvalidPayment)?;
            if offer.descriptor != descriptor || !offer.verify(&descriptor.scope) {
                return Err(SpendError::InvalidPayment);
            }
            body.clone()
        } else {
            let offer = match descriptor.scope.scheme {
                Scheme::Musig2 => Preprocessor::musig2(
                    self.musig2_policy().ok_or(SpendError::NotFormed)?,
                    self.identity.my_slot,
                    &self.seal.secret,
                    self.account.wallet_signer(),
                )
                .offer(descriptor.clone()),
                Scheme::Frost => {
                    {
                        Preprocessor::frost(
                            self.frost_policy().ok_or(SpendError::NotFormed)?,
                            self.identity.my_slot,
                            &self.seal.secret,
                            self.frost_share.as_deref().ok_or(SpendError::Signing)?,
                        )
                        .offer(descriptor.clone())
                    }
                }
            }
            .map_err(|_| SpendError::Signing)?;
            sign_protocol::encode_offer(&offer).map_err(|_| SpendError::InvalidPayment)?
        };
        let saved = self.ledger.fixed_own_offer(descriptor.id())?;
        if saved.as_ref().is_some_and(|(old, _)| old != &body) {
            return Err(SpendError::InvalidPayment);
        }
        let offer = sign_protocol::decode_offer(&body).map_err(|_| SpendError::InvalidPayment)?;
        if self.ledger.fixed_offer_is_owed(descriptor.id())? {
            return Ok(descriptor.id());
        }
        let payload = Payload::FixedSigning {
            wallet_id: self.identity.wallet_id,
            unsigned_txid: Txid::all_zeros(),
            body,
        };
        let seal = match saved {
            Some((_, seal)) => seal,
            None => build::build_seal(
                &self.stream,
                &self.seal,
                &payload,
                &self.identity.wallet_id,
                now,
                &mut self.runtime,
            )
            .map_err(|_| SpendError::Signing)?,
        };
        let opened = open::open_seal(&self.stream, &self.identity.wallet_id, &seal)
            .map_err(|_| SpendError::InvalidPayment)?;
        self.ledger.fixed_save_own_offer(&offer, &opened)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedOfferSaved.reached();
        self.ledger
            .preflight_optional_sql(2 * crate::socket::event::MAX_EVENT_BYTES as u64 + 8192)?;
        let minted = build::wrap_retained_seal(
            &self.stream,
            &self.publisher,
            &self.identity.wallet_id,
            &seal,
            now,
            &mut self.runtime,
        )
        .map_err(|_| SpendError::Signing)?;
        self.ledger.enqueue_nonce_window(
            OutboxRow {
                event_id: &minted.id,
                event_json: &minted.event,
                created_at: now,
                size_class: payload.encode().map_err(|_| SpendError::TooLarge)?.len() as u32,
                relay_list_hash: &self.relay_list_hash,
            },
            descriptor.id(),
        )?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedOfferQueued.reached();
        self.courier.publish(minted.id, minted.event, 0);
        Ok(descriptor.id())
    }

    pub(crate) fn fixed_promote_ready_offers(
        &mut self,
        after: u8,
    ) -> Result<Option<u8>, SpendError> {
        let scheme = self.fixed_scheme()?;
        let configuration = self
            .ledger
            .current_configuration_id()?
            .ok_or(SpendError::NotFormed)?;
        let owners = self.joins.values().map(|(key, _)| *key).collect::<Vec<_>>();
        let scope = Table {
            wallet: self.identity.wallet_id,
            configuration,
            scheme,
            owners: &owners,
            local: Some(self.identity.my_slot),
        };
        for slot in self.ledger.fixed_ready_offers(after, 20)? {
            let object = match self.ledger.fixed_read_object(slot) {
                Ok(object) => object,
                Err(LedgerError::ContextMismatch) => {
                    self.ledger.fixed_inbox_outcome(slot, false)?;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            if object.kind != 3 {
                continue;
            }
            if object.verify_origins(&self.stream, &scope).is_err() {
                self.ledger.fixed_inbox_outcome(slot, false)?;
                return Ok(Some(object.author));
            }
            self.ledger.fixed_promote_offer(slot)?;
            return Ok(Some(object.author));
        }
        Ok(None)
    }
}

// Older scenario fixtures request one logical inbox outcome before reviewing it.
// Only drain the new public verifier here; a pending private/storage operation
// still returns to its original caller. Raw-turn and network fairness tests use
// fixed_progress_inbox directly. This does not advance the supplied wall clock.
#[cfg(test)]
impl Member {
    pub(crate) fn fixed_test_finish_public_inbox(
        &mut self,
        wallet: &impl super::WalletView,
        now: u64,
    ) -> Result<bool, SpendError> {
        // Start, layout, at most four offers per nonproposer, six groups
        // of 32 components, identity and adoption.
        for _ in 0..(4 + 4 * 19 + 6 * 32) {
            let complete = self.fixed_progress_inbox(wallet, now)?;
            if complete || self.fixed_inbox_check.is_none() {
                return Ok(complete);
            }
        }
        panic!("one public manifest exceeded its protocol component bound");
    }
}
