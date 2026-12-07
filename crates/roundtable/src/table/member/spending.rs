//! Reviewed payments, sign-once publication, and chain-derived progress.

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpub};
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::{OutPoint, Psbt, Transaction, Txid};
use roundtable_core::spend_verification::script::wsh::RangedP2wsh;
use roundtable_core::spend_verification::script::{Keychain, PaymentReview};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use super::{KeyPathPolicy, Member, OperatingPolicy};
use crate::crypto::stream::Plane;
use crate::envelope::build::wrap_retained_seal;
use crate::envelope::open::open_minted_wrap;
use crate::envelope::payload::{Payload, MAX_MEMO_BYTES};
use crate::motion::broadcast::{send_after_recording, Sent};
use crate::motion::header::{Adopted, Header};
use crate::motion::merge::{hold, merge_signatures, HeldMotion};
use crate::motion::phase::{project, MotionView, Phase};
use crate::store::latch::{LatchRecord, LatchState};
use crate::store::orderings::{LedgerError, OutboxRow, RetainedArtifact, StoredMotion};
use crate::table::seams::{ChainView, ResolvedInput, WalletView};

/// One admitted input and the member's public signing key at its descriptor position.
pub struct ScriptInputAssignment {
    /// Previously reviewed UTXO, script, derivation and sighash.
    pub task: roundtable_core::spend_verification::script::wsh::SigningTask,
    /// Public key that must sign this input.
    pub key: bitcoin::PublicKey,
}

/// One synchronous wallet signing request issued after durable exact authorization.
pub struct ReviewedScriptSpend<'a> {
    /// Table wallet whose local BDK account must sign.
    pub wallet_id: [u8; 32],
    /// Member slot that owns the expected signatures.
    pub slot: u8,
    /// Public account for both descriptor branches.
    pub account: Xpub,
    /// Review with the transaction identity and proposal incarnation.
    pub review: &'a ReviewedPayment,
    /// Commitment to the previously admitted baseline.
    pub baseline_commitment: [u8; 32],
    /// Exact accumulated PSBT, including previously verified peer signatures.
    pub psbt: &'a Psbt,
    /// One expected signature per input in the given order.
    pub inputs: &'a [ScriptInputAssignment],
}

/// An exact transaction whose broadcast attempt is already durably armed.
/// It is owned, non-cloneable and consumed outside the member/session lock.
pub struct BroadcastHandoff {
    transaction: Transaction,
    attempt_ordinal: u64,
}

impl BroadcastHandoff {
    pub(super) fn new(transaction: Transaction, attempt_ordinal: u64) -> Self {
        Self {
            transaction,
            attempt_ordinal,
        }
    }
    /// Identity of the durable attempt to which the backend answer belongs.
    pub fn attempt_ordinal(&self) -> u64 {
        self.attempt_ordinal
    }
    /// Submit the already-authorized bytes once. No signature or new approval
    /// is produced here; timeouts remain possibly-sent outcomes.
    pub fn send(self, chain: &impl ChainView) -> Sent {
        send_after_recording(chain, &self.transaction)
    }
    /// Submit once, as [`Self::send`]. Only when this device's backend accepted
    /// the transaction are its exact bytes handed back, for this device's own
    /// wallet records. An uncertain or refused answer returns nothing that could
    /// be sent again without arming a new attempt.
    pub fn send_for_own_records(self, chain: &impl ChainView) -> (Sent, Option<Transaction>) {
        let sent = send_after_recording(chain, &self.transaction);
        let accepted = matches!(sent, Sent::Accepted).then_some(self.transaction);
        (sent, accepted)
    }
}

/// Verified immutable artifacts. Every reuse checks the exact stored bytes and
/// independently resolved input evidence; chain freshness is never cached here.
#[derive(Default)]
pub(super) struct SpendCache {
    entries: RefCell<BTreeMap<Txid, CachedMotion>>,
    bytes: Cell<usize>,
    generation: Cell<u64>,
    broadcast_cursor: Cell<u64>,
}

impl SpendCache {
    pub(super) fn remove(&self, txid: &Txid) {
        if let Some(entry) = self.entries.borrow_mut().remove(txid) {
            self.bytes.set(self.bytes.get().saturating_sub(entry.cost));
        }
    }
}

struct CachedMotion {
    cost: usize,
    touched: Cell<u64>,
    bytes: Vec<u8>,
    evidence: Vec<ResolvedInput>,
    output_positions: Vec<Option<(Keychain, u32)>>,
    held: HeldMotion,
    discarded: usize,
    payment: PaymentReview,
}

/// A retained identity remains readable while its payment evidence is pending.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MotionState {
    /// Durable transaction identity and proposer attribution.
    pub header: Header,
    /// Whether this device durably contributed signatures.
    pub signed_by_me: bool,
    /// The original named inputs, retained even while evidence is unavailable.
    pub inputs: Vec<OutPoint>,
    /// Verified presentation or an individual evidence-pending condition.
    pub snapshot: Result<MotionSnapshot, SpendError>,
}

/// Advisory readiness for originating a new Tally signing session.
/// Recomputed at commitment; this value never authorizes signing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TallyProposalReadiness {
    /// The current selection can be submitted to the protected commit path.
    Ready,
    /// Bounded peer discovery is in progress.
    Checking,
    /// The available slots cannot cover a supported group and every input.
    InsufficientSupply,
    /// No usable group was found and some peer reads failed.
    EvidenceUnavailable,
    /// A fresh nonce-height observation is unavailable.
    ChainUnavailable,
    /// The local host marker or signing authority is unavailable.
    StorageUnavailable,
    /// Protected storage has insufficient room for the complete signing work.
    CapacityUnavailable,
    /// The local host binding or checkpoint history needs recovery.
    RecoveryRequired,
}

/// A refusal before a payment can advance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpendError {
    /// Formation is not complete, or its table stream is not ready.
    NotFormed,
    /// No retained proposal has this identifier.
    NoSuchMotion,
    /// This wallet cannot independently resolve an input.
    UnknownInput,
    /// The bytes or signature cells do not validate under this wallet policy.
    InvalidPayment,
    /// The immutable review no longer describes this table's retained proposal.
    ReviewChanged,
    /// The chain observation is missing or stale.
    StaleChain,
    /// At least one input is unknown, immature, or already spent.
    InputsUnavailable,
    /// A replacement requires a separate explicit replacement policy.
    ReplacementUnsupported,
    /// The payload cannot fit the transport profile.
    TooLarge,
    /// A local key cannot produce the required signatures.
    Signing,
    /// This device's signature is no longer needed: this member's own
    /// contribution is already complete, or the threshold is already met. It is
    /// not a refusal of the review and not a fault; nothing is owed.
    SigningUnnecessary,
    /// Every useful route needs unavailable missing work, or this complete
    /// local action cannot be started. Valid public results remain recoverable.
    SigningRouteBlocked,
    /// A new Tally origination has no executable selection. No approval is
    /// saved by this pre-commit refusal; an earlier approval remains durable.
    SigningDataNotReady(TallyProposalReadiness),
    /// This member already has 32 unresolved local preparations/proposals.
    ProposalLimit,
    /// Protected state could not be retained.
    Store(LedgerError),
}

impl From<LedgerError> for SpendError {
    fn from(error: LedgerError) -> Self {
        Self::Store(error)
    }
}

impl SpendError {
    /// A failure that belongs to one payment: its data, its coins, or a local
    /// refusal of that payment. Storage and durability failures, and an
    /// unformed table, belong to the whole wallet and still stop a pass.
    pub fn payment_scoped(&self) -> bool {
        match self {
            Self::NotFormed => false,
            Self::Store(error) => matches!(
                error,
                LedgerError::NoSuchMotion
                    | LedgerError::LatchRefused
                    | LedgerError::ContextMismatch
                    | LedgerError::StaleProposal
                    | LedgerError::ProposalClosed
                    | LedgerError::ProposalIneligible
            ),
            _ => true,
        }
    }
}

/// Immutable facts shown to a human before an explicit signing call.
///
/// The fields are private. A caller can hold or clone a review, but cannot
/// construct one from peer-supplied display facts. Sign re-derives every fact
/// from the durable proposal and this wallet's own input evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewedPayment {
    pub(super) wallet_id: [u8; 32],
    /// The immutable operating configuration that authorized this payment.
    pub(super) configuration: Option<[u8; 32]>,
    pub(super) draft: [u8; 32],
    pub(super) header: Header,
    pub(super) baseline_commitment: [u8; 32],
    /// Scheme/key facts of the payment, independent of its proposer sessions.
    pub(super) payment_commitment: Option<[u8; 32]>,
    pub(super) payment: PaymentReview,
    pub(super) inputs: Vec<OutPoint>,
    pub(super) incarnation: u64,
    pub(super) terms_id: Option<[u8; 32]>,
    pub(super) lifecycle_generation: u64,
    pub(super) pause_generation: u64,
    pub(super) overlap_fingerprint: Option<[u8; 32]>,
    pub(super) overlap_count: usize,
}

impl ReviewedPayment {
    /// The transaction the human is being asked to authorize.
    #[must_use]
    pub fn txid(&self) -> Txid {
        self.header.txid
    }
    /// The immutable memo and proposer attribution.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }
    /// Independently derived fee, output ownership, and transaction framing.
    #[must_use]
    pub fn payment(&self) -> &PaymentReview {
        &self.payment
    }
    /// The exact named coins whose current spendability must be checked.
    #[must_use]
    pub fn inputs(&self) -> &[OutPoint] {
        &self.inputs
    }
    /// Durable incarnation of this exact proposal.
    pub fn incarnation(&self) -> u64 {
        self.incarnation
    }
    /// Lifecycle facts observed when this review was created.
    pub fn lifecycle_generation(&self) -> u64 {
        self.lifecycle_generation
    }
    /// Dispatch pause observed by this review.
    pub fn pause_generation(&self) -> u64 {
        self.pause_generation
    }
    /// Acknowledgement required for the currently known exact competitors.
    pub fn overlap_fingerprint(&self) -> Option<[u8; 32]> {
        self.overlap_fingerprint
    }
    /// Number of currently known competing proposals.
    pub fn overlap_count(&self) -> usize {
        self.overlap_count
    }
    pub(super) fn same_immutable(&self, other: &Self) -> bool {
        self.wallet_id == other.wallet_id
            && self.configuration.is_some()
            && self.configuration == other.configuration
            && self.draft == other.draft
            && self.header.txid == other.header.txid
            && self.baseline_commitment == other.baseline_commitment
            && self.payment_commitment == other.payment_commitment
            && self.payment.same_transaction_facts(&other.payment)
            && self.inputs == other.inputs
            && self.incarnation == other.incarnation
            && self.terms_id == other.terms_id
    }
}

/// One retained motion as this device can presently show it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MotionSnapshot {
    /// Fixed transaction identity and display context.
    pub header: Header,
    /// Independently derived immutable payment facts.
    pub payment: PaymentReview,
    /// Current chain- and signature-derived phase.
    pub phase: Phase,
    /// Valid signatures on the least-signed input.
    pub signatures: usize,
    /// Signatures required on every input.
    pub threshold: usize,
    /// Whether this device durably committed its signature contribution.
    pub signed_by_me: bool,
    /// Exact inputs, for wallet coin selection and chain observation.
    pub inputs: Vec<OutPoint>,
    /// Distinct seats that have published a nonce for the live attempt (MuSig2).
    pub nonce_seats: usize,
    /// Distinct seats that have published a verified partial (MuSig2).
    pub partial_seats: usize,
}

/// Durable completion of a signing call or one broadcast attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendReceipt {
    /// The transaction whose progress was retained.
    pub txid: Txid,
    /// Signatures now present on the least-signed input.
    pub signatures: usize,
    /// A newly committed wrap, if this call produced one.
    pub event_id: Option<[u8; 32]>,
    /// The observed result of a durably fenced broadcast, if one was attempted.
    pub broadcast: Option<Sent>,
    /// A later automatic step failed after approval was durably recorded.
    pub progress_error: Option<SpendError>,
}

impl Member {
    /// Low-level non-negotiated members bind their immutable context before an
    /// effectful payment or table-intake turn. Reads never invent configuration,
    /// and negotiated members bind their actual selected configuration elsewhere.
    pub(super) fn ensure_payment_configuration(&mut self) -> Result<(), LedgerError> {
        if self.negotiation.is_none()
            && self.is_formed()
            && self.ledger.current_configuration_id()?.is_none()
        {
            self.ledger
                .select_proposal_policy(self.context.commitment())?;
        }
        Ok(())
    }
    pub(super) fn hold_cached(
        &self,
        wallet: &impl WalletView,
        bytes: &[u8],
        txid: &Txid,
    ) -> Result<(HeldMotion, usize), SpendError> {
        self.spending_policy()?;
        let entries = self.spend_cache.entries.borrow();
        if let Some(cached) = entries.get(txid) {
            if cached.bytes == bytes
                && cached
                    .held
                    .baseline()
                    .psbt()
                    .unsigned_tx
                    .output
                    .iter()
                    .map(|out| wallet.output_derivation(&out.script_pubkey))
                    .eq(cached.output_positions.iter().copied())
                && cached
                    .evidence
                    .iter()
                    .all(|input| wallet.resolve(&input.outpoint).as_ref() == Some(input))
            {
                self.spend_cache
                    .generation
                    .set(self.spend_cache.generation.get().saturating_add(1));
                cached.touched.set(self.spend_cache.generation.get());
                return Ok((cached.held.clone(), cached.discarded));
            }
        }
        drop(entries);
        let (held, discarded) =
            hold(self.spending_policy()?, wallet, bytes, txid).map_err(map_merge)?;
        self.check_negotiated_operation(&held)?;
        let payment = self
            .spending_policy()?
            .review_payment(held.baseline())
            .map_err(|_| SpendError::InvalidPayment)?;
        let evidence = outpoints(&held)
            .iter()
            .map(|input| wallet.resolve(input).ok_or(SpendError::UnknownInput))
            .collect::<Result<Vec<_>, _>>()?;
        self.spend_cache.remove(txid);
        let mut entries = self.spend_cache.entries.borrow_mut();
        // Account for all retained byte buffers and resolved scripts, not just
        // the incoming serialization. Verified objects are dispensable.
        let cost = bytes.len().saturating_mul(4).saturating_add(
            evidence
                .iter()
                .map(|input: &ResolvedInput| input.txout.script_pubkey.len() + 256)
                .sum::<usize>(),
        );
        while !entries.is_empty()
            && (entries.len() >= 64
                || self.spend_cache.bytes.get().saturating_add(cost) > 8 * 1024 * 1024)
        {
            let oldest = *entries
                .iter()
                .min_by_key(|(_, entry)| entry.touched.get())
                .expect("nonempty")
                .0;
            if let Some(old) = entries.remove(&oldest) {
                self.spend_cache
                    .bytes
                    .set(self.spend_cache.bytes.get().saturating_sub(old.cost));
            }
        }
        self.spend_cache
            .generation
            .set(self.spend_cache.generation.get().saturating_add(1));
        self.spend_cache
            .bytes
            .set(self.spend_cache.bytes.get().saturating_add(cost));
        entries.insert(
            *txid,
            CachedMotion {
                cost,
                touched: Cell::new(self.spend_cache.generation.get()),
                bytes: bytes.to_vec(),
                evidence,
                output_positions: held
                    .baseline()
                    .psbt()
                    .unsigned_tx
                    .output
                    .iter()
                    .map(|out| wallet.output_derivation(&out.script_pubkey))
                    .collect(),
                held: held.clone(),
                discarded,
                payment,
            },
        );
        Ok((held, discarded))
    }

    fn cached_payment(&self, txid: &Txid) -> Result<PaymentReview, SpendError> {
        self.spend_cache
            .entries
            .borrow()
            .get(txid)
            .map(|entry| entry.payment.clone())
            .ok_or(SpendError::NoSuchMotion)
    }
    /// The authenticated wallet policy, available only after unanimous formation.
    #[must_use]
    pub fn policy(&self) -> Option<&RangedP2wsh> {
        match self.visible_operating_policy()? {
            OperatingPolicy::Script(p) => Some(p),
            _ => None,
        }
    }

    /// The authenticated n-of-n MuSig2 policy after unanimous formation.
    pub fn musig2_policy(
        &self,
    ) -> Option<&roundtable_core::spend_verification::script::musig2::RangedMusig2> {
        match self.visible_operating_policy()? {
            OperatingPolicy::KeyPath(KeyPathPolicy::Musig2(p)) => Some(p),
            _ => None,
        }
    }

    pub(super) fn visible_operating_policy(&self) -> Option<&OperatingPolicy> {
        self.ensure_usable().ok()?;
        if !self.formation.may_show_address() {
            return None;
        }
        let policy = self.operating_policy.as_ref()?;
        if matches!(policy, OperatingPolicy::KeyPath(KeyPathPolicy::Frost(_)))
            && (self.plane != Plane::Table || self.frost_scope.is_none())
        {
            return None;
        }
        Some(policy)
    }

    /// Whether the member can use its certified public wallet policy.
    pub fn is_formed(&self) -> bool {
        self.visible_operating_policy().is_some()
    }

    pub(super) fn spending_policy(&self) -> Result<&RangedP2wsh, SpendError> {
        if self.plane != Plane::Table {
            return Err(SpendError::NotFormed);
        }
        self.policy().ok_or(SpendError::NotFormed)
    }

    /// Validate and retain a local unsigned proposal for explicit review.
    /// Nothing is signed or published by preparing a payment.
    ///
    /// # Errors
    /// If the policy, input evidence, size, or immutable header is invalid.
    pub fn review_payment(
        &mut self,
        wallet: &impl WalletView,
        psbt_bytes: &[u8],
        memo: &str,
    ) -> Result<ReviewedPayment, SpendError> {
        self.review_payment_at(wallet, psbt_bytes, memo, self.runtime.now_unix())
    }

    /// Prepare with the caller's injected native clock. No Bitcoin signature
    /// or relay publication occurs; the configuration-bound origin is signed once.
    pub fn review_payment_at(
        &mut self,
        wallet: &impl WalletView,
        psbt_bytes: &[u8],
        memo: &str,
        now: u64,
    ) -> Result<ReviewedPayment, SpendError> {
        self.ensure_usable()?;
        self.ensure_payment_configuration()?;
        if self.frost_policy().is_some() {
            return self.review_frost_payment(wallet, psbt_bytes, memo, now);
        }
        if self.musig2_policy().is_some() {
            return self.review_musig2_payment(wallet, psbt_bytes, memo, now);
        }
        self.ensure_usable()?;
        if memo.len() > MAX_MEMO_BYTES {
            return Err(SpendError::TooLarge);
        }
        let parsed = Psbt::deserialize(psbt_bytes).map_err(|_| SpendError::InvalidPayment)?;
        let txid = parsed.unsigned_tx.compute_txid();
        let (held, discarded) =
            hold(self.spending_policy()?, wallet, psbt_bytes, &txid).map_err(map_merge)?;
        self.check_negotiated_operation(&held)?;
        // This entrypoint is local preparation, never an import of somebody's
        // signing cells. Incoming signed proposals use the authenticated pump.
        if discarded != 0 || held.cells() != 0 {
            return Err(SpendError::InvalidPayment);
        }
        let header = Header {
            txid,
            memo: memo.to_owned(),
            proposer_slot: self.identity.my_slot,
            replaces: None,
        };
        if self.ledger.motion(&txid)?.is_some() {
            // A retained transaction must already have completed admission.
            if self
                .ledger
                .proposal_lifecycle(&txid)?
                .is_none_or(|state| !state.is_transaction || !state.admission_ready)
            {
                return Err(LedgerError::ProposalIneligible.into());
            }
        } else {
            if self
                .ledger
                .pending_local_motions_at(self.identity.my_slot)?
                >= 32
            {
                return Err(SpendError::ProposalLimit);
            }
            let origin = self.original_terms_for_preparation(&header, now)?;
            Payload::PsbtWithTerms {
                wallet_id: self.identity.wallet_id,
                unsigned_txid: header.txid,
                proposer_slot: header.proposer_slot,
                memo: header.memo.clone(),
                replaces: header.replaces,
                psbt: held.psbt_bytes().to_vec(),
                origin_stamp: origin.proof.clone(),
            }
            .encode()
            .map_err(|_| SpendError::TooLarge)?;
            if self
                .ledger
                .prepare_motion_with_origin(&header, held.psbt_bytes(), &origin)?
                == Adopted::Altered
            {
                return Err(SpendError::ReviewChanged);
            }
        }
        if !self
            .ledger
            .proposal_lifecycle(&txid)?
            .ok_or(SpendError::NoSuchMotion)?
            .permits_signing()
        {
            return Err(LedgerError::ProposalClosed.into());
        }
        self.index_verified_proposal(wallet, &txid, None)?;
        self.ledger.mark_proposal_live(&txid)?;
        self.review_motion(wallet, &txid)
    }

    /// Attach immutable caller correlation to an already retained private draft.
    /// This grants no approval and never rebuilds a payment after an interruption.
    pub fn associate_preparation_intent(
        &mut self,
        review: &ReviewedPayment,
        intent_id: [u8; 32],
        request_digest: [u8; 32],
    ) -> Result<(), SpendError> {
        self.ensure_usable()?;
        if review.wallet_id != self.identity.wallet_id {
            return Err(SpendError::ReviewChanged);
        }
        self.ledger
            .associate_preparation(crate::store::proposals::PreparationAssociation {
                intent_id,
                request_digest,
                txid: review.txid().to_byte_array(),
                incarnation: review.incarnation(),
            })
            .map_err(Into::into)
    }

    /// Read the protected association for a caller's preparation intent.
    /// Absence includes older and interrupted unassociated drafts; it is not retry authority.
    pub fn preparation_association(
        &self,
        intent_id: &[u8; 32],
    ) -> Result<Option<crate::store::proposals::PreparationAssociation>, SpendError> {
        self.ensure_usable()?;
        self.ledger
            .preparation_association(intent_id)
            .map_err(Into::into)
    }

    /// Prove that the exact software approval crossed F2 and its verified own
    /// signatures remain retained. This reads historical material and never
    /// signs, resumes dispatch, applies a capsule or sends an event.
    pub fn retained_approval_material(
        &self,
        wallet: &impl WalletView,
        txid: &Txid,
        review_commitment: [u8; 32],
    ) -> Result<bool, SpendError> {
        self.ensure_usable()?;
        if self.fixed_protocol_payment(txid)? {
            return self.fixed_retained_approval_material(wallet, txid, review_commitment);
        }
        // Interactive protocols retain their own attempt/nonce journals; a
        // generic transaction row cannot prove those command outcomes.
        if self.musig2_policy().is_some() {
            return Ok(false);
        }
        if self.frost_policy().is_some() {
            return Ok(false);
        }
        let Some(authorization) = self.ledger.exact_authorization(txid)? else {
            return Ok(false);
        };
        if authorization.recovered
            || authorization.review_commitment != review_commitment
            || !matches!(
                authorization.state,
                LatchState::Signed | LatchState::Released
            )
        {
            return Ok(false);
        }
        let Some(stored) = self.ledger.motion(txid)? else {
            return Ok(false);
        };
        if stored.signed_by_me_at.is_none() {
            return Ok(false);
        }
        let (held, _) = self.hold_cached(wallet, &stored.psbt, txid)?;
        if crate::motion::key_path::baseline_commitment(
            &held.baseline().psbt().unsigned_tx,
            held.baseline().input_evidence(),
        ) != authorization.baseline_commitment
        {
            return Ok(false);
        }
        let (_, complete) = verified_account_contribution(
            self.spending_policy()?,
            &held,
            &self.account.cosigner().account_xpub(),
        )?;
        Ok(complete)
    }

    /// Independently review one retained proposal without granting approval.
    ///
    /// # Errors
    /// If the proposal or this wallet's input evidence cannot be verified.
    pub fn review_motion(
        &self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<ReviewedPayment, SpendError> {
        if self.frost_policy().is_some() {
            return self.review_frost_motion(wallet, txid);
        }
        if self.musig2_policy().is_some() {
            return self.review_musig2_motion(wallet, txid);
        }
        self.ensure_usable()?;
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let (held, _) = self.hold_cached(wallet, &stored.psbt, txid)?;
        let payment = self.cached_payment(txid)?;
        let lifecycle = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        let inputs = outpoints(&held);
        let (overlap_fingerprint, overlap_count) =
            self.proposal_overlap_fingerprint(txid, &inputs)?;
        Ok(ReviewedPayment {
            wallet_id: self.identity.wallet_id,
            configuration: self.ledger.current_configuration_id()?,
            draft: self.formation.draft().ok_or(SpendError::NotFormed)?,
            header: stored.header,
            baseline_commitment: crate::motion::key_path::baseline_commitment(
                &held.baseline().psbt().unsigned_tx,
                held.baseline().input_evidence(),
            ),
            payment_commitment: None,
            inputs,
            payment,
            incarnation: lifecycle.incarnation,
            terms_id: lifecycle.origin.as_ref().map(|origin| origin.terms_id),
            lifecycle_generation: lifecycle.generation,
            pause_generation: lifecycle.dispatch_pause_generation,
            overlap_fingerprint,
            overlap_count,
        })
    }

    /// Explicitly approve the exact reviewed payment, then sign and enqueue it.
    ///
    /// F1 holds every input before any ECDSA operation. F2 durably commits the
    /// resulting cells and exact encrypted wrap before relay publication. An
    /// identical repeated approval does not mint another wrap.
    ///
    /// # Errors
    /// If review facts changed, current inputs are unavailable, the sign-once
    /// latch refuses, or the signature/wrap cannot be committed.
    #[cfg(test)]
    pub fn sign_and_send(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        now: u64,
    ) -> Result<SpendReceipt, SpendError> {
        let mut receipt = self.commit_approval(wallet, chain, review, now)?;
        // Approval is already durable. A failure in optional progress cannot
        // retract that result; the driver retries from the retained obligation.
        match self.try_broadcast(wallet, chain, &review.txid(), now) {
            Ok(broadcast) => receipt.broadcast = broadcast,
            Err(error) => receipt.progress_error = Some(error),
        }
        Ok(receipt)
    }

    /// Commit explicit approval and its exact outbox wrap without network effects.
    /// The caller supplies freshly acquired chain facts. Delivery/broadcast are
    /// separately scheduled obligations after this durable result is returned.
    #[cfg(test)]
    pub fn commit_approval(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        now: u64,
    ) -> Result<SpendReceipt, SpendError> {
        self.commit_approval_acknowledged(wallet, chain, review, None, now)
    }

    /// Exact approval with an explicit acknowledgement of known competitors.
    #[cfg(test)]
    pub fn commit_approval_acknowledged(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        overlap_acknowledgement: Option<[u8; 32]>,
        now: u64,
    ) -> Result<SpendReceipt, SpendError> {
        let signer = self.account.software_key().copied();
        self.approve_with_wallet(wallet, chain, review, overlap_acknowledgement, now, |request| {
            let account = signer.ok_or(SpendError::Signing)?;
            let secp = Secp256k1::new();
            request.inputs.iter().map(|input| {
                let branch = if input.task.keychain() == Keychain::External { 0 } else { 1 };
                let path = DerivationPath::from(vec![
                    ChildNumber::from_normal_idx(branch).map_err(|_| SpendError::Signing)?,
                    ChildNumber::from_normal_idx(input.task.derivation_index()).map_err(|_| SpendError::Signing)?,
                ]);
                let child = account.derive_priv(&secp, &path).map_err(|_| SpendError::Signing)?;
                Ok(bitcoin::ecdsa::Signature {
                    signature: secp.sign_ecdsa_low_r(&Message::from_digest(input.task.sighash()), &child.private_key),
                    sighash_type: input.task.sighash_type(),
                })
            }).collect()
        })
    }

    /// Verify the exact review and commit its authorization before invoking the wallet.
    /// Script signers return only the local ECDSA cells. The coordinator derives the
    /// expected assignment and verifies every returned signature before publication.
    pub fn approve_with_wallet(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        overlap_acknowledgement: Option<[u8; 32]>,
        now: u64,
        sign_script: impl FnOnce(&ReviewedScriptSpend) -> Result<Vec<bitcoin::ecdsa::Signature>, SpendError>,
    ) -> Result<SpendReceipt, SpendError> {
        if self.musig2_policy().is_some() {
            self.formed_musig2()?;
        }
        self.ensure_usable()?;
        self.ensure_proposal_review_authority(wallet, chain, review, overlap_acknowledgement)?;
        let current = self.review_motion(wallet, &review.txid())?;
        if !current.same_immutable(review) {
            return Err(SpendError::ReviewChanged);
        }
        let episode = self.ledger.start_signing_delivery(
            &review.txid(),
            review.incarnation,
            crate::store::signing_delivery::Action::Approval,
            now,
        )?;
        let result =
            self.commit_reviewed_approval(wallet, chain, review, overlap_acknowledgement, now, sign_script);
        if result.is_err()
            && self
                .ledger
                .exact_authorization(&review.txid())?
                .is_none_or(|a| a.recovered)
        {
            // A refused pre-F1 action has no owed signing work. A durable F1
            // survives later progress failure and keeps its original deadline.
            self.ledger.record_signing_delivery(
                crate::store::signing_delivery::Record::Stopped {
                    txid: review.txid().to_byte_array(),
                    generation: episode.generation,
                    at: now,
                    reason: crate::store::signing_delivery::Stop::Unavailable,
                },
            )?;
        }
        result
    }

    fn commit_reviewed_approval(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        overlap_acknowledgement: Option<[u8; 32]>,
        now: u64,
        sign_script: impl FnOnce(&ReviewedScriptSpend) -> Result<Vec<bitcoin::ecdsa::Signature>, SpendError>,
    ) -> Result<SpendReceipt, SpendError> {
        if self.fixed_scheme().is_ok() {
            if let Some(receipt) = self.fixed_completed_receipt(wallet, review)? {
                return Ok(receipt);
            }
            let sessions = self.fixed_held_sessions(wallet, &review.txid())?;
            if !sessions.is_empty() {
                if self
                    .ledger
                    .fixed_proposer_for_payment(&review.txid(), self.identity.my_slot)?
                    .is_some()
                {
                    return self.fixed_commit_proposer(
                        wallet,
                        chain,
                        review,
                        overlap_acknowledgement,
                        now,
                    );
                }
                return self.fixed_commit_payment(wallet, review, &sessions, now);
            }
            if self
                .ledger
                .motion(&review.txid())?
                .is_some_and(|m| m.first_seen_from == crate::motion::header::FirstSeenFrom::Mine)
            {
                return self.fixed_commit_proposer(
                    wallet,
                    chain,
                    review,
                    overlap_acknowledgement,
                    now,
                );
            }
            return Err(SpendError::Signing);
        }
        let stored = self
            .ledger
            .motion(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?;
        let (held, _) = self.hold_cached(wallet, &stored.psbt, &review.txid())?;
        let (_, own_complete) = verified_account_contribution(
            self.spending_policy()?,
            &held,
            &self.account.cosigner().account_xpub(),
        )?;
        if !own_complete && held.signatures() >= usize::from(self.identity.threshold) {
            // A refreshed Review now offers the already complete transaction;
            // do not invent an own-signature receipt or add unnecessary cells.
            return Err(SpendError::ReviewChanged);
        }
        if own_complete {
            self.resume_motion_authority(wallet, chain, review, overlap_acknowledgement, now)?;
            return Ok(SpendReceipt {
                txid: review.txid(),
                signatures: held.signatures(),
                event_id: None,
                broadcast: None,
                progress_error: None,
            });
        }
        let observation = chain.observe_inputs(&review.txid(), &review.inputs);
        if !observation.is_fresh {
            return Err(SpendError::StaleChain);
        }
        if observation.confirmations > 0
            || observation.spender.is_some()
            || !chain.inputs_actionable(&review.inputs)
        {
            return Err(SpendError::InputsUnavailable);
        }
        self.reconcile_own_motion(wallet, &review.txid())?;
        let record = LatchRecord {
            txid: review.txid(),
            outpoints: review.inputs.clone(),
            state: LatchState::Signing,
        };
        self.ledger
            .f1_authorize_exact(&crate::store::proposals::ExactAuthorization {
                txid: review.txid(),
                outpoints: review.inputs.clone(),
                baseline_commitment: review.baseline_commitment,
                review_commitment: self.exact_review_commitment(review),
                terms_id: review.terms_id,
                incarnation: review.incarnation,
                recovered: false,
                state: LatchState::Signing,
            })?;
        // The explicit reviewed Sign action also resumes a restored exact
        // transaction; recording F1 first preserves its original authorization.
        self.resume_motion_authority(wallet, chain, review, overlap_acknowledgement, now)?;
        if !self
            .ledger
            .proposal_lifecycle(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?
            .permits_signing()
        {
            return Err(LedgerError::ProposalClosed.into());
        }
        self.check_negotiated_operation(&held)?;
        let profile = self.spending_policy()?;
        let account = self.account.cosigner().account_xpub();
        let secp = crate::crypto::verifier();
        let tasks = profile.signing_tasks(held.baseline()).map_err(|_| SpendError::Signing)?;
        let mut psbt = Psbt::deserialize(held.psbt_bytes()).map_err(|_| SpendError::Signing)?;
        let mut inputs = Vec::with_capacity(tasks.len());
        for (index, task) in tasks.into_iter().enumerate() {
            if index != task.input_index() as usize { return Err(SpendError::Signing); }
            let branch = if task.keychain() == Keychain::External { 0 } else { 1 };
            let path = DerivationPath::from(vec![
                ChildNumber::from_normal_idx(branch).map_err(|_| SpendError::Signing)?,
                ChildNumber::from_normal_idx(task.derivation_index()).map_err(|_| SpendError::Signing)?,
            ]);
            let key = account.derive_pub(secp, &path).map_err(|_| SpendError::Signing)?.public_key;
            inputs.push(ScriptInputAssignment { task, key: bitcoin::PublicKey::new(key) });
        }
        if inputs.is_empty() || inputs.len() != psbt.inputs.len() { return Err(SpendError::Signing); }
        let signatures = sign_script(&ReviewedScriptSpend {
            wallet_id: self.identity.wallet_id, slot: self.identity.my_slot, account, review,
            baseline_commitment: review.baseline_commitment, psbt: &psbt, inputs: &inputs,
        })?;
        if signatures.len() != inputs.len() { return Err(SpendError::Signing); }
        for ((assignment, returned), input) in inputs.iter().zip(signatures).zip(&mut psbt.inputs) {
            if returned.sighash_type != assignment.task.sighash_type()
                || input.partial_sigs.get(&assignment.key).is_some_and(|old| *old != returned)
                || secp.verify_ecdsa(&Message::from_digest(assignment.task.sighash()), &returned.signature, &assignment.key.inner).is_err()
            { return Err(SpendError::Signing); }
            input.partial_sigs.insert(assignment.key, returned);
        }
        let signed = psbt.serialize();
        let (merged, signed) =
            merge_signatures(self.spending_policy()?, &held, &signed).map_err(map_merge)?;
        if !matches!(
            merged,
            crate::motion::merge::Merge::Merged { discarded: 0, .. }
        ) {
            return Err(SpendError::Signing);
        }
        let payload = self.proposal_payload(&stored.header, signed.psbt_bytes())?;
        let size_class = u32::try_from(payload.encode().map_err(|_| SpendError::TooLarge)?.len())
            .map_err(|_| SpendError::TooLarge)?;
        let minted = self.mint(&payload, now).map_err(|_| SpendError::TooLarge)?;
        let opened = open_minted_wrap(&self.stream, &self.identity.wallet_id, &minted)
            .map_err(|_| SpendError::Signing)?;
        let artifact = RetainedArtifact::from_opened(&opened).ok_or(SpendError::Signing)?;
        let (own_cells, own_complete) = verified_account_contribution(
            self.spending_policy()?,
            &signed,
            &self.account.cosigner().account_xpub(),
        )?;
        let index = crate::store::proposals::MotionIndexUpdate {
            txid: review.txid(),
            inputs: review.inputs.clone(),
            amount_sat: None,
            recipient: None,
            signatures: signed.signatures() as u32,
            threshold: u32::from(self.identity.threshold),
            own_cells,
            own_complete,
            quorum_complete: signed.signatures() >= usize::from(self.identity.threshold),
            details_available: false,
            summary: None,
            recovered_authorization: None,
        };
        self.ledger.f2_commit_signed_with_index(
            &record,
            None,
            signed.psbt_bytes(),
            now,
            Some(OutboxRow {
                event_id: &minted.id,
                event_json: &minted.event,
                created_at: now.saturating_sub(60),
                size_class,
                relay_list_hash: &self.relay_list_hash,
            }),
            Some(&artifact),
            Some(&index),
            matches!(payload, Payload::PsbtWithTerms { .. }),
        )?;
        // Queueing is local; no relay I/O occurs until the next drive. A
        // completing holder can broadcast before that drive fans out its cells.
        let lifecycle = self
            .ledger
            .proposal_lifecycle(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?;
        if lifecycle.permits_publication(false) {
            self.courier
                .publish_proposal(review.txid(), minted.id, minted.event.clone(), 0);
        }
        self.index_verified_proposal(wallet, &review.txid(), None)?;
        Ok(SpendReceipt {
            txid: review.txid(),
            signatures: signed.signatures(),
            event_id: Some(minted.id),
            broadcast: None,
            progress_error: None,
        })
    }

    /// Re-envelope retained original signed actions under this participant's
    /// publishing key. This grants no new Bitcoin approval and keeps each
    /// original author's exact seal and attribution intact.
    ///
    /// Every new envelope is durably queued before network publication. A
    /// repeated call may create another envelope; original action IDs make
    /// reception idempotent independently of the outer event IDs.
    pub fn republish_motion(&mut self, txid: &Txid, now: u64) -> Result<usize, SpendError> {
        self.ensure_usable()?;
        if self.musig2_policy().is_some() {
            self.formed_musig2()?;
        } else {
            self.spending_policy()?;
        }
        let artifacts = self.ledger.retained_artifacts(txid)?;
        if artifacts.is_empty() {
            return Err(SpendError::NoSuchMotion);
        }
        let mut queued = 0;
        for artifact in artifacts {
            if !self.proposal_artifact_eligible(&artifact)? {
                continue;
            }
            let (minted, size_class) = self.mint_retained_artifact(&artifact, now)?;
            let control = matches!(
                crate::envelope::open::open_seal(
                    &self.stream,
                    &self.identity.wallet_id,
                    &artifact.seal_json
                )
                .map_err(|_| SpendError::InvalidPayment)?
                .payload,
                Payload::ProposalLifecycle { .. }
            );
            self.ledger.enqueue_republication_classified(
                txid,
                OutboxRow {
                    event_id: &minted.id,
                    event_json: &minted.event,
                    created_at: now.saturating_sub(60),
                    size_class,
                    relay_list_hash: &self.relay_list_hash,
                },
                control,
            )?;
            self.courier
                .publish_proposal(*txid, minted.id, minted.event, 0);
            self.meter
                .minted(crate::table::meter::Plane::Table, minted.id);
            queued += 1;
        }
        Ok(queued)
    }

    /// Rewrap one exact signed seal; both manual and automatic paths use this
    /// validation and neither path invokes the Bitcoin signer.
    pub(super) fn mint_retained_artifact(
        &mut self,
        artifact: &RetainedArtifact,
        now: u64,
    ) -> Result<(crate::socket::event::Minted, u32), SpendError> {
        #[cfg(test)]
        retained_mint_observer::record();
        if !self.proposal_artifact_eligible(artifact)? {
            return Err(SpendError::Store(LedgerError::ProposalIneligible));
        }
        let minted = wrap_retained_seal(
            &self.stream,
            &self.publisher,
            &self.identity.wallet_id,
            &artifact.seal_json,
            now.saturating_sub(60),
            &mut self.runtime,
        )
        .map_err(|_| SpendError::InvalidPayment)?;
        let opened = open_minted_wrap(&self.stream, &self.identity.wallet_id, &minted)
            .map_err(|_| SpendError::InvalidPayment)?;
        if RetainedArtifact::from_opened(&opened).as_ref() != Some(artifact) {
            return Err(SpendError::InvalidPayment);
        }
        let size_class = u32::try_from(
            opened
                .payload
                .encode()
                .map_err(|_| SpendError::TooLarge)?
                .len(),
        )
        .map_err(|_| SpendError::TooLarge)?;
        crate::socket::observation::emit_prepared(
            &minted.id,
            Some(&artifact.logical_id),
            &opened.payload,
        );
        Ok((minted, size_class))
    }

    #[cfg(test)]
    fn sign_held(&self, held: &HeldMotion) -> Result<Vec<u8>, SpendError> {
        self.check_negotiated_operation(held)?;
        let secp = Secp256k1::new();
        let tasks = self
            .spending_policy()?
            .signing_tasks(held.baseline())
            .map_err(|_| SpendError::Signing)?;
        let mut psbt = Psbt::deserialize(held.psbt_bytes()).map_err(|_| SpendError::Signing)?;
        for task in tasks {
            let branch = match task.keychain() {
                Keychain::External => 0,
                Keychain::Internal => 1,
            };
            let relative = DerivationPath::from(vec![
                ChildNumber::from_normal_idx(branch).map_err(|_| SpendError::Signing)?,
                ChildNumber::from_normal_idx(task.derivation_index())
                    .map_err(|_| SpendError::Signing)?,
            ]);
            let key = self
                .account
                .software_key()
                .ok_or(SpendError::Signing)?
                .derive_priv(&secp, &relative)
                .map_err(|_| SpendError::Signing)?
                .private_key;
            let index = usize::try_from(task.input_index()).map_err(|_| SpendError::Signing)?;
            let input = psbt.inputs.get_mut(index).ok_or(SpendError::Signing)?;
            let public = bitcoin::PublicKey::new(key.public_key(&secp));
            input
                .partial_sigs
                .entry(public)
                .or_insert_with(|| bitcoin::ecdsa::Signature {
                    signature: secp.sign_ecdsa_low_r(&Message::from_digest(task.sighash()), &key),
                    sighash_type: task.sighash_type(),
                });
        }
        Ok(psbt.serialize())
    }

    /// Read the retained motions using the caller's current Bitcoin view.
    ///
    /// # Errors
    /// If stored artifacts or local input evidence cannot be verified.
    pub fn motions(
        &self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
    ) -> Result<Vec<MotionSnapshot>, SpendError> {
        self.motion_states(wallet, chain)?
            .into_iter()
            .map(|motion| motion.snapshot)
            .collect()
    }

    /// Read each retained motion independently. Missing input evidence is an
    /// individual pending state; corrupt records and store failures still fail.
    pub fn motion_states(
        &self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
    ) -> Result<Vec<MotionState>, SpendError> {
        self.ensure_usable()?;
        self.ledger
            .motion_ids()?
            .iter()
            .map(|txid| self.motion_state(wallet, chain, txid))
            .collect()
    }

    /// Resolve one exact retained identity. Collection callers page metadata
    /// before invoking this expensive validation path.
    pub fn motion_state(
        &self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        txid: &Txid,
    ) -> Result<MotionState, SpendError> {
        self.ensure_usable()?;
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let state = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        if self.frost_policy().is_some() {
            let held = match self.frost_hold(wallet, &stored.psbt, txid) {
                Ok(held) => held,
                Err(SpendError::UnknownInput) => {
                    let parsed =
                        Psbt::deserialize(&stored.psbt).map_err(|_| SpendError::InvalidPayment)?;
                    return Ok(MotionState {
                        header: stored.header,
                        signed_by_me: state.own_complete,
                        inputs: parsed
                            .unsigned_tx
                            .input
                            .iter()
                            .map(|input| input.previous_output)
                            .collect(),
                        snapshot: Err(SpendError::UnknownInput),
                    });
                }
                Err(error) => return Err(error),
            };
            let inputs: Vec<_> = held.evidence.iter().map(|e| e.outpoint()).collect();
            let observed = chain.observe_inputs(txid, &inputs);
            let status = self.frost_status(txid)?;
            let nonce_seats = status.commitments_received as usize;
            let partial_seats = status.signatures_received as usize;
            let signatures = if held.complete() {
                usize::from(self.identity.threshold)
            } else {
                partial_seats
            };
            let view = MotionView {
                txid: stored.header.txid,
                signatures,
                threshold: usize::from(self.identity.threshold),
                outpoints: inputs.clone(),
                reviewed: status.approved,
                broadcast_attempted: stored.broadcast_attempted_at.is_some(),
            };
            let snapshot = MotionSnapshot {
                header: stored.header.clone(),
                payment: held.payment,
                phase: project(&view, &observed),
                signatures,
                threshold: usize::from(self.identity.threshold),
                signed_by_me: state.own_complete,
                inputs: inputs.clone(),
                nonce_seats,
                partial_seats,
            };
            return Ok(MotionState {
                header: stored.header,
                signed_by_me: state.own_complete,
                inputs,
                snapshot: Ok(snapshot),
            });
        }
        if self.musig2_policy().is_some() {
            let held = match self.musig2_hold(wallet, &stored.psbt, txid) {
                Ok(held) => held,
                Err(SpendError::UnknownInput) => {
                    let parsed =
                        Psbt::deserialize(&stored.psbt).map_err(|_| SpendError::InvalidPayment)?;
                    return Ok(MotionState {
                        header: stored.header,
                        signed_by_me: state.own_complete,
                        inputs: parsed
                            .unsigned_tx
                            .input
                            .iter()
                            .map(|input| input.previous_output)
                            .collect(),
                        snapshot: Err(SpendError::UnknownInput),
                    });
                }
                Err(error) => return Err(error),
            };
            let inputs: Vec<_> = held.evidence.iter().map(|e| e.outpoint()).collect();
            let observed = chain.observe_inputs(txid, &inputs);
            let (nonce_seats, partial_seats) = self.musig2_counts(txid)?;
            let signatures = if held.complete() {
                usize::from(self.identity.threshold)
            } else {
                partial_seats
            };
            let view = MotionView {
                txid: stored.header.txid,
                signatures,
                threshold: usize::from(self.identity.threshold),
                outpoints: inputs.clone(),
                reviewed: self.fixed_view(txid)?.approved,
                broadcast_attempted: stored.broadcast_attempted_at.is_some(),
            };
            let snapshot = MotionSnapshot {
                header: stored.header.clone(),
                payment: held.payment,
                phase: project(&view, &observed),
                signatures,
                threshold: usize::from(self.identity.threshold),
                signed_by_me: state.own_complete,
                inputs: inputs.clone(),
                nonce_seats,
                partial_seats,
            };
            return Ok(MotionState {
                header: stored.header,
                signed_by_me: state.own_complete,
                inputs,
                snapshot: Ok(snapshot),
            });
        }
        let (held, _) = match self.hold_cached(wallet, &stored.psbt, txid) {
            Ok(held) => held,
            Err(SpendError::UnknownInput) => {
                let parsed =
                    Psbt::deserialize(&stored.psbt).map_err(|_| SpendError::InvalidPayment)?;
                return Ok(MotionState {
                    header: stored.header,
                    signed_by_me: state.own_complete,
                    inputs: parsed
                        .unsigned_tx
                        .input
                        .iter()
                        .map(|input| input.previous_output)
                        .collect(),
                    snapshot: Err(SpendError::UnknownInput),
                });
            }
            Err(error) => return Err(error),
        };
        let (_, own_complete) = verified_account_contribution(
            self.spending_policy()?,
            &held,
            &self.account.cosigner().account_xpub(),
        )?;
        let inputs = outpoints(&held);
        let observed = chain.observe_inputs(txid, &inputs);
        let mut view = motion_view(&stored, &held, usize::from(self.identity.threshold));
        view.reviewed = own_complete;
        let snapshot = MotionSnapshot {
            header: stored.header.clone(),
            payment: self.cached_payment(txid)?,
            phase: project(&view, &observed),
            signatures: held.signatures(),
            threshold: usize::from(self.identity.threshold),
            signed_by_me: own_complete,
            inputs: inputs.clone(),
            nonce_seats: 0,
            partial_seats: 0,
        };
        Ok(MotionState {
            header: stored.header,
            signed_by_me: own_complete,
            inputs,
            snapshot: Ok(snapshot),
        })
    }

    /// Advisory inputs named by current proposals. Coin selection may fall
    /// back to these inputs; explicit review acknowledges known competitors.
    ///
    /// # Errors
    /// If protected state or an admitted motion cannot be read.
    pub fn reserved_outpoints(&self) -> Result<Vec<OutPoint>, SpendError> {
        let mut reserved = std::collections::BTreeSet::new();
        let mut request = crate::store::proposals::MotionPageRequest {
            filter: crate::store::proposals::MotionFilter::Active,
            limit: 64,
            ..Default::default()
        };
        loop {
            let page = self.ledger.motion_page(&request)?;
            for row in page.items {
                reserved.extend(self.ledger.indexed_inputs(&row.txid)?);
            }
            let Some(next) = page.next_sequence else {
                break;
            };
            request.after_sequence = next;
        }
        Ok(reserved.into_iter().collect())
    }

    #[cfg(test)]
    /// Progress already-authorized transactions after a relay or chain update.
    /// This never creates a Bitcoin signature or implies human approval.
    /// Every complete holder may attempt immediately after fresh input checks,
    /// then retry at most once per 30 seconds while the backend reports the
    /// inputs available. Only the attempt time is retained, so this includes a
    /// previous rejection. The standalone staggered broadcast planner is not
    /// used by this member composition.
    ///
    /// # Errors
    /// If a protected broadcast intent cannot be retained or a stored artifact
    /// is invalid. Unresolved input evidence is retried on the next wallet sync.
    pub fn advance_spends(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        now: u64,
    ) -> Result<Vec<SpendReceipt>, SpendError> {
        let mut receipts = Vec::new();
        if !self.is_formed() || self.plane != Plane::Table {
            return Ok(receipts);
        }
        self.maintain_proposals(now)?;
        let page = self
            .ledger
            .motion_page(&crate::store::proposals::MotionPageRequest {
                after_sequence: self.spend_cache.broadcast_cursor.get(),
                limit: 32,
                filter: crate::store::proposals::MotionFilter::DispatchReady,
                search: None,
            })?;
        if page.items.is_empty() {
            self.spend_cache.broadcast_cursor.set(0);
        }
        let last = page.items.last().map(|row| row.first_seen_sequence);
        let more = page.next_sequence.is_some();
        for entry in page.items {
            self.spend_cache.broadcast_cursor.set(
                if Some(entry.first_seen_sequence) == last && !more {
                    0
                } else {
                    entry.first_seen_sequence
                },
            );
            let txid = entry.txid;
            match self.try_broadcast(wallet, chain, &txid, now) {
                Ok(Some(sent)) => {
                    let signatures = if self.musig2_policy().is_some() || {
                        {
                            self.frost_policy().is_some()
                        }
                    } {
                        usize::from(self.identity.threshold)
                    } else {
                        let stored = self.ledger.motion(&txid)?.ok_or(SpendError::NoSuchMotion)?;
                        let (held, _) = hold(self.spending_policy()?, wallet, &stored.psbt, &txid)
                            .map_err(map_merge)?;
                        held.signatures()
                    };
                    receipts.push(SpendReceipt {
                        txid,
                        signatures,
                        event_id: None,
                        broadcast: Some(sent),
                        progress_error: None,
                    });
                }
                Ok(None) | Err(SpendError::UnknownInput) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(receipts)
    }

    #[cfg(test)]
    fn try_broadcast(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        txid: &Txid,
        now: u64,
    ) -> Result<Option<Sent>, SpendError> {
        let Some(handoff) = self.begin_broadcast_dispatch(wallet, chain, txid, now)? else {
            return Ok(None);
        };
        let ordinal = handoff.attempt_ordinal();
        let sent = handoff.send(chain);
        self.record_broadcast_result(txid, ordinal, sent)?;
        Ok(Some(sent))
    }

    /// Check current authorization and durably arm one wallet-kind-independent
    /// handoff. `chain` must be captured, fresh evidence when called under an
    /// application mutex. The returned handle is sent with a live broadcaster
    /// after releasing that mutex, then its result is recorded by ordinal.
    pub fn begin_broadcast_dispatch(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        txid: &Txid,
        now: u64,
    ) -> Result<Option<BroadcastHandoff>, SpendError> {
        match self.fixed_backend_scheme() {
            Ok(scheme) => {
                let Some(candidate) =
                    self.prepare_threshold_dispatch(wallet, chain, scheme, txid, now)?
                else {
                    return Ok(None);
                };
                return self.begin_threshold_dispatch(wallet, chain, candidate, now);
            }
            Err(SpendError::NotFormed) => {}
            Err(error) => return Err(error),
        }
        Ok(self
            .arm_broadcast_with_attempt(wallet, chain, txid, now)?
            .map(|(transaction, ordinal)| BroadcastHandoff::new(transaction, ordinal)))
    }

    /// Save a single backend answer after an already fenced network call.
    /// An older delayed answer cannot replace a newer attempt's status.
    pub fn record_broadcast_result(
        &mut self,
        txid: &Txid,
        attempt_ordinal: u64,
        sent: Sent,
    ) -> Result<(), SpendError> {
        // The backend answer is owed, but cannot mutate a revision still owned
        // by an earlier storage completion. Its caller retains the exact answer
        // until that completion drains; it must never resend the transaction.
        self.ensure_usable()?;
        let changed = self
            .ledger
            .record_broadcast_outcome(txid, attempt_ordinal, sent)?;
        if changed {
            if let Some(answer) = self.ledger.last_broadcast_outcome(txid)? {
                if answer.ordinal == attempt_ordinal
                    && answer.kind == crate::store::orderings::BroadcastResultKind::Accepted
                {
                    if let Some(episode) = self
                        .ledger
                        .signing_delivery_episode(txid)?
                        .filter(|e| e.running())
                    {
                        self.ledger.record_signing_delivery(
                            crate::store::signing_delivery::Record::Stopped {
                                txid: txid.to_byte_array(),
                                generation: episode.generation,
                                at: answer.attempted_at.max(episode.last_at),
                                reason: crate::store::signing_delivery::Stop::Complete,
                            },
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Latest node answer only; a refusal is never a claim that no earlier
    /// attempt reached another node or that the transaction cannot later send.
    pub fn last_broadcast_result(
        &self,
        txid: &Txid,
    ) -> Result<Option<crate::store::orderings::BroadcastAttemptStatus>, SpendError> {
        self.ledger.last_broadcast_outcome(txid).map_err(Into::into)
    }

    #[cfg(test)]
    /// Prepare and durably arm a broadcast. The returned transaction may be
    /// sent outside the Member lock; it carries no new signing authority.
    pub fn arm_broadcast(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        txid: &Txid,
        now: u64,
    ) -> Result<Option<Transaction>, SpendError> {
        Ok(self
            .arm_broadcast_with_attempt(wallet, chain, txid, now)?
            .map(|(transaction, _)| transaction))
    }

    /// Arm F4 and return the exact attempt ordinal for recording a later
    /// backend answer after a lock-free network call.
    pub fn arm_broadcast_with_attempt(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        txid: &Txid,
        now: u64,
    ) -> Result<Option<(Transaction, u64)>, SpendError> {
        if self.frost_policy().is_some() {
            return Err(SpendError::InvalidPayment);
        }
        self.ensure_usable()?;
        let lifecycle = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        if !lifecycle.permits_dispatch() {
            return Ok(None);
        }
        if self.musig2_policy().is_some() {
            self.formed_musig2()?;
            return Err(SpendError::InvalidPayment); // Use the one-shot V2 handoff API.
        }
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let (held, _) = self.hold_cached(wallet, &stored.psbt, txid)?;
        let inputs = outpoints(&held);
        self.observe_proposal_chain(txid, &inputs, chain)?;
        if !self
            .ledger
            .proposal_lifecycle(txid)?
            .is_some_and(|state| state.permits_dispatch())
        {
            return Ok(None);
        }
        if held.signatures() < usize::from(self.identity.threshold) {
            return Ok(None);
        }
        let inputs = outpoints(&held);
        let observed = chain.observe_inputs(txid, &inputs);
        if !observed.permits_signed_submission(txid) {
            return Ok(None);
        }
        // A timeout may have broadcast. Re-observe before every retry, and
        // bound the retry cadence so an unavailable backend does not spin.
        if stored
            .broadcast_attempted_at
            .is_some_and(|at| now < at.saturating_add(30))
        {
            return Ok(None);
        }
        if !chain.inputs_submittable(txid, &inputs) {
            return Ok(None);
        }
        let psbt = Psbt::deserialize(held.psbt_bytes()).map_err(|_| SpendError::InvalidPayment)?;
        let finalized = self
            .spending_policy()?
            .finalize_combined_psbt(held.baseline(), &psbt)
            .map_err(|_| SpendError::InvalidPayment)?;
        let transaction = finalized.extract_transaction();
        if transaction.compute_txid() != *txid {
            return Err(SpendError::InvalidPayment);
        }
        let ordinal = self.ledger.f4_arm_broadcast(txid, now)?;
        Ok(Some((transaction, ordinal)))
    }
}

fn outpoints(held: &HeldMotion) -> Vec<OutPoint> {
    held.baseline()
        .psbt()
        .unsigned_tx
        .input
        .iter()
        .map(|input| input.previous_output)
        .collect()
}

/// Count only verified cells belonging to this authenticated account. The held
/// motion already discarded invalid signatures, and public derivation never
/// accesses the Bitcoin signer. Shared by F3 admission and exact review.
pub(crate) fn verified_account_contribution(
    profile: &RangedP2wsh,
    held: &HeldMotion,
    account: &Xpub,
) -> Result<(bool, bool), SpendError> {
    let tasks = profile
        .signing_tasks(held.baseline())
        .map_err(|_| SpendError::InvalidPayment)?;
    let psbt = Psbt::deserialize(held.psbt_bytes()).map_err(|_| SpendError::InvalidPayment)?;
    let secp = crate::crypto::verifier();
    let mut any = false;
    let mut complete = !tasks.is_empty();
    for task in tasks {
        let branch = match task.keychain() {
            Keychain::External => 0,
            Keychain::Internal => 1,
        };
        let path = DerivationPath::from(vec![
            ChildNumber::from_normal_idx(branch).map_err(|_| SpendError::InvalidPayment)?,
            ChildNumber::from_normal_idx(task.derivation_index())
                .map_err(|_| SpendError::InvalidPayment)?,
        ]);
        let key = account
            .derive_pub(secp, &path)
            .map_err(|_| SpendError::InvalidPayment)?;
        let input = psbt
            .inputs
            .get(task.input_index() as usize)
            .ok_or(SpendError::InvalidPayment)?;
        let present = input
            .partial_sigs
            .contains_key(&bitcoin::PublicKey::new(key.public_key));
        any |= present;
        complete &= present;
    }
    Ok((any, complete))
}

fn motion_view(stored: &StoredMotion, held: &HeldMotion, threshold: usize) -> MotionView {
    MotionView {
        txid: stored.header.txid,
        signatures: held.signatures(),
        threshold,
        outpoints: outpoints(held),
        reviewed: stored.signed_by_me_at.is_some(),
        broadcast_attempted: stored.broadcast_attempted_at.is_some(),
    }
}

pub(super) fn map_merge(error: crate::motion::merge::MergeRefusal) -> SpendError {
    match error {
        crate::motion::merge::MergeRefusal::UnknownInput => SpendError::UnknownInput,
        _ => SpendError::InvalidPayment,
    }
}

// Counts only actual retained-envelope mint attempts in the pressure regression.
// No protocol state or publication permission is supplied by this observation.
#[cfg(test)]
pub(crate) mod retained_mint_observer {
    use std::cell::Cell;
    thread_local! { static COUNT: Cell<Option<usize>> = const { Cell::new(None) }; }
    pub(crate) struct Capture(std::marker::PhantomData<std::rc::Rc<()>>);
    impl Capture {
        pub(crate) fn start() -> Self {
            COUNT.with(|v| {
                assert!(v.get().is_none());
                v.set(Some(0));
            });
            Self(std::marker::PhantomData)
        }
        pub(crate) fn count(&self) -> usize {
            COUNT.with(|v| v.get().unwrap())
        }
    }
    impl Drop for Capture {
        fn drop(&mut self) {
            COUNT.with(|v| v.set(None));
        }
    }
    pub(super) fn record() {
        COUNT.with(|v| {
            if let Some(n) = v.get() {
                v.set(Some(n + 1));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::formation_tests::{operating, NOW};
    use super::*;
    use crate::table::negotiation::test_support::account;
    use crate::table::seams::{BroadcastOutcome, ChainSnapshot, ResolvedInput, StoreLayout};
    use bitcoin::bip32::Xpub;
    use bitcoin::{
        absolute, transaction, Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
        Witness,
    };
    use std::cell::RefCell;
    use std::str::FromStr as _;

    struct Wallet(ResolvedInput);
    impl WalletView for Wallet {
        fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
            (*outpoint == self.0.outpoint).then(|| self.0.clone())
        }
    }
    struct Chain {
        fresh: bool,
        actionable: bool,
        sent: RefCell<Vec<Transaction>>,
    }
    impl Chain {
        fn live() -> Self {
            Self {
                fresh: true,
                actionable: true,
                sent: RefCell::new(Vec::new()),
            }
        }
    }
    impl ChainView for Chain {
        fn observe(&self, txid: &Txid) -> ChainSnapshot {
            ChainSnapshot {
                tip_height: 101,
                confirmations: 0,
                spender: self
                    .sent
                    .borrow()
                    .iter()
                    .find(|tx| tx.compute_txid() == *txid)
                    .map(|_| *txid),
                spender_confirmations: self
                    .sent
                    .borrow()
                    .iter()
                    .any(|tx| tx.compute_txid() == *txid)
                    .then_some(0),
                is_fresh: self.fresh,
            }
        }
        fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
            self.actionable
        }
        fn broadcast(&self, tx: &Transaction) -> BroadcastOutcome {
            self.sent.borrow_mut().push(tx.clone());
            BroadcastOutcome::Accepted
        }
    }

    fn setup(name: &str) -> (Member, Wallet, Psbt, StoreLayout) {
        let (member, layout) = operating::restore_seat(&format!("spending-{name}"), 0);
        let profile = member.policy().unwrap();
        let txout = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: profile.script_pubkey(Keychain::External, 0).unwrap(),
        };
        let funding = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![txout.clone()],
        };
        let coin = OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        };
        let unsigned = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: coin,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(98_000),
                script_pubkey: profile.script_pubkey(Keychain::External, 1).unwrap(),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        psbt.inputs[0].witness_utxo = Some(txout.clone());
        psbt.inputs[0].witness_script =
            Some(profile.witness_script(Keychain::External, 0).unwrap());
        let relative = DerivationPath::from_str("m/0/0").unwrap();
        for cosigner in profile.account_cosigners() {
            let derived: Xpub = cosigner
                .account_xpub()
                .derive_pub(&Secp256k1::new(), &relative)
                .unwrap();
            let mut full = cosigner.account_derivation().as_ref().to_vec();
            full.extend(relative.as_ref());
            psbt.inputs[0].bip32_derivation.insert(
                derived.public_key,
                (cosigner.master_fingerprint(), DerivationPath::from(full)),
            );
        }
        (
            member,
            Wallet(ResolvedInput {
                outpoint: coin,
                txout,
                keychain: Keychain::External,
                derivation_index: 0,
            }),
            psbt,
            layout,
        )
    }

    #[test]
    fn table_proposals_and_signatures_report_arrivals_from_the_real_member_driver() {
        use crate::envelope::build::build_wrap;
        use crate::socket::seams::{Clock, Deadline, LinkError, LinkStep, RelayLink};
        use crate::store::orderings::Ledger;
        use crate::table::member::OsEntropy;
        use crate::table::runtime::{Runtime, RuntimeLink};
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};

        struct TestClock;
        impl Clock for TestClock {
            fn now_unix(&self) -> u64 {
                NOW
            }
        }
        struct Script {
            incoming: VecDeque<Vec<u8>>,
            stored: Option<Vec<u8>>,
            standing: Option<String>,
        }
        impl Script {
            fn deliver(&mut self, event: &[u8]) {
                let subscription = self.standing.as_ref().unwrap();
                let event = std::str::from_utf8(event).unwrap();
                self.incoming
                    .push_back(format!(r#"["EVENT","{subscription}",{event}]"#).into_bytes());
            }
        }
        struct Relay(Arc<Mutex<Script>>);
        impl RelayLink for Relay {
            fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
                let text = std::str::from_utf8(bytes).unwrap();
                let mut script = self.0.lock().unwrap();
                if text.starts_with("[\"AUTH\",") || text.starts_with("[\"EVENT\",") {
                    let start = text.find("\"id\":\"").unwrap() + 6;
                    let id = &text[start..start + 64];
                    script
                        .incoming
                        .push_back(format!(r#"["OK","{id}",true,""]"#).into_bytes());
                } else if let Some(rest) = text.strip_prefix("[\"REQ\",\"") {
                    let subscription = rest.split('"').next().unwrap();
                    // The real courier opens its standing subscription before backfill.
                    if script.standing.is_none() {
                        script.standing = Some(subscription.to_owned());
                        if let Some(event) = script.stored.take() {
                            script.deliver(&event);
                        }
                    }
                    script
                        .incoming
                        .push_back(format!(r#"["EOSE","{subscription}"]"#).into_bytes());
                }
                Ok(())
            }
            fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
                Ok(self
                    .0
                    .lock()
                    .unwrap()
                    .incoming
                    .pop_front()
                    .map_or(LinkStep::Quiet, LinkStep::Message))
            }
        }

        // Two durable instances of the same enrolled member exercise replay of
        // genuine authored history, including the member's own signature cell.
        let (mut author, wallet, psbt, _) = setup("arrival-author");
        let (mut receiver, _, _, layout) = setup("arrival-receiver");
        assert_eq!(receiver.joins.get(&0).unwrap().0, author.seal.public());
        let review = author
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        let unsigned = build_wrap(
            &author.stream,
            &author.publisher,
            &author.seal,
            &author
                .proposal_payload(review.header(), &psbt.serialize())
                .unwrap(),
            &author.identity.wallet_id,
            NOW,
            &mut OsEntropy,
        )
        .unwrap();
        let script = Arc::new(Mutex::new(Script {
            incoming: [br#"["AUTH","table-arrival-regression"]"#.to_vec()].into(),
            stored: Some(unsigned.event),
            standing: None,
        }));
        let captured = Arc::clone(&script);
        let mut wallet_connected = false;
        receiver.runtime = Runtime::new(TestClock, OsEntropy, move |_, _| {
            // Only the restored wallet courier reads this scripted connection.
            if wallet_connected {
                return Err(LinkError::Broken);
            }
            wallet_connected = true;
            Ok(RuntimeLink::new(Relay(Arc::clone(&captured))))
        });
        for _ in 0..8 {
            let drive = receiver.drive_once(&wallet, &TestClock, NOW).unwrap();
            assert_eq!(drive.plane, Plane::Table);
            if receiver.ledger.motion(&review.txid()).unwrap().is_some() {
                assert!(
                    drive.arrivals > 0,
                    "a persisted table proposal must invalidate projections immediately"
                );
                break;
            }
        }
        let proposal = receiver
            .ledger
            .motion(&review.txid())
            .unwrap()
            .expect("proposal was delivered");
        assert!(Psbt::deserialize(&proposal.psbt).unwrap().inputs[0]
            .partial_sigs
            .is_empty());

        author
            .commit_approval(&wallet, &Chain::live(), &review, NOW)
            .unwrap();
        let signed = author.ledger.owed().unwrap();
        assert_eq!(signed.len(), 1);
        script.lock().unwrap().deliver(&signed[0].event_json);
        let drive = receiver.drive_once(&wallet, &TestClock, NOW).unwrap();
        assert_eq!(drive.plane, Plane::Table);
        assert!(
            drive.arrivals > 0,
            "a persisted signature must invalidate projections immediately"
        );
        let received = receiver.ledger.motion(&review.txid()).unwrap().unwrap();
        assert_eq!(
            Psbt::deserialize(&received.psbt).unwrap().inputs[0]
                .partial_sigs
                .len(),
            1
        );
        assert_eq!(
            receiver.motions(&wallet, &Chain::live()).unwrap()[0].signatures,
            1
        );
        assert_eq!(
            receiver
                .drive_once(&wallet, &TestClock, NOW)
                .unwrap()
                .arrivals,
            0
        );

        drop(receiver);
        let reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert_eq!(
            reopened.motion(&review.txid()).unwrap().unwrap().psbt,
            received.psbt
        );
    }

    #[test]
    fn preparation_is_durable_but_has_no_signature_or_outbox() {
        let (mut member, wallet, psbt, _) = setup("prepare");
        let review = member
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        let stored = member.ledger.motion(&review.txid()).unwrap().unwrap();
        assert!(stored.signed_by_me_at.is_none());
        assert!(member.ledger.owed().unwrap().is_empty());
        assert!(member.ledger.latch().unwrap().is_empty());
        assert_eq!(review.payment().fee_sat(), 2_000);
        assert_eq!(
            member.reserved_outpoints().unwrap(),
            vec![wallet.0.outpoint]
        );
        let lifecycle = member.proposal_lifecycle(&review.txid()).unwrap();
        member.hide_proposal(&review.txid()).unwrap();
        assert_eq!(
            member.proposal_lifecycle(&review.txid()).unwrap(),
            lifecycle,
            "local Hide cannot change signing or publication eligibility"
        );
        assert!(
            member.ledger.owed().unwrap().is_empty(),
            "local Hide cannot mint a relay publication"
        );
        assert_eq!(
            member.reserved_outpoints().unwrap(),
            vec![wallet.0.outpoint],
            "local Hide cannot release a coin reserved by an active proposal"
        );
        member.restore_proposal(&review.txid()).unwrap();
        assert_eq!(
            member.reserved_outpoints().unwrap(),
            vec![wallet.0.outpoint]
        );
    }

    #[test]
    fn a_fresh_tip_without_independently_spendable_inputs_cannot_sign() {
        let (mut member, wallet, psbt, _) = setup("unavailable");
        let review = member
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        let chain = Chain {
            actionable: false,
            ..Chain::live()
        };
        assert_eq!(
            member
                .sign_and_send(&wallet, &chain, &review, NOW)
                .unwrap_err(),
            SpendError::InputsUnavailable
        );
        assert!(member.ledger.latch().unwrap().is_empty());
        assert!(member.ledger.owed().unwrap().is_empty());
    }

    #[test]
    fn signing_retains_one_exact_wrap_and_repeated_approval_does_not_mint_again() {
        let (mut member, wallet, psbt, _) = setup("signed");
        let chain = Chain::live();
        let review = member
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        let first = member.sign_and_send(&wallet, &chain, &review, NOW).unwrap();
        assert_eq!(first.signatures, 1);
        assert!(first.event_id.is_some());
        assert!(chain.sent.borrow().is_empty());
        let owed = member.ledger.owed().unwrap();
        assert_eq!(owed.len(), 1);
        assert_eq!(owed[0].event_id, first.event_id.unwrap());
        assert_eq!(
            member
                .ledger
                .latch()
                .unwrap()
                .holder(&wallet.0.outpoint)
                .unwrap()
                .state,
            LatchState::Signed
        );
        let again = member
            .sign_and_send(&wallet, &chain, &review, NOW + 1)
            .unwrap();
        assert_eq!(again.event_id, None);
        assert_eq!(member.ledger.owed().unwrap(), owed);
    }

    #[test]
    fn retained_software_approval_requires_exact_authority_and_verified_material() {
        let (mut member, wallet, psbt, _layout) = setup("retained-command-approval");
        let review = member
            .review_payment_at(&wallet, &psbt.serialize(), "retained", NOW)
            .unwrap();
        let commitment = member.review_authority_id(&review);
        assert!(!member
            .retained_approval_material(&wallet, &review.txid(), commitment)
            .unwrap());
        member
            .commit_approval(&wallet, &Chain::live(), &review, NOW)
            .unwrap();
        assert!(member
            .retained_approval_material(&wallet, &review.txid(), commitment)
            .unwrap());
        assert!(!member
            .retained_approval_material(&wallet, &review.txid(), [0x19; 32])
            .unwrap());
        // SQL's signed marker alone cannot establish the retained signature.
        member
            .ledger
            .connection()
            .execute(
                "UPDATE motions SET psbt=?1 WHERE txid=?2",
                rusqlite::params![psbt.serialize(), review.txid().to_byte_array().as_slice()],
            )
            .unwrap();
        assert!(!member
            .retained_approval_material(&wallet, &review.txid(), commitment)
            .unwrap());
    }

    #[test]
    fn overlapping_transactions_require_fresh_acknowledgement_and_keep_both_authorizations() {
        let (mut member, wallet, psbt, _) = setup("conflict");
        let chain = Chain::live();
        let first = member
            .review_payment_at(&wallet, &psbt.serialize(), "first", NOW)
            .unwrap();
        let mut competing = psbt.clone();
        competing.unsigned_tx.output[0].value = Amount::from_sat(97_000);
        let second = member
            .review_payment_at(&wallet, &competing.serialize(), "second", NOW)
            .unwrap();
        assert_eq!(
            member
                .sign_and_send(&wallet, &chain, &first, NOW)
                .unwrap_err(),
            SpendError::ReviewChanged
        );
        let first = member.review_motion(&wallet, &first.txid()).unwrap();
        assert_eq!(first.overlap_count(), 1);
        member
            .commit_approval_acknowledged(&wallet, &chain, &first, first.overlap_fingerprint(), NOW)
            .unwrap();
        assert_eq!(
            member
                .commit_approval_acknowledged(
                    &wallet,
                    &chain,
                    &second,
                    second.overlap_fingerprint(),
                    NOW + 1
                )
                .unwrap_err(),
            SpendError::ReviewChanged,
            "an old acknowledgement must not hide a newly signed competitor"
        );
        let second = member.review_motion(&wallet, &second.txid()).unwrap();
        member
            .commit_approval_acknowledged(
                &wallet,
                &chain,
                &second,
                second.overlap_fingerprint(),
                NOW + 1,
            )
            .unwrap();
        for reviewed in [first, second] {
            let authorization = member
                .ledger
                .exact_authorization(&reviewed.txid())
                .unwrap()
                .unwrap();
            assert_eq!(authorization.outpoints, vec![wallet.0.outpoint]);
            assert_eq!(authorization.state, LatchState::Signed);
            let stored = member.ledger.motion(&reviewed.txid()).unwrap().unwrap();
            assert_eq!(
                Psbt::deserialize(&stored.psbt).unwrap().inputs[0]
                    .partial_sigs
                    .len(),
                1
            );
        }
    }

    #[test]
    fn one_recovered_own_cell_restores_exact_authority_and_warns_about_every_original_input() {
        struct FundedWallet(Vec<ResolvedInput>);
        impl WalletView for FundedWallet {
            fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
                self.0
                    .iter()
                    .find(|coin| coin.outpoint == *outpoint)
                    .cloned()
            }
        }

        let (mut original, single_wallet, mut original_psbt, _) = setup("before-recovery");
        let parent = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![single_wallet.0.txout.clone(); 2],
        };
        let wallet = FundedWallet(
            (0..2)
                .map(|vout| ResolvedInput {
                    outpoint: OutPoint::new(parent.compute_txid(), vout),
                    ..single_wallet.0.clone()
                })
                .collect(),
        );
        original_psbt.unsigned_tx.input[0].previous_output = wallet.0[0].outpoint;
        original_psbt.unsigned_tx.input.push(TxIn {
            previous_output: wallet.0[1].outpoint,
            ..original_psbt.unsigned_tx.input[0].clone()
        });
        original_psbt.inputs.push(original_psbt.inputs[0].clone());
        original_psbt.unsigned_tx.output[0].value = Amount::from_sat(198_000);
        let original_review = original
            .review_payment_at(&wallet, &original_psbt.serialize(), "original", NOW)
            .unwrap();
        original
            .sign_and_send(&wallet, &Chain::live(), &original_review, NOW)
            .unwrap();
        let stored = original
            .ledger
            .motion(&original_review.txid())
            .unwrap()
            .unwrap();
        let mut forwarded = Psbt::deserialize(&stored.psbt).unwrap();
        assert!(forwarded
            .inputs
            .iter()
            .all(|input| input.partial_sigs.len() == 1));
        // A forwarding member can omit cells without invalidating the ones it
        // retains. The original own signature for input 1 still exists above.
        forwarded.inputs[1].partial_sigs.clear();
        drop(original);

        // Restore the same keys/policy into a home with no local liability
        // records. Prepare Y before recovered X arrives, keeping a stale review.
        let (mut recovered, _, mut competing, layout) = setup("after-recovery");
        competing.unsigned_tx.input[0].previous_output = wallet.0[1].outpoint;
        let competing_review = recovered
            .review_payment_at(&wallet, &competing.serialize(), "competing", NOW)
            .unwrap();
        recovered
            .ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                sighted: &[crate::store::orderings::Sighting {
                    signing_complete: false,
                    header: &stored.header,
                    psbt: &forwarded.serialize(),
                }],
                ..Default::default()
            })
            .unwrap();
        assert!(recovered.ledger.latch().unwrap().is_empty());
        recovered
            .index_verified_proposal(&wallet, &original_review.txid(), None)
            .unwrap();
        let own_evidence = recovered
            .ledger
            .exact_authorization(&original_review.txid())
            .unwrap()
            .unwrap();
        assert!(own_evidence.recovered);
        assert_eq!(
            own_evidence.outpoints,
            wallet
                .0
                .iter()
                .map(|coin| coin.outpoint)
                .collect::<Vec<_>>()
        );

        assert_eq!(
            recovered
                .sign_and_send(&wallet, &Chain::live(), &competing_review, NOW + 1)
                .unwrap_err(),
            SpendError::ReviewChanged,
        );
        let refused = recovered
            .ledger
            .motion(&competing_review.txid())
            .unwrap()
            .unwrap();
        assert!(refused.signed_by_me_at.is_none());
        assert!(Psbt::deserialize(&refused.psbt).unwrap().inputs[0]
            .partial_sigs
            .is_empty());
        assert!(recovered.ledger.owed().unwrap().is_empty());
        let renewed = recovered
            .review_motion(&wallet, &competing_review.txid())
            .unwrap();
        assert_eq!(
            renewed.overlap_count(),
            1,
            "undated own signature evidence remains a known competing risk"
        );
        recovered
            .commit_approval_acknowledged(
                &wallet,
                &Chain::live(),
                &renewed,
                renewed.overlap_fingerprint(),
                NOW + 2,
            )
            .unwrap();
        drop(recovered);

        // Both exact records survive; the partial proof records all original
        // inputs without turning them into an exclusive input lock.
        let ledger =
            crate::store::orderings::Ledger::open(&layout, &mut crate::table::member::OsEntropy)
                .unwrap();
        let original_authority = ledger
            .exact_authorization(&original_review.txid())
            .unwrap()
            .unwrap();
        assert!(original_authority.recovered);
        assert_eq!(original_authority.state, LatchState::Signed);
        assert_eq!(
            original_authority.outpoints,
            wallet
                .0
                .iter()
                .map(|coin| coin.outpoint)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            ledger
                .exact_authorization(&competing_review.txid())
                .unwrap()
                .unwrap()
                .state,
            LatchState::Signed
        );
    }

    #[test]
    fn signing_rechecks_the_review_against_retained_bytes() {
        let (mut member, wallet, psbt, _) = setup("review");
        let mut review = member
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        // Only this nested test can mutate the otherwise opaque handle.
        review.baseline_commitment[0] ^= 1;
        assert_eq!(
            member
                .sign_and_send(&wallet, &Chain::live(), &review, NOW)
                .unwrap_err(),
            SpendError::ReviewChanged
        );
        assert!(member.ledger.latch().unwrap().is_empty());
    }

    #[test]
    fn committed_approval_survives_a_later_broadcast_arm_failure() {
        let (mut member, wallet, psbt, layout) = setup("commit-then-arm-failure");
        let review = member
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        let (held, _) = member
            .hold_cached(&wallet, &psbt.serialize(), &review.txid())
            .unwrap();
        // Independently produce and admit the other member's valid cells.
        let own = std::mem::replace(&mut member.account, account(7));
        let peer = member.sign_held(&held).unwrap();
        member.account = own;
        let (_, merged) = merge_signatures(member.policy().unwrap(), &held, &peer).unwrap();
        member
            .ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                merged: &[(review.txid(), merged.psbt_bytes())],
                ..Default::default()
            })
            .unwrap();
        let chain = Chain::live();
        let receipt = member
            .commit_approval(&wallet, &chain, &review, NOW)
            .unwrap();
        assert_eq!(receipt.signatures, 2);
        assert!(receipt.event_id.is_some());
        assert!(chain.sent.borrow().is_empty());
        let outbox = member.ledger.owed().unwrap();
        member
            .ledger
            .connection()
            .execute_batch("PRAGMA query_only = ON")
            .unwrap();
        assert!(member
            .arm_broadcast(&wallet, &chain, &review.txid(), NOW)
            .is_err());
        // Unchanged chain flags are no longer rewritten (826de007a), so the arm
        // gets as far as its journal record before read-only SQL refuses the
        // projection. That leaves the store needing a reopen; the approval
        // survives it.
        assert_eq!(member.ledger.owed(), Err(LedgerError::ReopenRequired));
        let spare = StoreLayout::beside(layout.database.parent().unwrap(), "spare");
        let open = |layout: &StoreLayout| {
            crate::store::orderings::Ledger::open(layout, &mut crate::table::member::OsEntropy)
                .unwrap()
        };
        drop(std::mem::replace(&mut member.ledger, open(&spare)));
        member.ledger = open(&layout);
        member.spend_cache = SpendCache::default();
        assert!(member
            .ledger
            .motion(&review.txid())
            .unwrap()
            .unwrap()
            .signed_by_me_at
            .is_some());
        assert_eq!(member.ledger.owed().unwrap(), outbox);
        let retry = member
            .commit_approval(&wallet, &chain, &review, NOW + 1)
            .unwrap();
        assert!(retry.event_id.is_none());
        assert_eq!(member.ledger.owed().unwrap(), outbox);
    }

    #[test]
    fn unavailable_historical_evidence_preserves_liability_without_blocking_new_inputs() {
        let (mut member, old_wallet, old_psbt, _) = setup("historical-evidence");
        let old = member
            .review_payment_at(&old_wallet, &old_psbt.serialize(), "old", NOW)
            .unwrap();
        member
            .commit_approval(&old_wallet, &Chain::live(), &old, NOW)
            .unwrap();
        let new_wallet = Wallet(ResolvedInput {
            outpoint: OutPoint::new(Txid::from_byte_array([0xa4; 32]), 0),
            ..old_wallet.0.clone()
        });
        let mut psbt = old_psbt;
        psbt.unsigned_tx.input[0].previous_output = new_wallet.0.outpoint;
        let next = member
            .review_payment_at(&new_wallet, &psbt.serialize(), "new", NOW)
            .unwrap();
        let states = member.motion_states(&new_wallet, &Chain::live()).unwrap();
        assert_eq!(
            states
                .iter()
                .find(|motion| motion.header.txid == old.txid())
                .unwrap()
                .snapshot,
            Err(SpendError::UnknownInput)
        );
        member
            .commit_approval(&new_wallet, &Chain::live(), &next, NOW + 1)
            .unwrap();
        let latch = member.ledger.latch().unwrap();
        assert_eq!(
            latch.holder(&old_wallet.0.outpoint).unwrap().txid,
            old.txid()
        );
        assert_eq!(
            latch.holder(&new_wallet.0.outpoint).unwrap().txid,
            next.txid()
        );
    }

    #[test]
    fn two_recipient_motion_and_an_ordinary_motion_remain_independently_readable() {
        let (mut member, wallet, mut psbt, _) = setup("multiple-recipients");
        let ordinary = member
            .review_payment_at(&wallet, &psbt.serialize(), "ordinary", NOW)
            .unwrap();
        psbt.unsigned_tx.output = [0x81, 0x82]
            .into_iter()
            .map(|byte| TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    [byte; 20],
                )),
            })
            .collect();
        psbt.outputs = vec![bitcoin::psbt::Output::default(); 2];
        let multi = member
            .review_payment_at(&wallet, &psbt.serialize(), "two recipients", NOW)
            .unwrap();
        assert_eq!(multi.payment().outputs().len(), 2);
        let states = member.motion_states(&wallet, &Chain::live()).unwrap();
        assert_eq!(states.len(), 2);
        assert!(states.iter().all(|state| state.snapshot.is_ok()));
        assert!(member.review_motion(&wallet, &ordinary.txid()).is_ok());
    }

    #[test]
    fn validation_cache_does_not_reuse_changed_wallet_evidence() {
        let (mut member, wallet, psbt, _) = setup("cache-evidence");
        let review = member
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        assert!(member.review_motion(&wallet, &review.txid()).is_ok());
        let mut changed = wallet;
        changed.0.txout.value = Amount::from_sat(200_000);
        assert_eq!(
            member.review_motion(&changed, &review.txid()),
            Err(SpendError::InvalidPayment)
        );
    }
    #[test]
    fn vanished_dispatch_tail_wraps_to_earlier_proposals() {
        let (mut member, wallet, psbt, _) = setup("vanished-dispatch-tail");
        let review = member
            .review_payment_at(&wallet, &psbt.serialize(), "", NOW)
            .unwrap();
        member.spend_cache.broadcast_cursor.set(1_000_000);
        assert!(member
            .advance_spends(&wallet, &Chain::live(), NOW)
            .unwrap()
            .is_empty());
        assert_eq!(member.spend_cache.broadcast_cursor.get(), 0);
        assert!(member.review_motion(&wallet, &review.txid()).is_ok());
    }
}
