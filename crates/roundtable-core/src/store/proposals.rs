//! Portable proposal facts and policy predicates. These contain no live permission.
use bitcoin::{OutPoint, Txid};
use serde::{Deserialize, Serialize};

/// How far a coin has got.
///
/// Ordered, and the order is load-bearing: the union takes the maximum, so a
/// state can only ever move forward.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum LatchState {
    /// This device intends to sign, and may already have.
    Signing,
    /// This device has signed, durably.
    Signed,
    /// The chain has settled it and the row may be pruned.
    Released,
}

/// Original member signature verified by the protocol before storage admission.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OriginTerms {
    /// Canonical independently verified signature proof.
    pub proof: Vec<u8>,
    /// Signature-independent identifier of the immutable origin terms.
    pub terms_id: [u8; 32],
    /// Commitment to the selected configuration and exact transaction.
    pub header_digest: [u8; 32],
}

/// Compact final refusal independently authenticated by the protocol.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeclineProof {
    /// Authenticated member seat, numbered from zero.
    pub slot: u8,
    /// Canonical independently verified signature proof.
    pub proof: Vec<u8>,
}

/// Protected correlation for one exact privately retained preparation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PreparationAssociation {
    /// Immutable caller intent, independent from logging identifiers.
    pub intent_id: [u8; 32],
    /// Digest of the immutable recipient, amount, fee and replacement request.
    pub request_digest: [u8; 32],
    /// Exact unsigned Bitcoin transaction retained by the preparation.
    pub txid: [u8; 32],
    /// Exact private proposal incarnation. A later incarnation is not this result.
    pub incarnation: u64,
}

/// Immutable approval facts. Mutable overlap/chain acknowledgements are separate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExactAuthorization {
    /// Exact unsigned Bitcoin transaction identifier.
    pub txid: Txid,
    /// Every original input covered by this authorization.
    pub outpoints: Vec<OutPoint>,
    /// Digest of the admitted immutable transaction baseline.
    pub baseline_commitment: [u8; 32],
    /// Digest of the exact review, or a distinct recovered-evidence marker.
    pub review_commitment: [u8; 32],
    /// Signature-independent identifier of the immutable origin terms.
    pub terms_id: Option<[u8; 32]>,
    /// Monotone local preparation incarnation, preserved across disposal.
    pub incarnation: u64,
    /// Recovery proves past signature production, not a local review receipt.
    pub recovered: bool,
    /// Protected signing progress; released evidence remains historical.
    pub state: LatchState,
}

/// Durable proposal policy facts, separate from current Bitcoin validity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalLifecycle {
    /// Independently admitted bytes were parsed as a Bitcoin transaction.
    pub is_transaction: bool,
    /// Protected first admission has finished its durable application.
    pub admission_ready: bool,
    /// Exact unsigned Bitcoin transaction identifier.
    pub txid: Txid,
    /// Monotone local preparation incarnation, preserved across disposal.
    pub incarnation: u64,
    /// Monotone lifecycle generation used to invalidate stale actions.
    pub generation: u64,
    /// Verified immutable origin attestation. A payment is created only with one.
    pub origin: Option<OriginTerms>,
    /// Whether this member has irrevocably declined locally.
    pub local_declined: bool,
    /// Whether distinct declines make the threshold unreachable.
    pub closed_by_declines: bool,
    /// Whether confirmed conflict requires explicit dispatch resumption.
    pub dispatch_paused: bool,
    /// Generation binding an explicit resume acknowledgement.
    pub dispatch_pause_generation: u64,
    /// Whether verified threshold completion has ever been observed.
    pub quorum_complete: bool,
    /// Whether any verified signature from this member has been observed.
    pub own_cells: bool,
    /// Whether this member contributed on every original input.
    pub own_complete: bool,
    /// Whether this exact transaction has ever been observed on chain or in mempool.
    pub observed_broadcast: bool,
    /// Whether a durable F4 dispatch fence has ever been recorded.
    pub broadcast_attempted: bool,
    /// Whether the latest chain observation hides ordinary proposal actions.
    pub chain_suppressed: bool,
    /// Whether a currently confirmed competitor releases admission quota.
    pub chain_confirmed_conflict: bool,
    /// Whether this transaction currently belongs in wallet activity.
    pub chain_own_present: bool,
    /// Whether closure warrants a notice for this device.
    pub locally_live: bool,
    /// Whether the private preparation was disposed of.
    pub discarded: bool,
    /// At most one verified final decline per member seat.
    pub declines: Vec<DeclineProof>,
    /// This device stopped working on the payment (D9). Local only: nothing
    /// was sent, consent and consumed nonces stay, and a later completion is
    /// still recognised.
    pub local_stopped: bool,
}

impl ProposalLifecycle {
    /// Whether a shared closure exists.
    #[must_use]
    pub fn closed(&self) -> bool {
        self.closed_by_declines
    }
    /// Lifecycle eligibility; callers must also verify exact review and fresh inputs.
    #[must_use]
    pub fn permits_signing(&self) -> bool {
        self.is_transaction
            && self.admission_ready
            && !self.local_declined
            && !self.closed()
            && !self.discarded
            && !self.local_stopped
    }
    /// Lifecycle eligibility including the durable conflict pause.
    #[must_use]
    pub fn permits_dispatch(&self) -> bool {
        self.permits_signing() && !self.dispatch_paused
    }
    /// Compact proofs can be repaired after decline closure.
    #[must_use]
    pub fn permits_publication(&self, lifecycle_proof: bool) -> bool {
        self.is_transaction
            && self.admission_ready
            && !self.discarded
            && !self.local_stopped
            && (lifecycle_proof || !self.closed_by_declines)
    }
    /// An own final decline suppresses delivery of an own signature contribution
    /// even where peers keep the proposal open. Control artifacts (the decline
    /// itself) keep using `permits_publication(true)`.
    #[must_use]
    pub fn permits_contribution_publication(&self) -> bool {
        self.permits_publication(false) && !self.local_declined
    }
}
