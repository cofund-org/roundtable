//! Detached application observations shared by native and browser hosts.
//!
//! These public facts never contain a signing review, private key, resource
//! reservation, storage owner or execution capability. A decoded or cloned
//! snapshot cannot authorize work. Hosts retain the original review and all
//! action-time evidence, durability, ownership and deadline checks separately.
//!
//! Field widths and optionality match the existing native projection. This is
//! the shared value graph. New serde implementations serve the bounded application
//! envelope and encode 64-bit fields as exact strings. Payment keeps its legacy
//! native serde format; its envelope adapter is separate. FFI bytes are unchanged.

/// Closed formation state produced by the new member core.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Phase {
    Created,
    Joining,
    Approving,
    Formed,
    Stopped,
    Canceled,
}

/// Immutable payment facts; no transaction or protocol bytes cross the host boundary.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Payment {
    pub txid: String,
    pub recipient: String,
    pub amount_sat: u64,
    pub fee_sat: u64,
    pub total_input_sat: u64,
    pub change_sat: u64,
    pub maximum_finalized_vbytes: u64,
    pub maximum_fee_rate_sat_per_kwu: u64,
    pub explicitly_rbf: bool,
    pub absolute_lock_time: u32,
    /// Value of the identifiable destination in an all-owned transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_transfer_sat: Option<u64>,
}

/// One current-core motion projected for the shared payment UI.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Motion {
    pub txid: String,
    /// Digest of the retained header, including the original memo and proposer.
    pub header_sha256: String,
    #[serde(with = "super::bridge::payment_optional")]
    pub payment: Option<Payment>,
    pub details: PaymentDetails,
    pub proposed_by_me: bool,
    pub signed_by_me: bool,
    pub signatures: u32,
    pub threshold: u32,
    /// Distinct seats that published a MuSig2 nonce; zero on script tables.
    pub nonce_seats: u32,
    /// Distinct seats that published a MuSig2 partial; zero on script tables.
    pub partial_seats: u32,
    pub phase: MotionPhase,
    pub confirmations: u32,
    pub can_sign: bool,
    #[serde(with = "super::bridge::decimal_u64")]
    pub incarnation: u64,
    pub needs_review: bool,
    pub needs_resume: bool,
    pub is_private_draft: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub proposer_slot: Option<u32>,
    /// Verified activity arrived after this proposal was hidden locally.
    pub dismissed_new_activity: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub musig2: Option<Musig2Status>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub frost: Option<FrostStatus>,
    /// Shared Tally assessment; no field authorizes private signing.
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub tally: Option<TallyStatus>,
}

/// FROST progress on one payment. Approving once signs every group this
/// member belongs to, so there is no group to choose or approve.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrostStatus {
    pub state: String,
    pub approved: bool,
    pub prepared: bool,
    pub signature_saved: bool,
    pub signature_queued: bool,
    pub signature_accepted: bool,
    pub commitments_received: u32,
    pub signatures_received: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Musig2Status {
    pub state: String,
    pub approved: bool,
    pub prepared: bool,
    pub signature_saved: bool,
    pub signature_queued: bool,
    pub signature_accepted: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MotionPhase {
    ReviewRequired,
    WaitingForOthers,
    Finalizing,
    Broadcast,
    Confirmed,
    InputAlreadySpent,
    CannotComplete,
    /// D9: this device stopped working on it; the others may still finish it.
    StoppedHere,
    Unknown,
    /// This member declined. The table has no shared decline closure.
    DeclinedHere,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PaymentDetails {
    Available,
    Unsupported,
    AwaitingEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BackendHealth {
    NotConfigured,
    Unknown,
    Ready,
    Unavailable,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Work {
    pub formation: bool,
    pub publication: bool,
    pub broadcast: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub retry_at: Option<u64>,
    /// Scheduling advice only; neither a storage duty nor permission to sign.
    #[serde(default, skip_serializing_if = "Work::inactive_hint")]
    pub signing_continuation_ready: bool,
    /// An already-owned public verification unit, never signing authority.
    #[serde(default, skip_serializing_if = "Work::inactive_hint")]
    pub public_inbox_continuation_ready: bool,
}
impl Work {
    fn inactive_hint(value: &bool) -> bool {
        !value
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DeliveryPhase {
    Collecting,
    Finalizing,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalReceiptStatus {
    Recorded,
    Pending,
    AuthorityUnavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalReceipt {
    pub seat: u32,
    pub status: LocalReceiptStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryProgress {
    pub phase: DeliveryPhase,
    pub received: u32,
    pub total: u32,
    pub local_receipts: Vec<LocalReceipt>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FormationStage {
    WaitingParticipants,
    WaitingApprovals,
    CertifiedHandoff,
    Ready,
    Stopped,
    Canceled,
}

/// Why this seat's own account cannot operate the candidate its table
/// selected. A local fact, derived from the candidate this seat already holds;
/// no peer message carries it, and the wire refusal stays the one
/// undifferentiated CandidateAdmissionFailed it has always been.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FormationIncompatibility {
    /// The selected policy is not the native all-HD P2WSH shape.
    PolicyChoice,
    /// The candidate's key for this seat is not this account's own key.
    OwnKeyMismatch,
    /// The expected chain is not one this build can project a policy on.
    Chain,
    /// The key set and threshold do not form a policy this seat can operate.
    UnsupportedPolicy,
    /// The locally derived scripts differ from the candidate's own projection.
    ScriptMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FormationFailure {
    WalletAlreadyPresent,
    SeatConflict,
    ConflictingDraft,
    ForeignApproval,
    UnsupportedSize,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormationProgress {
    /// Explicit DKG/recovery facts, present only for FROST formation.
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub frost: Option<FrostFormationProgress>,
    pub stage: FormationStage,
    pub claimed_seats: u32,
    pub complete_roster: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub approvals: Option<u32>,
    pub own_join_saved: bool,
    pub own_approval_saved: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub candidate_id: Option<String>,
    pub can_approve: bool,
    pub can_reject: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub policy_summary: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub own_claim_id: Option<String>,
    pub shareable_seats: Vec<u32>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub failure: Option<FormationFailure>,
    /// Why the candidate cannot be operated by this seat, when it cannot. Set
    /// while the candidate stands unadmitted and after a refusal; absent once
    /// this seat has admitted it, and absent for a failure of any other kind.
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub incompatibility: Option<FormationIncompatibility>,
    pub replay_evidence_complete: bool,
    pub retained_artifacts: u32,
    #[serde(with = "super::bridge::decimal_u64")]
    pub repair_generation: u64,
    #[serde(with = "super::bridge::decimal_u64")]
    pub repair_acknowledged: u64,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub delivery: Option<DeliveryProgress>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Execution {
    pub relay_active: bool,
    pub service_eligible: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub service_deadline_unix: Option<u64>,
    #[serde(with = "super::bridge::optional_u64")]
    pub next_wake_unix: Option<u64>,
    pub retry_available: bool,
}

/// Passive maintenance facts never grant the host execution or spending authority.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Maintenance {
    pub policy_id: String,
    pub retained: u32,
    pub pending_generations: u32,
    #[serde(with = "super::bridge::optional_u64")]
    pub next_action_at: Option<u64>,
    #[serde(with = "super::bridge::decimal_u64")]
    pub generated: u64,
    #[serde(with = "super::bridge::decimal_u64")]
    pub acknowledged: u64,
    #[serde(with = "super::bridge::decimal_u64")]
    pub expired: u64,
    /// The native store retains only its bounded most recent outcomes.
    pub receipts: Vec<MaintenanceReceipt>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MaintenanceOutcome {
    Pending,
    Acknowledged,
    Expired,
}

/// Public identifiers and counters; exact encrypted envelopes stay native.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceReceipt {
    #[serde(with = "super::bridge::decimal_u64")]
    pub generation: u64,
    pub logical_id: String,
    pub author: String,
    pub txid: String,
    pub event_id: String,
    #[serde(with = "super::bridge::decimal_u64")]
    pub enqueued_at: u64,
    pub relay_count: u8,
    pub acknowledged_mask: u8,
    pub outcome: MaintenanceOutcome,
    #[serde(with = "super::bridge::optional_u64")]
    pub completed_at: Option<u64>,
}

/// A public projection that can be read without opening a network connection.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Retained advisory facts while the original protocol writer completes.
    /// Actions must wait; next_wake polls local completion, not relay retry.
    pub storage_pending: bool,
    /// The table's name, as every member's formation context commits to it.
    pub table_name: String,
    /// This device's frozen initial choice, including explicit absence.
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub initial_member_name: Option<String>,
    /// Authenticated seat facts in original zero-based invitation order.
    pub member_seats: Vec<MemberSeat>,
    pub formation: FormationProgress,
    pub execution: Execution,
    #[serde(with = "super::bridge::decimal_u64")]
    pub revision: u64,
    pub phase: Phase,
    pub certified: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub canceled_seat: Option<u32>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub cancellation_id: Option<String>,
    pub threshold: u32,
    pub participant_count: u32,
    /// Spending mechanism frozen at create. Script multisig or n-of-n MuSig2.
    pub wallet_kind: WalletKind,
    pub my_slot: u32,
    pub admitted_join_count: u32,
    pub wallet_id: String,
    /// Regular Nostr event kind used by this native transport.
    pub transport_kind: u16,
    /// This member's table-specific outer publisher, never a spending key.
    pub publisher_public: String,
    /// Original signed-artifact author, used to attribute bounded diagnostics.
    pub seal_public: String,
    /// Canonical publishers authenticated by completed formation; empty before it.
    pub publisher_roster: Vec<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub draft_commitment: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub external_descriptor_checksum: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub internal_descriptor_checksum: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub receive_address: Option<String>,
    #[serde(with = "super::bridge::decimal_u64")]
    pub confirmed_balance_sat: u64,
    #[serde(with = "super::bridge::decimal_u64")]
    pub pending_balance_sat: u64,
    /// At most 50 recent canonical wallet transactions, including incoming deposits.
    pub transactions: Vec<WalletTransaction>,
    /// Relay count for the active formation or wallet transport plane.
    pub relay_count: u32,
    pub relays_down: u32,
    pub relays_refused: u32,
    /// In-memory, bounded connection observations; never used as signing authority.
    pub relay_diagnostics: Vec<RelayDiagnosticGroup>,
    pub owed_wraps: u32,
    pub backend_health: BackendHealth,
    pub work: Work,
    /// Relay-only actionable deadline; a stale chain retry cannot force relay polling.
    #[serde(with = "super::bridge::optional_u64")]
    pub relay_retry_at: Option<u64>,
    pub maintenance: Maintenance,
    pub publication_refused: bool,
    pub motions: Vec<Motion>,
    /// Zero-based seats this device holds no usable signing data from, when that is what
    /// stops it starting a payment. Advice for display, never permission or refusal; the
    /// check that counts is made when a payment is prepared. Absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub send_waiting_seats: Vec<u32>,
    /// Payments this device's own chain reading has just seen sent (in the mempool, or
    /// one block deep) that its wallet does not list yet. Advice for when to look at the
    /// wallet; never permission and never a member's claim. Absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent_unlisted: Vec<String>,
    /// A formed Post-quantum table's own facts: its receive address's position and the state
    /// of its members' keys. The balance, transactions, receive address and payments are in
    /// the fields above, as for every other kind. Absent for every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum: Option<PostQuantumWallet>,
    /// A forming Post-quantum seat whose own keys are still being generated on this device.
    /// For display only. Absent when false.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub post_quantum_keys_pending: bool,
    /// Proposals this device holds until a wallet read lets it review them. Advice for when
    /// to look at the wallet, once each; never permission. Absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wallet_look_wanted: Vec<String>,
}

/// A Post-quantum table's own wallet facts (`docs/post-quantum-multisig.md` §3, §4, §6.8).
/// Advice for display; no field grants signing.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostQuantumWallet {
    /// The receive address's position in lane 0's receive keychain: the newest position where
    /// a member's key changed, 0 when the table formed. It only moves forward.
    pub receive_position: u32,
    /// The zero-based seat whose device record last moved the receive address, for the note
    /// naming whose key changed. Absent while the address is the table's first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive_moved_by: Option<u32>,
    /// This device can sign statefully now. False after a restore or a detected rollback or
    /// clone until its new key is announced, after exhaustion, or with stateful signing off:
    /// its signatures are then stateless and larger.
    pub signs_statefully: bool,
    /// Why this device is announcing a new key, while it has not yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_key: Option<PostQuantumNewKey>,
    /// Another installation announced a key for this seat: this one is read-only for the
    /// table and offers to remove it from this device.
    pub read_only: bool,
    /// A rollback or clone was detected: the coins at the old key should move.
    pub sweep_wanted: bool,
    /// Zero-based seats whose recovery words may be compromised. Absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compromised_seats: Vec<u32>,
}

/// Why a Post-quantum device announces a new static key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PostQuantumNewKey {
    /// Restored from its recovery words.
    Restore,
    /// A rollback or a clone was detected.
    Rollback,
    /// Its key's positions are nearly used up.
    Exhaustion,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberSeat {
    pub slot: u32,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub seal_public: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub publisher_public: Option<String>,
    pub claimed: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub name: Option<String>,
    pub name_conflict: bool,
    /// Bitcoin material from the exact verified candidate, absent during partial formation.
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub bitcoin_key: Option<MemberBitcoinKey>,
}

/// Public Bitcoin review material. Never contains custody, private shares or transport keys.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MemberBitcoinKey {
    Hd {
        candidate_id: String,
        public_key: String,
        extended_public_key: String,
        master_fingerprint: String,
        derivation_path: String,
    },
    Frost {
        candidate_id: String,
        public_share: String,
        group_public_key: String,
    },
    /// A Post-quantum seat's SHRINCS keys, as fingerprints: the first 8 bytes of the SHA-256
    /// of each 49-byte key, in hex. The full keys are in the Agreement.
    PostQuantum {
        candidate_id: String,
        /// The device id the static key belongs to, in hex.
        device_id: String,
        static_key_fingerprint: String,
        identity_key_fingerprint: String,
    },
}

/// Evidence returned only after the current member's durable sign-and-send.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalReceipt {
    pub txid: String,
    pub signed: bool,
    pub persisted: bool,
    pub refresh_pending: bool,
}

/// Founder-chosen spending mechanism. Frozen in the session context and invitation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WalletKind {
    /// Today's independent-ECDSA P2WSH `sortedmulti`.
    ScriptMultisig,
    /// n-of-n Taproot key-path MuSig2. Software seats only.
    Musig2,
    /// Experimental BIP445 threshold signing with ChillDKG. Software seats only.
    Frost,
    /// Research-preview SHRINCS-only P2MR multisig on Shrincsnet. Software seats only.
    PostQuantum,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FrostFormationStage {
    WaitingMembers,
    AgreeingSetup,
    KeyContributions,
    KeyConfirmations,
    VerifyingRecovery,
    ReviewWallet,
    FinalAgreement,
    RecoveryRequired,
    Ready,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FrostBackupState {
    Required,
    Exporting,
    Verifying,
    Verified,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrostFormationProgress {
    /// A released DKG contribution still needs its certified recovery result.
    /// This may be true while formation is progressing normally; it is not a stop signal.
    pub retirement_blocked: bool,
    pub stage: FrostFormationStage,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub setup_fingerprint: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub parameters_fingerprint: Option<String>,
    pub setup_agreed: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub key_contributions: Option<u32>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub key_confirmations: Option<u32>,
    pub recovery_verified: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub recovery_acknowledgments: Option<u32>,
    pub backup_state: FrostBackupState,
    pub activated: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OwnContribution {
    None,
    Partial,
    Complete,
    /// Signer evidence is unavailable or still being verified.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ClosureReason {
    Declined,
    /// This device stopped working on it (D9). Nothing was sent; the other
    /// members may still finish it, and this device would still see that.
    StoppedHere,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BroadcastResult {
    Pending,
    Accepted,
    Rejected,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BroadcastRejectReason {
    NonFinal,
    FeePolicy,
    InputsUnavailable,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BroadcastAttempt {
    /// None when only the protected F4 fact survived database rollback.
    #[serde(with = "super::bridge::optional_u64")]
    pub attempted_at: Option<u64>,
    pub result: BroadcastResult,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub reason: Option<BroadcastRejectReason>,
    /// An earlier attempt may have reached a node even if the latest refused.
    pub prior_possibly_sent: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalMemberDecision {
    pub slot: u32,
    pub preparation_received: bool,
    pub own_contribution: OwnContribution,
    pub declined: bool,
}

/// One authenticated member's first nonempty note about this payment.
/// It is presentation text, separate from transaction review authority.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalComment {
    /// One-based formed roster seat shown to the person.
    pub seat: u32,
    /// UTF-8 text supplied by that member's authenticated inner seal.
    pub text: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalClosureNotice {
    #[serde(with = "super::bridge::decimal_u64")]
    pub sequence: u64,
    pub txid: String,
    #[serde(with = "super::bridge::optional_u64")]
    pub amount_sat: Option<u64>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub recipient: Option<String>,
    pub reason: ClosureReason,
    pub declining_slots: Vec<u32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalNotices {
    #[serde(with = "super::bridge::decimal_u64")]
    pub unread: u64,
    #[serde(with = "super::bridge::decimal_u64")]
    pub high_water: u64,
    pub details: Vec<ProposalClosureNotice>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalOverview {
    pub total_current: u32,
    pub needs_review: u32,
    pub needs_resume: u32,
    pub needs_attention: u32,
    pub attention: Vec<Motion>,
    #[serde(with = "super::bridge::decimal_u64")]
    pub revision: u64,
    pub backfill_pending: bool,
    pub notices: ProposalNotices,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalPage {
    pub motions: Vec<Motion>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub next_cursor: Option<String>,
    #[serde(with = "super::bridge::decimal_u64")]
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PageDirection {
    After,
    Before,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalWindow {
    pub motions: Vec<Motion>,
    /// Stable exclusive anchors, one for each motion in exactly the same order.
    pub row_cursors: Vec<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub first_cursor: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub last_cursor: Option<String>,
    pub has_previous: bool,
    pub has_next: bool,
    #[serde(with = "super::bridge::decimal_u64")]
    pub revision: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    pub snapshot: Snapshot,
    pub overview: ProposalOverview,
    pub window: ProposalWindow,
    pub wallet_freshness: WalletFreshness,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub selected_detail: Option<ProposalDetail>,
}

impl Projection {
    /// Resolve Tally advice across the bounded views of one screen. A sample
    /// can run out between reading the detail and reading the visible cards.
    /// In that case every copy shows the same advice, as no longer current: an
    /// approval stays on offer where every copy offers it
    /// ([`TallyStatus::lapse`]) and is withdrawn from all of them otherwise.
    /// If durable facts differ, the caller must request another observation.
    pub fn consistent_tally_advice(mut self) -> Option<Self> {
        let selected = self.selected_detail.iter_mut().flat_map(|detail| {
            std::iter::once(&mut detail.motion).chain(detail.overlaps.iter_mut())
        });
        let mut rows: Vec<_> = self
            .snapshot
            .motions
            .iter_mut()
            .chain(self.window.motions.iter_mut())
            .chain(self.overview.attention.iter_mut())
            .chain(selected)
            .collect();
        rows.sort_unstable_by(|a, b| a.txid.cmp(&b.txid));
        for copies in rows.chunk_by_mut(|a, b| a.txid == b.txid) {
            if copies.len() < 2 || copies.iter().all(|row| row.tally.is_none()) {
                continue;
            }
            if copies
                .iter()
                .any(|row| row.tally.as_ref().is_some_and(|t| t.projection_pending))
            {
                let offered = copies
                    .iter()
                    .all(|row| row.tally.as_ref().is_some_and(|t| t.can_approve));
                for row in copies.iter_mut() {
                    let tally = row.tally.as_mut()?;
                    if offered {
                        tally.lapse();
                    } else {
                        tally.expire();
                        row.can_sign = false;
                    }
                }
            }
            let first = &copies[0];
            if copies[1..].iter().any(|row| {
                row.incarnation != first.incarnation
                    || row.tally != first.tally
                    || row.can_sign != first.can_sign
            }) {
                return None;
            }
        }
        Some(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PaymentDeliveryKind {
    Contribution,
    Decline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PaymentDeliveryPhase {
    Unavailable,
    Preparing,
    Sharing,
    Shared,
    Checking,
    Checked,
}

/// Observations about this device's messages, not peer receipt or Bitcoin completion.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentDelivery {
    pub kind: PaymentDeliveryKind,
    pub phase: PaymentDeliveryPhase,
    pub relay_count: u8,
    pub minimum_acknowledged_relays: u8,
    pub required_messages: u32,
    pub handed_off_messages: u32,
    pub work_active: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalDetail {
    pub motion: Motion,
    #[serde(with = "super::bridge::decimal_u64")]
    pub incarnation: u64,
    #[serde(with = "super::bridge::decimal_u64")]
    pub lifecycle_generation: u64,
    pub authority_fingerprint: String,
    pub member_decisions: Vec<ProposalMemberDecision>,
    /// Bounded member-authored notes; no note changes the payment review.
    pub comments: Vec<ProposalComment>,
    pub can_decline: bool,
    /// D9: this device may stop working on the payment now.
    pub can_stop_work: bool,
    pub can_discard: bool,
    pub can_resume: bool,
    pub visible: bool,
    /// Hidden only from this device's ordinary proposal presentation.
    pub dismissed: bool,
    /// Verified activity arrived after this device hid the proposal.
    pub dismissed_new_activity: bool,
    #[serde(with = "super::bridge::decimal_u64")]
    pub pause_generation: u64,
    pub overlap_count: u32,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub overlap_fingerprint: Option<String>,
    pub overlaps: Vec<Motion>,
    /// Exact original-message handoff and finite-read progress for a saved local action.
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub delivery: Option<PaymentDelivery>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub closure_reason: Option<ClosureReason>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub last_broadcast_attempt: Option<BroadcastAttempt>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TallyReadiness {
    Ready,
    Checking,
    InsufficientSupply,
    EvidenceUnavailable,
    ChainUnavailable,
    StorageUnavailable,
    CapacityUnavailable,
    RecoveryRequired,
    PolicyChanging,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TallyWorkState {
    Unbound,
    Pending,
    Unknown,
    Blocked,
    ContributionsComplete,
    /// The wallet is still reading this payment's local signing proofs.
    Verifying,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TallyReason {
    EvidenceMissing,
    UnattributedUse,
    ChainUnavailable,
    StorageUnavailable,
    Retired,
    Expired,
    CreationBlockChanged,
    OtherAssignment,
    HistoryConflict,
    ContinuityLost,
    PolicyChanged,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TallyAuthor {
    pub owner: u8,
    pub unavailable: bool,
    pub unknown: bool,
    pub reasons: Vec<TallyReason>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TallyGroup {
    pub members: u32,
    pub verified: u32,
    pub blocked: u32,
    pub unknown: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TallySession {
    pub manifest: String,
    pub proposer: u8,
    pub state: TallyWorkState,
    pub groups: Vec<TallyGroup>,
    pub authors: Vec<TallyAuthor>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TallyRepairState {
    NotRequested,
    Queued,
    Reading,
    Finished,
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TallyRepairStatus {
    pub state: TallyRepairState,
    pub evidence: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TallyStatus {
    #[serde(with = "super::bridge::decimal_u64")]
    pub revision: u64,
    /// This sample is no longer current: its chain reading has run out, or it is being
    /// replaced. What it says about approval is then what the last complete assessment
    /// found (see [`TallyStatus::can_approve`]).
    pub projection_pending: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub draft: Option<TallyReadiness>,
    pub work: TallyWorkState,
    pub approved: bool,
    pub prepared: bool,
    pub signature_saved: bool,
    pub signature_queued: bool,
    pub signature_accepted: bool,
    pub completion_known: bool,
    pub inputs: u32,
    pub threshold: u8,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub display_manifest: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub display_group: Option<u32>,
    pub signatures: u32,
    /// An approval is on offer. With `projection_pending` it is the offer the last
    /// complete assessment made, standing because nothing but the age of that assessment
    /// has been found against it since. A host may send the approval either way: the
    /// approval takes a chain reading of its own, repeats every check under it, and a
    /// refusal there starts nothing. Whatever needs approval to be possible right now
    /// (not merely offered) asks for both.
    pub can_approve: bool,
    pub can_check_saved_signatures: bool,
    /// Current local advice to open a separate exact-input replacement review.
    /// An older or pending observation offers no such action.
    #[serde(default, skip_serializing_if = "Work::inactive_hint")]
    pub can_review_replacement: bool,
    pub repair: TallyRepairStatus,
    pub sessions: Vec<TallySession>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayPurpose {
    Formation,
    FormationDelivery,
    Wallet,
    Cancellation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayConnectionState {
    Disconnected,
    Authenticating,
    Connected,
    Refused,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayPhase {
    Configuration,
    Dns,
    Tcp,
    Tls,
    WebSocket,
    Read,
    Write,
    Authentication,
    History,
    Publication,
    Unspecified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayFailureKind {
    Unavailable,
    Failed,
    Timeout,
    Closed,
    Protocol,
    Limit,
    Entropy,
    Refused,
    Unknown,
}

/// Closed categories only: no peer-supplied text or connection address.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayFailure {
    pub phase: RelayPhase,
    pub kind: RelayFailureKind,
}

/// Counters reset with the native courier. Last failure can survive a successful reconnect.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayDiagnostic {
    /// Index in the authenticated relay list for this purpose.
    pub relay: u8,
    pub state: RelayConnectionState,
    #[serde(with = "super::bridge::decimal_u64")]
    pub connection_attempts: u64,
    pub consecutive_failures: u32,
    #[serde(with = "super::bridge::optional_u64")]
    pub last_attempt_unix: Option<u64>,
    #[serde(with = "super::bridge::optional_u64")]
    pub last_attempt_duration_ms: Option<u64>,
    #[serde(with = "super::bridge::optional_u64")]
    pub connected_at_unix: Option<u64>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub last_failure: Option<RelayFailure>,
    #[serde(with = "super::bridge::optional_u64")]
    pub last_failure_unix: Option<u64>,
    #[serde(with = "super::bridge::optional_u64")]
    pub next_connect_unix: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayDiagnosticGroup {
    pub purpose: RelayPurpose,
    /// At most eight entries; no unbounded event history is collected.
    pub relays: Vec<RelayDiagnostic>,
}

/// One observed wallet transaction. Amount is the signed wallet balance change, including
/// fees for outgoing payments; change outputs are never separate incoming payments.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletTransaction {
    pub txid: String,
    #[serde(with = "super::bridge::decimal_i64")]
    pub balance_change_sat: i64,
    #[serde(with = "super::bridge::optional_u64")]
    pub fee_sat: Option<u64>,
    pub self_transfer: bool,
    pub confirmed: bool,
    /// Block time when directly confirmed, otherwise first observed mempool time.
    #[serde(with = "super::bridge::optional_u64")]
    pub timestamp: Option<u64>,
    /// Depth at the wallet's committed chain tip. Unknown for transitive confirmations.
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub confirmations: Option<u32>,
    /// Value of the identifiable destination in an all-owned transaction.
    #[serde(
        default,
        with = "super::bridge::optional_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub self_transfer_sat: Option<u64>,
    /// Earliest recorded observation of this transaction in the mempool.
    #[serde(
        default,
        with = "super::bridge::optional_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub first_seen: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_address: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WalletSyncState {
    NeverSynced,
    Incomplete,
    Complete,
    NeedsReconcile,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletFreshness {
    pub state: WalletSyncState,
    #[serde(with = "super::bridge::optional_u64")]
    pub completed_at_seconds: Option<u64>,
    #[serde(with = "super::bridge::optional_u64")]
    pub execution_generation: Option<u64>,
    #[serde(with = "super::bridge::decimal_u64")]
    pub network_epoch: u64,
    #[serde(with = "super::bridge::decimal_u64")]
    pub revision: u64,
}

impl TallyStatus {
    /// Withdraw positive advice from a stale sample, preserving known public facts.
    /// This never changes a signing permit or the underlying protocol history.
    pub fn expire(&mut self) {
        self.projection_pending = true;
        self.can_approve = false;
        self.can_review_replacement = false;
        if self.draft == Some(TallyReadiness::Ready) {
            self.draft = Some(TallyReadiness::Checking);
        }
    }

    /// The chain reading this was assessed under has run out, and nothing else is known
    /// against it. The sample stops being current, as in [`TallyStatus::expire`], but an
    /// approval it offered stays on offer: a reading runs out every few seconds, the
    /// approval takes one of its own, and withdrawing the offer each time left a person
    /// a button that came and went. Replacement advice has no such second check and goes.
    pub fn lapse(&mut self) {
        self.projection_pending = true;
        self.can_review_replacement = false;
    }

    /// An assessment that was refused only for want of a current chain reading says
    /// nothing new about approval. Where the last sample offered one, the offer stands.
    pub fn stand_on(&mut self, last: &TallyStatus) {
        if !last.can_approve {
            return;
        }
        if self.work == TallyWorkState::Unbound || last.work == TallyWorkState::Unbound {
            // A missing chain reading may coincide with a new refusal from peer
            // discovery. Carry an offer only between compatible draft assessments.
            if self.work != TallyWorkState::Unbound
                || last.work != TallyWorkState::Unbound
                || last.draft != Some(TallyReadiness::Ready)
                || !matches!(
                    self.draft,
                    Some(TallyReadiness::Ready | TallyReadiness::ChainUnavailable)
                )
            {
                return;
            }
            self.draft = Some(TallyReadiness::Ready);
        }
        self.can_approve = true;
        self.projection_pending = true;
    }

    /// This sample was taken with no current chain reading, between two readings. What it
    /// says the chain decides is only that it cannot tell: a draft waiting for the chain,
    /// signing work unknown with the missing reading as every reason. The last sample's
    /// verdict on those stands, marked as not current, until a reading replaces it. A
    /// reading runs out every few seconds; showing "cannot tell" each time made the
    /// payment's card change its words every few seconds. Anything else this sample found
    /// (a new attempt, a reason other than the reading, this device's own saved steps) is
    /// its own. Returns whether anything was kept.
    pub fn hold_chain_verdict(&mut self, last: &TallyStatus) -> bool {
        let mut held = false;
        if self.draft == Some(TallyReadiness::ChainUnavailable)
            && last
                .draft
                .is_some_and(|d| d != TallyReadiness::ChainUnavailable)
        {
            self.draft = last.draft;
            held = true;
        }
        let same_attempts = self.sessions.len() == last.sessions.len()
            && self
                .sessions
                .iter()
                .zip(&last.sessions)
                .all(|(a, b)| a.manifest == b.manifest);
        if self.work == TallyWorkState::Unknown
            && last.work != TallyWorkState::Unknown
            && !self.completion_known
            && same_attempts
            && self.waits_only_for_a_reading()
        {
            self.work = last.work;
            self.sessions = last.sessions.clone();
            self.display_manifest = last.display_manifest.clone();
            self.display_group = last.display_group;
            self.signatures = last.signatures;
            held = true;
        }
        if held {
            self.projection_pending = true;
        }
        held
    }

    /// Every member whose signing data is unknown is so only for want of a chain reading.
    fn waits_only_for_a_reading(&self) -> bool {
        let mut any = false;
        for author in self.sessions.iter().flat_map(|s| &s.authors) {
            if author.unavailable {
                return false;
            }
            if author.unknown {
                if author.reasons.is_empty()
                    || author
                        .reasons
                        .iter()
                        .any(|r| *r != TallyReason::ChainUnavailable)
                {
                    return false;
                }
                any = true;
            }
        }
        any
    }
}

#[cfg(test)]
mod tests;
