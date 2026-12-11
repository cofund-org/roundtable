/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/**
 * Exact public session observations shared by native hosts and the future web host.
 * These values retain unsigned widths, optional facts, original seat indices and revisions.
 * They are separate from presentation models, which may format or summarize those facts.
 *
 * A snapshot, payment, fingerprint or copied detail never grants approval authority. Hosts
 * must retain the original opaque review capability and revalidate it at the action boundary.
 * Native adapters detach records and lists from mutable generated DTOs before publication.
 */
data class RoundtableSessionPublicDescriptors(
    val externalDescriptor: String,
    val externalChecksum: String,
    val internalDescriptor: String,
    val internalChecksum: String,
)

data class RoundtableSessionApprovalReceipt(
    val txid: String,
    val signed: Boolean,
    val persisted: Boolean,
    val refreshPending: Boolean,
)

enum class RoundtableSessionBackendHealth { NOT_CONFIGURED, UNKNOWN, READY, UNAVAILABLE }

data class RoundtableSessionBroadcastAttempt(
    val attemptedAt: ULong?,
    val result: RoundtableSessionBroadcastResult,
    val reason: RoundtableSessionBroadcastRejectReason?,
    val priorPossiblySent: Boolean,
)

enum class RoundtableSessionBroadcastRejectReason { NON_FINAL, FEE_POLICY, INPUTS_UNAVAILABLE, OTHER }

enum class RoundtableSessionBroadcastResult { PENDING, ACCEPTED, REJECTED, UNKNOWN }

enum class RoundtableSessionClosureReason { DECLINED, STOPPED_HERE }

enum class RoundtableSessionDeliveryPhase { COLLECTING, FINALIZING, STOPPED }

data class RoundtableSessionDeliveryProgress(
    val phase: RoundtableSessionDeliveryPhase,
    val received: UInt,
    val total: UInt,
    val localReceipts: List<RoundtableSessionLocalReceipt>,
)

data class RoundtableSessionExecution(
    val relayActive: Boolean,
    val serviceEligible: Boolean,
    val serviceDeadlineUnix: ULong?,
    val nextWakeUnix: ULong?,
    val retryAvailable: Boolean,
)

enum class RoundtableSessionFormationFailure { WALLET_ALREADY_PRESENT, SEAT_CONFLICT, CONFLICTING_DRAFT, FOREIGN_APPROVAL, UNSUPPORTED_SIZE }

enum class RoundtableSessionFormationIncompatibility { POLICY_CHOICE, OWN_KEY_MISMATCH, CHAIN, UNSUPPORTED_POLICY, SCRIPT_MISMATCH }

data class RoundtableSessionFormationProgress(
    val frost: RoundtableSessionFrostFormationProgress?,
    val stage: RoundtableSessionFormationStage,
    val claimedSeats: UInt,
    val completeRoster: Boolean,
    val approvals: UInt?,
    val ownJoinSaved: Boolean,
    val ownApprovalSaved: Boolean,
    val candidateId: String?,
    val canApprove: Boolean,
    val canReject: Boolean,
    val policySummary: String?,
    val ownClaimId: String?,
    val shareableSeats: List<UInt>,
    val failure: RoundtableSessionFormationFailure?,
    val incompatibility: RoundtableSessionFormationIncompatibility?,
    val replayEvidenceComplete: Boolean,
    val retainedArtifacts: UInt,
    val repairGeneration: ULong,
    val repairAcknowledged: ULong,
    val delivery: RoundtableSessionDeliveryProgress?,
)

enum class RoundtableSessionFormationStage { WAITING_PARTICIPANTS, WAITING_APPROVALS, CERTIFIED_HANDOFF, READY, STOPPED, CANCELED }

enum class RoundtableSessionFrostBackupState { REQUIRED, EXPORTING, VERIFYING, VERIFIED, FAILED }

data class RoundtableSessionFrostFormationProgress(
    val retirementBlocked: Boolean,
    val stage: RoundtableSessionFrostFormationStage,
    val setupFingerprint: String?,
    val parametersFingerprint: String?,
    val setupAgreed: Boolean,
    val keyContributions: UInt?,
    val keyConfirmations: UInt?,
    val recoveryVerified: Boolean,
    val recoveryAcknowledgments: UInt?,
    val backupState: RoundtableSessionFrostBackupState,
    val activated: Boolean,
)

enum class RoundtableSessionFrostFormationStage { WAITING_MEMBERS, AGREEING_SETUP, KEY_CONTRIBUTIONS, KEY_CONFIRMATIONS, VERIFYING_RECOVERY, REVIEW_WALLET, FINAL_AGREEMENT, RECOVERY_REQUIRED, READY, STOPPED }

data class RoundtableSessionFrostStatus(
    val state: String,
    val approved: Boolean,
    val prepared: Boolean,
    val signatureSaved: Boolean,
    val signatureQueued: Boolean,
    val signatureAccepted: Boolean,
    val commitmentsReceived: UInt,
    val signaturesReceived: UInt,
)

data class RoundtableSessionLocalReceipt(
    val seat: UInt,
    val status: RoundtableSessionLocalReceiptStatus,
)

enum class RoundtableSessionLocalReceiptStatus { RECORDED, PENDING, AUTHORITY_UNAVAILABLE }

data class RoundtableSessionMaintenance(
    val policyId: String,
    val retained: UInt,
    val pendingGenerations: UInt,
    val nextActionAt: ULong?,
    val generated: ULong,
    val acknowledged: ULong,
    val expired: ULong,
    val receipts: List<RoundtableSessionMaintenanceReceipt>,
)

enum class RoundtableSessionMaintenanceOutcome { PENDING, ACKNOWLEDGED, EXPIRED }

data class RoundtableSessionMaintenanceReceipt(
    val generation: ULong,
    val logicalId: String,
    val author: String,
    val txid: String,
    val eventId: String,
    val enqueuedAt: ULong,
    val relayCount: UByte,
    val acknowledgedMask: UByte,
    val outcome: RoundtableSessionMaintenanceOutcome,
    val completedAt: ULong?,
)

sealed interface RoundtableSessionMemberBitcoinKey {
    data class Hd(
        val candidateId: String,
        val publicKey: String,
        val extendedPublicKey: String,
        val masterFingerprint: String,
        val derivationPath: String,
    ) : RoundtableSessionMemberBitcoinKey
    data class Frost(
        val candidateId: String,
        val publicShare: String,
        val groupPublicKey: String,
    ) : RoundtableSessionMemberBitcoinKey
    /** A Post-quantum seat's SHRINCS keys as fingerprints, and the device id its static key belongs to. */
    data class PostQuantum(
        val candidateId: String,
        val deviceId: String,
        val staticKeyFingerprint: String,
        val identityKeyFingerprint: String,
    ) : RoundtableSessionMemberBitcoinKey
}

data class RoundtableSessionMemberSeat(
    val slot: UInt,
    val sealPublic: String?,
    val publisherPublic: String?,
    val claimed: Boolean,
    val name: String?,
    val nameConflict: Boolean,
    val bitcoinKey: RoundtableSessionMemberBitcoinKey?,
)

data class RoundtableSessionMotion(
    val txid: String,
    val headerSha256: String,
    val payment: RoundtableSessionPayment?,
    val details: RoundtableSessionPaymentDetails,
    val proposedByMe: Boolean,
    val signedByMe: Boolean,
    val signatures: UInt,
    val threshold: UInt,
    val nonceSeats: UInt,
    val partialSeats: UInt,
    val phase: RoundtableSessionMotionPhase,
    val confirmations: UInt,
    val canSign: Boolean,
    val incarnation: ULong,
    val needsReview: Boolean,
    val needsResume: Boolean,
    val isPrivateDraft: Boolean,
    val proposerSlot: UInt?,
    val dismissedNewActivity: Boolean,
    val musig2: RoundtableSessionMusig2Status?,
    val frost: RoundtableSessionFrostStatus?,
    val tally: RoundtableSessionTallyStatus?,
)

enum class RoundtableSessionMotionPhase { REVIEW_REQUIRED, WAITING_FOR_OTHERS, FINALIZING, BROADCAST, CONFIRMED, INPUT_ALREADY_SPENT, CANNOT_COMPLETE, STOPPED_HERE, UNKNOWN, DECLINED_HERE }

data class RoundtableSessionMusig2Status(
    val state: String,
    val approved: Boolean,
    val prepared: Boolean,
    val signatureSaved: Boolean,
    val signatureQueued: Boolean,
    val signatureAccepted: Boolean,
)

enum class RoundtableSessionOwnContribution { NONE, PARTIAL, COMPLETE, UNKNOWN }

enum class RoundtableSessionPageDirection { AFTER, BEFORE }

data class RoundtableSessionPayment(
    val txid: String,
    val recipient: String,
    val amountSat: ULong,
    val feeSat: ULong,
    val totalInputSat: ULong,
    val changeSat: ULong,
    val maximumFinalizedVbytes: ULong,
    val maximumFeeRateSatPerKwu: ULong,
    val explicitlyRbf: Boolean,
    val absoluteLockTime: UInt,
    val selfTransferSat: ULong? = null,
)

data class RoundtableSessionPaymentDelivery(
    val kind: RoundtableSessionPaymentDeliveryKind,
    val phase: RoundtableSessionPaymentDeliveryPhase,
    val relayCount: UByte,
    val minimumAcknowledgedRelays: UByte,
    val requiredMessages: UInt,
    val handedOffMessages: UInt,
    val workActive: Boolean,
)

enum class RoundtableSessionPaymentDeliveryKind { CONTRIBUTION, DECLINE }

enum class RoundtableSessionPaymentDeliveryPhase { UNAVAILABLE, PREPARING, SHARING, SHARED, CHECKING, CHECKED }

enum class RoundtableSessionPaymentDetails { AVAILABLE, UNSUPPORTED, AWAITING_EVIDENCE }

enum class RoundtableSessionPhase { CREATED, JOINING, APPROVING, FORMED, STOPPED, CANCELED }

data class RoundtableSessionProjection(
    val snapshot: RoundtableSessionSnapshot,
    val overview: RoundtableSessionProposalOverview,
    val window: RoundtableSessionProposalWindow,
    val walletFreshness: RoundtableSessionWalletFreshness,
    val selectedDetail: RoundtableSessionProposalDetail?,
)

data class RoundtableSessionProposalClosureNotice(
    val sequence: ULong,
    val txid: String,
    val amountSat: ULong?,
    val recipient: String?,
    val reason: RoundtableSessionClosureReason,
    val decliningSlots: List<UInt>,
)

data class RoundtableSessionProposalComment(
    val seat: UInt,
    val text: String,
)

data class RoundtableSessionProposalDetail(
    val motion: RoundtableSessionMotion,
    val incarnation: ULong,
    val lifecycleGeneration: ULong,
    val authorityFingerprint: String,
    val memberDecisions: List<RoundtableSessionProposalMemberDecision>,
    val comments: List<RoundtableSessionProposalComment>,
    val canDecline: Boolean,
    val canStopWork: Boolean,
    val canDiscard: Boolean,
    val canResume: Boolean,
    val visible: Boolean,
    val dismissed: Boolean,
    val dismissedNewActivity: Boolean,
    val pauseGeneration: ULong,
    val overlapCount: UInt,
    val overlapFingerprint: String?,
    val overlaps: List<RoundtableSessionMotion>,
    val delivery: RoundtableSessionPaymentDelivery?,
    val closureReason: RoundtableSessionClosureReason?,
    val lastBroadcastAttempt: RoundtableSessionBroadcastAttempt?,
)

data class RoundtableSessionProposalMemberDecision(
    val slot: UInt,
    val preparationReceived: Boolean,
    val ownContribution: RoundtableSessionOwnContribution,
    val declined: Boolean,
)

data class RoundtableSessionProposalNotices(
    val unread: ULong,
    val highWater: ULong,
    val details: List<RoundtableSessionProposalClosureNotice>,
)

data class RoundtableSessionProposalOverview(
    val totalCurrent: UInt,
    val needsReview: UInt,
    val needsResume: UInt,
    val needsAttention: UInt,
    val attention: List<RoundtableSessionMotion>,
    val revision: ULong,
    val backfillPending: Boolean,
    val notices: RoundtableSessionProposalNotices,
)

data class RoundtableSessionProposalPage(
    val motions: List<RoundtableSessionMotion>,
    val nextCursor: String?,
    val revision: ULong,
)

data class RoundtableSessionProposalWindow(
    val motions: List<RoundtableSessionMotion>,
    val rowCursors: List<String>,
    val firstCursor: String?,
    val lastCursor: String?,
    val hasPrevious: Boolean,
    val hasNext: Boolean,
    val revision: ULong,
)

enum class RoundtableSessionRelayConnectionState { DISCONNECTED, AUTHENTICATING, CONNECTED, REFUSED }

data class RoundtableSessionRelayDiagnostic(
    val relay: UByte,
    val state: RoundtableSessionRelayConnectionState,
    val connectionAttempts: ULong,
    val consecutiveFailures: UInt,
    val lastAttemptUnix: ULong?,
    val lastAttemptDurationMs: ULong?,
    val connectedAtUnix: ULong?,
    val lastFailure: RoundtableSessionRelayFailure?,
    val lastFailureUnix: ULong?,
    val nextConnectUnix: ULong?,
)

data class RoundtableSessionRelayDiagnosticGroup(
    val purpose: RoundtableSessionRelayPurpose,
    val relays: List<RoundtableSessionRelayDiagnostic>,
)

data class RoundtableSessionRelayFailure(
    val phase: RoundtableSessionRelayPhase,
    val kind: RoundtableSessionRelayFailureKind,
)

enum class RoundtableSessionRelayFailureKind { UNAVAILABLE, FAILED, TIMEOUT, CLOSED, PROTOCOL, LIMIT, ENTROPY, REFUSED, UNKNOWN }

enum class RoundtableSessionRelayPhase { CONFIGURATION, DNS, TCP, TLS, WEB_SOCKET, READ, WRITE, AUTHENTICATION, HISTORY, PUBLICATION, UNSPECIFIED }

enum class RoundtableSessionRelayPurpose { FORMATION, FORMATION_DELIVERY, WALLET, CANCELLATION }

data class RoundtableSessionSnapshot(
    val storagePending: Boolean,
    val tableName: String,
    val initialMemberName: String?,
    val memberSeats: List<RoundtableSessionMemberSeat>,
    val formation: RoundtableSessionFormationProgress,
    val execution: RoundtableSessionExecution,
    val revision: ULong,
    val phase: RoundtableSessionPhase,
    val certified: Boolean,
    val canceledSeat: UInt?,
    val cancellationId: String?,
    val threshold: UInt,
    val participantCount: UInt,
    val walletKind: RoundtableSessionWalletKind,
    val mySlot: UInt,
    val admittedJoinCount: UInt,
    val walletId: String,
    val transportKind: UShort,
    val publisherPublic: String,
    val sealPublic: String,
    val publisherRoster: List<String>,
    val draftCommitment: String?,
    val externalDescriptorChecksum: String?,
    val internalDescriptorChecksum: String?,
    val receiveAddress: String?,
    val confirmedBalanceSat: ULong,
    val pendingBalanceSat: ULong,
    val transactions: List<RoundtableSessionWalletTransaction>,
    val relayCount: UInt,
    val relaysDown: UInt,
    val relaysRefused: UInt,
    val relayDiagnostics: List<RoundtableSessionRelayDiagnosticGroup>,
    val owedWraps: UInt,
    val backendHealth: RoundtableSessionBackendHealth,
    val work: RoundtableSessionWork,
    val relayRetryAt: ULong?,
    val maintenance: RoundtableSessionMaintenance,
    val publicationRefused: Boolean,
    val motions: List<RoundtableSessionMotion>,
    /** Zero-based seats this device holds no usable signing data from; display advice only. */
    val sendWaitingSeats: List<UInt> = emptyList(),
    /** Payments this device's own chain reading has just seen sent that its wallet does not
     * list yet (txids). Advice for when to look at the wallet only. */
    val sentUnlisted: List<String> = emptyList(),
    /** A formed Post-quantum table's own facts; absent for every other kind. Advice for display. */
    val postQuantum: RoundtableSessionPostQuantum? = null,
    /** A forming Post-quantum seat still generating its own keys on this device. */
    val postQuantumKeysPending: Boolean = false,
    /** Proposals this device holds until a wallet read lets it review them: look once each. */
    val walletLookWanted: List<String> = emptyList(),
)

/** Why a Post-quantum device announces a new static key. */
enum class RoundtableSessionPostQuantumNewKey { RESTORE, ROLLBACK, EXHAUSTION }

/** A Post-quantum table's own wallet facts (design §3, §4, §6.8). No field grants signing. */
data class RoundtableSessionPostQuantum(
    val receivePosition: UInt,
    /** Zero-based seat whose new key last moved the receive address; null while it is the first. */
    val receiveMovedBy: UInt? = null,
    val signsStatefully: Boolean,
    val newKey: RoundtableSessionPostQuantumNewKey? = null,
    val readOnly: Boolean,
    val sweepWanted: Boolean,
    /** Zero-based seats whose recovery words may be compromised. */
    val compromisedSeats: List<UInt> = emptyList(),
)

data class RoundtableSessionTallyAuthor(
    val owner: UByte,
    val unavailable: Boolean,
    val unknown: Boolean,
    val reasons: List<RoundtableSessionTallyReason>,
)

data class RoundtableSessionTallyGroup(
    val members: UInt,
    val verified: UInt,
    val blocked: UInt,
    val unknown: UInt,
)

enum class RoundtableSessionTallyReadiness { READY, CHECKING, INSUFFICIENT_SUPPLY, EVIDENCE_UNAVAILABLE, CHAIN_UNAVAILABLE, STORAGE_UNAVAILABLE, CAPACITY_UNAVAILABLE, RECOVERY_REQUIRED, POLICY_CHANGING }

enum class RoundtableSessionTallyReason { EVIDENCE_MISSING, UNATTRIBUTED_USE, CHAIN_UNAVAILABLE, STORAGE_UNAVAILABLE, RETIRED, EXPIRED, CREATION_BLOCK_CHANGED, OTHER_ASSIGNMENT, HISTORY_CONFLICT, CONTINUITY_LOST, POLICY_CHANGED }

enum class RoundtableSessionTallyRepairState { NOT_REQUESTED, QUEUED, READING, FINISHED, INCOMPLETE }

data class RoundtableSessionTallyRepairStatus(
    val state: RoundtableSessionTallyRepairState,
    val evidence: UInt,
)

data class RoundtableSessionTallySession(
    val manifest: String,
    val proposer: UByte,
    val state: RoundtableSessionTallyWorkState,
    val groups: List<RoundtableSessionTallyGroup>,
    val authors: List<RoundtableSessionTallyAuthor>,
)

data class RoundtableSessionTallyStatus(
    val revision: ULong,
    val projectionPending: Boolean,
    val draft: RoundtableSessionTallyReadiness?,
    val work: RoundtableSessionTallyWorkState,
    val approved: Boolean,
    val prepared: Boolean,
    val signatureSaved: Boolean,
    val signatureQueued: Boolean,
    val signatureAccepted: Boolean,
    val completionKnown: Boolean,
    val inputs: UInt,
    val threshold: UByte,
    val displayManifest: String?,
    val displayGroup: UInt?,
    val signatures: UInt,
    val canApprove: Boolean,
    val canCheckSavedSignatures: Boolean,
    val repair: RoundtableSessionTallyRepairStatus,
    val sessions: List<RoundtableSessionTallySession>,
    val canReviewReplacement: Boolean = false,
)

enum class RoundtableSessionTallyWorkState { UNBOUND, PENDING, UNKNOWN, BLOCKED, CONTRIBUTIONS_COMPLETE, VERIFYING }

data class RoundtableSessionWalletFreshness(
    val state: RoundtableSessionWalletSyncState,
    val completedAtSeconds: ULong?,
    val executionGeneration: ULong?,
    val networkEpoch: ULong,
    val revision: ULong,
)

enum class RoundtableSessionWalletKind { SCRIPT_MULTISIG, MUSIG2, FROST, POST_QUANTUM }

enum class RoundtableSessionWalletSyncState { NEVER_SYNCED, INCOMPLETE, COMPLETE, NEEDS_RECONCILE }

data class RoundtableSessionWalletTransaction(
    val txid: String,
    val balanceChangeSat: Long,
    val feeSat: ULong?,
    val selfTransfer: Boolean,
    val confirmed: Boolean,
    val timestamp: ULong?,
    val confirmations: UInt?,
    val selfTransferSat: ULong? = null,
    val firstSeen: ULong? = null,
    val recipientAddress: String? = null,
)

data class RoundtableSessionWork(
    val formation: Boolean,
    val publication: Boolean,
    val broadcast: Boolean,
    val retryAt: ULong?,
    val signingContinuationReady: Boolean = false,
    val publicInboxContinuationReady: Boolean = false,
)

