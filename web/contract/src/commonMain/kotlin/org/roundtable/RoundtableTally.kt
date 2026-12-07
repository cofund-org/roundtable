/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.Serializable

/** Core advice only; native rechecks every signing permission at commitment. */
enum class RoundtableTallyReadiness {
    READY, CHECKING, INSUFFICIENT_SUPPLY, EVIDENCE_UNAVAILABLE, CHAIN_UNAVAILABLE,
    STORAGE_UNAVAILABLE, CAPACITY_UNAVAILABLE, RECOVERY_REQUIRED, POLICY_CHANGING, UNKNOWN,
}
enum class RoundtableTallyWorkState { UNBOUND, PENDING, UNKNOWN, BLOCKED, CONTRIBUTIONS_COMPLETE, VERIFYING }
enum class RoundtableTallyReason {
    EVIDENCE_MISSING, UNATTRIBUTED_USE, CHAIN_UNAVAILABLE, STORAGE_UNAVAILABLE, RETIRED,
    EXPIRED, CREATION_BLOCK_CHANGED, OTHER_ASSIGNMENT, HISTORY_CONFLICT, CONTINUITY_LOST, POLICY_CHANGED, UNKNOWN,
}
@Serializable data class RoundtableTallyAuthor(
    val seatNumber: Int, val unavailable: Boolean, val unknown: Boolean, val reasons: List<RoundtableTallyReason>,
)
/** Masks use zero-based roster bits. Never union signatures across these groups. */
@Serializable data class RoundtableTallyGroup(val members: UInt, val verified: UInt, val blocked: UInt, val unknown: UInt)
@Serializable data class RoundtableTallySession(
    val manifest: String, val proposerSeat: Int, val state: RoundtableTallyWorkState,
    val groups: List<RoundtableTallyGroup>, val authors: List<RoundtableTallyAuthor>,
)
enum class RoundtableTallyRepairState { NOT_REQUESTED, QUEUED, READING, FINISHED, INCOMPLETE, UNKNOWN }
@Serializable data class RoundtableTallyRepairStatus(val state: RoundtableTallyRepairState = RoundtableTallyRepairState.NOT_REQUESTED, val evidence: Int = 0)
@Serializable data class RoundtableTallyStatus(
    val revision: ULong,
    val projectionPending: Boolean,
    val draft: RoundtableTallyReadiness?,
    val work: RoundtableTallyWorkState,
    val approved: Boolean,
    val prepared: Boolean,
    val signatureSaved: Boolean,
    val signatureQueued: Boolean,
    val signatureAccepted: Boolean,
    val completionKnown: Boolean,
    val inputs: Int,
    val threshold: Int,
    val displayManifest: String?,
    val displayGroup: UInt?,
    val signatures: Int,
    val canApprove: Boolean,
    val canCheckSavedSignatures: Boolean,
    val sessions: List<RoundtableTallySession>,
    val repair: RoundtableTallyRepairStatus = RoundtableTallyRepairStatus(),
    val canReviewReplacement: Boolean = false,
    val loadingAtStartup: Boolean = false,
    /** Seats an unsent payment is waiting on. Empty until the engine names them. */
    val draftWaitingSeats: List<Int> = emptyList(),
) {
    /** A private draft needs both a current signing-data verdict and an approval offer. */
    val approvalAvailable: Boolean get() = canApprove && (work != RoundtableTallyWorkState.UNBOUND || draft == RoundtableTallyReadiness.READY)
}
