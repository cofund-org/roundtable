/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Public display facts only; no execution, storage or review authority. */
sealed interface RoundtableScreen {
    data object Deferred : RoundtableScreen
    data class Pending(val snapshot: RoundtableSessionSnapshot, val diagnostics: RoundtableInvitationDiagnostics?) : RoundtableScreen
    data class Ready(val projection: RoundtableSessionProjection, val diagnostics: RoundtableInvitationDiagnostics?) : RoundtableScreen
}
data class RoundtableReviewFacts(val reference: String, val payment: RoundtableSessionPayment, val detail: RoundtableSessionProposalDetail?)

data class RoundtableInvitationDiagnostics(
    val contextFingerprint: String,
    val localDecision: RoundtableInvitationLocalDecision,
    val canceled: Boolean,
    val rejectingSeat: Int?,
    val certified: Boolean,
    val memberPresent: Boolean,
    val relayCount: Int,
    val acknowledgedRelayCount: Int,
    val notificationPending: Boolean,
    val retryAt: Long?,
    val cancellationId: String? = null,
    val delivery: RoundtableDeliveryProgress? = null,
    val execution: RoundtableExecution = RoundtableExecution(),
    val tableName: String = "Table canceled",
    val threshold: Int? = null,
    val participantCount: Int? = null,
    val initialMemberName: String? = null,
)
