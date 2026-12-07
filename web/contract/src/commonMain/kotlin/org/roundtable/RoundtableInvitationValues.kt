/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Detached invitation facts. These values cannot recreate a live review,
 * journal owner, custody source or installation reservation. The native adapter
 * retains those capabilities separately through each original operation.
 */
data class RoundtableInvitationState(
    val facts: RoundtableInvitationFacts,
    val canceledSeat: Int? = null,
    val durable: Boolean = false,
    val cancellationId: String? = null,
    val delivery: RoundtableDeliveryProgress? = null,
)

data class RoundtablePendingAcceptance(
    val decisionId: String,
    val tableFingerprint: String,
    val network: String? = null,
    val seatNumber: Int? = null,
    val tableName: String? = null,
    val threshold: Int? = null,
    val participantCount: Int? = null,
    val initialMemberName: String? = null,
    val walletType: RoundtableWalletType? = null,
)
data class RoundtableRetirementReceipt(val retirementId: String, val tableFingerprint: String, val notificationRetained: Boolean)
data class RoundtableInvitationNotices(
    val work: RoundtableInvitationNotification = RoundtableInvitationNotification(),
    val records: List<RoundtableInvitationDiagnostics> = emptyList(),
)
