/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

internal enum class RoundtableProposalCommandKind { APPROVE, DECLINE, RESUME }
internal data class RoundtableProposalCommand(
    val kind: RoundtableProposalCommandKind,
    val motionId: String,
    val authority: String? = null,
    val acknowledgement: String? = null,
)

/** Production uses durable native receipts; preview repositories dispatch their local actions. */
internal interface TrackedProposalCommands {
    suspend fun executeTrackedProposalCommand(operationId: String, request: RoundtableProposalCommand,
        tracked: suspend () -> Unit): RoundtableCommandReceipt
}

internal suspend fun RoundtableRepository.runProposalCommand(id: String, request: RoundtableProposalCommand, tracked: suspend () -> Unit = {}): RoundtableCommandReceipt {
    if (this is TrackedProposalCommands && durableCommandReceipts) return executeTrackedProposalCommand(id, request, tracked)
    tracked()
    if (durableCommandReceipts) return executeProposalCommand(id, request)
    var approval: RoundtableApprovalReceipt? = null
    with(request) { when (kind) {
        RoundtableProposalCommandKind.APPROVE -> approval = approveAndSignMotion(motionId, acknowledgement, authority)
        RoundtableProposalCommandKind.DECLINE -> declineMotion(motionId, requireNotNull(authority), id)
        RoundtableProposalCommandKind.RESUME -> resumeMotion(motionId, acknowledgement, requireNotNull(authority), id)
    } }
    return RoundtableCommandReceipt(id, request.motionId, RoundtableCommandStatus.COMPLETED, approval)
}

internal data class RoundtablePreparationCommand(val recipient: String, val amountSats: Long, val feeRate: Long, val parentTxid: String? = null)
internal data class RoundtablePreparationReceipt(val operationId: String, val status: RoundtableCommandStatus,
    val motionId: String? = null, val refreshPending: Boolean = false,
    val invocation: RoundtableCommandInvocation = when (status) {
        RoundtableCommandStatus.NOT_INVOKED -> RoundtableCommandInvocation.NOT_STARTED
        RoundtableCommandStatus.COMPLETED -> RoundtableCommandInvocation.COMPLETED
        RoundtableCommandStatus.APPROVAL_NOT_SAVED, RoundtableCommandStatus.DECLINE_NOT_SAVED, RoundtableCommandStatus.NEEDS_RECONCILE -> RoundtableCommandInvocation.MAY_HAVE_STARTED
    }, val failure: RoundtableCommandFailure? = null,
    /** Preparation committed, but its exact review is still being acquired. */
    val reviewReady: Boolean = status == RoundtableCommandStatus.COMPLETED)

/** Why an approval, decline or resumption did not start. Nothing was saved in any of these cases. */
internal fun proposalRefusalMessage(failure: RoundtableCommandFailure?): String = when (failure?.reason) {
    RoundtableCommandFailureReason.SIGNING_DATA_CHECKING ->
        "Signing data was still being checked when you tried. Nothing was approved."
    RoundtableCommandFailureReason.SIGNING_DATA_INSUFFICIENT ->
        "There is not enough usable signing data for a complete signing group yet. Nothing was approved."
    RoundtableCommandFailureReason.SIGNING_EVIDENCE_UNAVAILABLE ->
        "The app could not verify the signing data. Nothing was approved. Try again shortly."
    RoundtableCommandFailureReason.CHAIN_UNAVAILABLE, RoundtableCommandFailureReason.BACKEND_UNAVAILABLE ->
        "Current blockchain information could not be read. Nothing was approved. Try again shortly."
    RoundtableCommandFailureReason.TIMED_OUT -> "The Bitcoin check timed out. Nothing was approved. Try again."
    RoundtableCommandFailureReason.BUSY, RoundtableCommandFailureReason.EVIDENCE_CHANGED ->
        "The wallet was busy updating. Nothing was approved. Try again."
    RoundtableCommandFailureReason.STORAGE_UNAVAILABLE, RoundtableCommandFailureReason.CAPACITY_UNAVAILABLE ->
        "This device could not safely save the signing work. Nothing was approved. Keep its wallet data intact."
    RoundtableCommandFailureReason.SIGNING_RECOVERY_REQUIRED ->
        "This device’s signing history needs attention. Nothing was approved. Keep its wallet data intact."
    RoundtableCommandFailureReason.SIGNING_POLICY_CHANGING ->
        "The signing-data update has not finished. Nothing was approved. Try again shortly."
    RoundtableCommandFailureReason.SIGNING_ROUTE_BLOCKED ->
        "No usable signing route is available for this payment right now. Nothing was approved."
    else -> "Bitcoin verification did not finish, so no signing work started. Nothing was approved. Try again shortly."
}
internal fun preparationFailureMessage(failure: RoundtableCommandFailure?, recipient: String? = null): String = when (failure?.reason) {
    // The wallet says only that the text is not an address. Where its shape shows why, say why.
    RoundtableCommandFailureReason.RECIPIENT_ENCODING ->
        recipient?.let(::paymentRecipientProblem) ?: "Enter a valid Bitcoin address."
    // The address is a real one, for another network. Say which, then what this wallet takes.
    RoundtableCommandFailureReason.RECIPIENT_NETWORK ->
        listOfNotNull(recipient?.let(::paymentRecipientNetwork), "Enter an address for this wallet’s network.").joinToString(" ")
    RoundtableCommandFailureReason.SIGNET_RECIPIENT_NETWORK ->
        listOfNotNull(recipient?.let(::paymentRecipientNetwork), "This wallet is on Signet: enter an address that starts with tb1, m, n or 2.").joinToString(" ")
    RoundtableCommandFailureReason.RECIPIENT_TYPE -> "This table does not support that recipient address type."
    RoundtableCommandFailureReason.PAYMENT_AMOUNT -> "Enter a whole number of sats between 1 and 2,100,000,000,000,000."
    RoundtableCommandFailureReason.DUST_AMOUNT -> "The amount is below the dust threshold for this address."
    RoundtableCommandFailureReason.FEE_RATE -> "Enter a fee rate between 1 and 10,000 sat/vB."
    RoundtableCommandFailureReason.INSUFFICIENT_FUNDS -> "Not enough usable funds to cover this payment and its fee."
    RoundtableCommandFailureReason.INVALID_PAYMENT -> "Check the recipient, amount, and fee rate."
    RoundtableCommandFailureReason.BACKEND_UNAVAILABLE -> "The Bitcoin server is unavailable. No payment was prepared."
    RoundtableCommandFailureReason.TIMED_OUT -> "The Bitcoin check timed out. No payment was prepared."
    RoundtableCommandFailureReason.CANCELED -> "Preparation was interrupted. No payment was prepared."
    RoundtableCommandFailureReason.STORAGE_UNAVAILABLE -> "Wallet storage is unavailable. No payment was prepared."
    RoundtableCommandFailureReason.BUSY,
    RoundtableCommandFailureReason.EVIDENCE_CHANGED -> "The wallet is busy updating. No payment was prepared."
    else -> "Payment preparation could not finish. No payment was prepared."
}
internal suspend fun RoundtableRepository.runPreparation(id: String, request: RoundtablePreparationCommand): RoundtablePreparationReceipt {
    if (durablePreparationReceipts) return prepareWithIntent(id, request)
    val motion = request.parentTxid?.let { prepareRecoveryReplacement(it, request.recipient, request.amountSats, request.feeRate) }
        ?: preparePayment(request.recipient, request.amountSats, request.feeRate)
    return RoundtablePreparationReceipt(id, RoundtableCommandStatus.COMPLETED, motion)
}
