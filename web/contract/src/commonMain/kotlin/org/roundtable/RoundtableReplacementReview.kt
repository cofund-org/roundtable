/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.Serializable

/** Local association observed when this wallet prepared the edited transaction. */
@Serializable data class RoundtableReplacementReview(val original: String, val edited: String)

val RoundtableWalletUiState.activeSendDraft: RoundtableSendDraft
    get() = replacementDraft ?: sendDraft

/**
 * The form as a person edited it. The page applies an edit to what it shows and the host applies
 * it to what it holds, both through here, so what is tidied out of pasted text ([tidied]) is
 * tidied the same way in both and a field never shows other text than the wallet will use.
 */
fun RoundtableWalletUiState.editActiveSendDraft(edited: RoundtableSendDraft): RoundtableWalletUiState {
    val next = edited.tidied()
    return when {
        replacementDraft == null -> copy(sendDraft = next, recoveredPreparationId = null, sendError = null)
        replacementDraft.recoveryParent == next.recoveryParent -> copy(replacementDraft = next, recoveredPreparationId = null, sendError = null)
        else -> this
    }
}

fun RoundtableWalletUiState.consumeSendDraft(edited: String): RoundtableWalletUiState {
    val original = activeSendDraft.recoveryParent
    return copy(
        sendDraft = if (replacementDraft == null) RoundtableSendDraft() else sendDraft,
        replacementDraft = null,
        lastReplacementReview = if (original != null && original != edited)
            RoundtableReplacementReview(original, edited) else lastReplacementReview,
    )
}

fun RoundtableMotionDetail.replacementAction(wallet: RoundtableSnapshot.Wallet): RoundtableAction.ReviewReplacement? {
    val tally = summary.status.tally ?: return null
    when (summary.status.phase) {
        RoundtableMotionPhase.REVIEW_REQUIRED, RoundtableMotionPhase.APPROVED,
        RoundtableMotionPhase.SIGNING, RoundtableMotionPhase.WAITING_FOR_OTHERS -> Unit
        else -> return null
    }
    val fingerprint = authorityFingerprint?.takeIf { it.isNotBlank() } ?: return null
    if (wallet.walletType != RoundtableWalletType.MUSIG2 || wallet.storagePending || !visible || reviewChanged ||
        !summary.paymentDetailsAvailable || summary.recipientAddress.isBlank() || summary.amountSats <= 0 ||
        !tally.canReviewReplacement || tally.canApprove || tally.projectionPending || tally.completionKnown ||
        tally.work != RoundtableTallyWorkState.BLOCKED || tally.sessions.isEmpty() ||
        tally.sessions.any { it.state != RoundtableTallyWorkState.BLOCKED } ||
        tally.repair.state in setOf(RoundtableTallyRepairState.QUEUED, RoundtableTallyRepairState.READING)) return null
    return RoundtableAction.ReviewReplacement(wallet.identity.walletId, summary.id, fingerprint, tally.revision)
}

fun RoundtableWalletUiState.openReplacement(
    wallet: RoundtableSnapshot.Wallet, action: RoundtableAction.ReviewReplacement,
): RoundtableWalletUiState? {
    val detail = wallet.selectedMotion ?: return null
    val operation = proposalOperations[action.original]
    if (walletId != action.walletId || page != RoundtableWalletPage.REVIEW || reviewId != action.original || reviewLoading ||
        preparingPayment || preparationRecoveryPending || preparationRecoveryUnavailable || preparationUncertain ||
        commandRecoveryPending || commandRecoveryUnavailable || operation?.pending == true ||
        operation?.completionUncertain == true || detail.replacementAction(wallet) != action) return null
    return copy(
        page = RoundtableWalletPage.SEND, reviewId = null, reviewPreview = null, sendError = null, activityId = null,
        replacementDraft = RoundtableSendDraft(detail.summary.recipientAddress, detail.summary.amountSats.toString(), recoveryParent = action.original),
    )
}
