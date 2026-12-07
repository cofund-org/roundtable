/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import org.roundtable.RoundtableMotionPhase
import org.roundtable.RoundtableMotionSummary
import org.roundtable.RoundtableCommandStatus
import org.roundtable.RoundtableProposalOperation

internal data class PaymentProgressCopy(val label: String, val explanation: String? = null)

internal fun approvalSavedForReview(id: String, operation: RoundtableProposalOperation): Boolean =
    operation.receipt?.motionId == id || operation.commandReceipt?.let {
        it.status == RoundtableCommandStatus.COMPLETED && it.motionId == id && it.approval?.motionId == id
    } == true

internal fun RoundtableProposalOperation.unsavedDecisionMessage(id: String): String? {
    val receipt = commandReceipt ?: return null
    if (receipt.motionId != id) return null
    return when (receipt.status) {
        RoundtableCommandStatus.NOT_INVOKED, RoundtableCommandStatus.APPROVAL_NOT_SAVED,
        RoundtableCommandStatus.DECLINE_NOT_SAVED -> error
        else -> null
    }
}

internal fun approvedSigningLabel(label: String, state: String, approved: Boolean): String = when {
    !approved -> label
    state == "needs_approval" -> "Approved · Updating payment"
    state in setOf("preparing", "waiting_for_nonces", "waiting_for_signatures", "needs_chain_refresh") -> "Approved · $label"
    else -> label
}

/** Bitcoin and closure observations take precedence over retained signing stages. */
internal fun paymentProgressOverride(motion: RoundtableMotionSummary, approved: Boolean = false): PaymentProgressCopy? =
    when (motion.status.phase) {
        RoundtableMotionPhase.CONFIRMED -> PaymentProgressCopy(motionStatusLabel(motion))
        RoundtableMotionPhase.BROADCAST -> PaymentProgressCopy(motionStatusLabel(motion))
        RoundtableMotionPhase.CANNOT_COMPLETE -> PaymentProgressCopy(motionStatusLabel(motion),
            if (motion.status.failure == org.roundtable.RoundtableMotionFailure.INPUT_ALREADY_SPENT) null
            else "Previously shared signatures remain valid Bitcoin signatures.")
        RoundtableMotionPhase.DECLINED_HERE -> PaymentProgressCopy("You declined this proposal")
        RoundtableMotionPhase.STOPPED_HERE -> PaymentProgressCopy("Stopped on this device",
            "Other members may still finish this payment.")
        RoundtableMotionPhase.UNKNOWN -> PaymentProgressCopy(
            if (approved) "Approved · Waiting for chain information" else "Waiting for chain information")
        else -> null
    }
