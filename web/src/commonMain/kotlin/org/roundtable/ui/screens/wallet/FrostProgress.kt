/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

fun frostStatusLabel(f: RoundtableFrostStatus): String = when (f.state) {
    "needs_approval" -> "Review payment"
    "preparing" -> "Preparing signatures"
    "waiting_for_nonces" -> "Waiting for signing data"
    "completion_unavailable" -> "Signed payment needs recovery"
    "resource_unavailable" -> "Local signing data needs attention"
    "waiting_for_signatures" -> "Waiting for signatures"
    "complete" -> "Ready to broadcast"
    "needs_chain_refresh" -> "Checking wallet activity"
    "needs_unlock" -> "This device’s signing data is unavailable"
    "paused" -> "Delivery paused"
    "closed" -> "Proposal closed"
    "local_fault" -> "This device could not work on this payment"
    else -> "Checking signing progress"
}

internal fun frostProgressCopy(motion: RoundtableMotionSummary, approvalSaved: Boolean = false): PaymentProgressCopy {
    val f = requireNotNull(motion.status.frost)
    val approved = f.approved || approvalSaved
    paymentProgressOverride(motion, approved)?.let { return it }
    return PaymentProgressCopy(approvedSigningLabel(frostStatusLabel(f), f.state, approved), when (f.state) {
        "needs_unlock" -> "Signing will retry when this device’s protected storage is available."
        "resource_unavailable" -> "Keep this table’s files intact and retry. Do not clear app storage."
        "completion_unavailable" -> "Recover the saved payment from another member. No new signature is needed."
        "paused" -> "Earlier signatures remain valid."
        "closed" -> "Previously shared signatures remain valid Bitcoin signatures."
        "local_fault" -> "The app will retry this payment."
        else -> null
    })
}

@Composable
internal fun FrostProgress(detail: RoundtableMotionDetail, approvalSaved: Boolean = false) {
    val motion = detail.summary
    val f = motion.status.frost ?: return
    val progress = frostProgressCopy(motion, approvalSaved)
    if (f.state == "needs_approval" && !f.approved && !approvalSaved && progress.explanation == null) return
    Column(Modifier.fillMaxWidth().padding(vertical = 16.dp).testTag("frost_progress"), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(progress.label, style = RoundtableType.bodySub13, color = roundtableColors.ink,
            modifier = Modifier.testTag("review_status"))
        progress.explanation?.let { Text(it, style = RoundtableType.footnote12, color = roundtableColors.textInk(65)) }
    }
}
