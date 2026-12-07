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

fun musig2StatusLabel(state: String): String = when (state) {
    "needs_approval" -> "Review and approve payment"
    "preparing" -> "Preparing signing data"
    "waiting_for_nonces" -> "Waiting for everyone's signing data"
    "waiting_for_signatures" -> "Collecting signature contributions"
    "complete" -> "Payment fully signed"
    "needs_chain_refresh" -> "Checking payment inputs"
    "needs_unlock" -> "This device’s signing data is unavailable"
    "paused" -> "Sending paused"
    "closed" -> "Proposal closed"
    "resource_unavailable" -> "Local signing data needs attention"
    "completion_unavailable" -> "Signed payment needs recovery"
    "local_fault" -> "This device could not work on this payment"
    else -> "Checking signing progress"
}

internal fun musig2ProgressCopy(motion: RoundtableMotionSummary, approvalSaved: Boolean = false): PaymentProgressCopy {
    val m = requireNotNull(motion.status.musig2)
    val approved = m.approved || approvalSaved
    paymentProgressOverride(motion, approved)?.let { return it }
    return PaymentProgressCopy(approvedSigningLabel(musig2StatusLabel(m.state), m.state, approved), when (m.state) {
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
internal fun Musig2Progress(detail: RoundtableMotionDetail, approvalSaved: Boolean = false) {
    val motion = detail.summary
    val m = motion.status.musig2 ?: return
    val progress = musig2ProgressCopy(motion, approvalSaved)
    if (m.state == "needs_approval" && !m.approved && !approvalSaved && progress.explanation == null) return
    Column(Modifier.fillMaxWidth().padding(vertical = 16.dp).testTag("musig2_progress"), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(progress.label, style = RoundtableType.bodySub13, color = roundtableColors.ink,
            modifier = Modifier.testTag("review_status"))
        progress.explanation?.let { Text(it, style = RoundtableType.footnote12, color = roundtableColors.textInk(65)) }
    }
}
