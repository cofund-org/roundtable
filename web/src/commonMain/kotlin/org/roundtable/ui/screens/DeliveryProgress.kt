/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableDeliveryPhase
import org.roundtable.RoundtableDeliveryProgress
import org.roundtable.RoundtableLocalReceiptStatus
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * Delivery evidence for a CANCELLATION notice, and only that: the block is tagged
 * `cancellation_delivery_phase` with `stateDescription = phase.name.lowercase()`, and its first
 * line is the count sentence tagged `cancellation_participant_count`, "Cancellation received by
 * X of Y participants". Every string is the one the current app renders (tests pin the count
 * sentence).
 *
 * The formed wallet's own setup-delivery block (`formation_delivery_phase` /
 * `formation_delivery_count`) is NOT this composable: it has its own layout (the linear seat
 * glyph beside the count) and lives with the rest of the Members tab in `MembersTab.kt`. This
 * file used to carry a second, unreachable copy of it behind a `cancellation = false` branch —
 * two sources for one pinned string, only one of them rendered.
 */
@Composable
fun DeliveryProgress(
    progress: RoundtableDeliveryProgress,
    modifier: Modifier = Modifier,
) {
    val colors = roundtableColors
    val count = "Cancellation received by ${progress.received} of ${progress.total} participants"
    val message = when {
        progress.complete && progress.phase == RoundtableDeliveryPhase.STOPPED ->
            "All participants received the cancellation. Updates for this table have stopped."
        progress.complete && progress.phase == RoundtableDeliveryPhase.FINALIZING ->
            "All participants received the cancellation. Finishing delivery."
        progress.localReceipts.any { it.status == RoundtableLocalReceiptStatus.AUTHORITY_UNAVAILABLE } ->
            "Cancellation saved. This installation cannot send its acknowledgment for this older invitation."
        else -> "Apps acknowledge the cancellation automatically when participants open the table or invitation."
    }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .testTag("cancellation_delivery_phase")
            .semantics { stateDescription = progress.phase.name.lowercase() },
    ) {
        Text(
            text = count,
            style = RoundtableType.rowName14,
            color = colors.ink,
            modifier = Modifier.testTag("cancellation_participant_count"),
        )
        Spacer(Modifier.height(6.dp))
        Text(text = message, style = RoundtableType.footnote12, color = colors.ink(45))
    }
}
