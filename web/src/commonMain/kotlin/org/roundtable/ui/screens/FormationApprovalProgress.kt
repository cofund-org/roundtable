package org.roundtable.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableFormationProgress
import org.roundtable.ui.components.ReviewFactRow
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.rememberRtPulse

/** Segments count received approvals, not member identities or the wallet's spending threshold. */
@Composable
internal fun FormationApprovalProgress(progress: RoundtableFormationProgress, ink: Color, secondary: Color, accent: Color,
    showLocalStatus: Boolean = true, showCountCaption: Boolean = true) {
    val n = progress.participantCount
    val received = progress.approvals?.takeIf { n > 0 && it in 0..n }
    val pending = received?.let { n - it }
    val status = when (pending) {
        null -> "Checking for setup approvals."
        0 -> "All approvals received."
        1 -> "1 approval pending"
        else -> "$pending approvals pending"
    }
    Column(Modifier.fillMaxWidth().testTag("formation_approval_progress").semantics(mergeDescendants = true) {
        liveRegion = LiveRegionMode.Polite
        stateDescription = status
        progressBarRangeInfo = if (received == null) ProgressBarRangeInfo.Indeterminate
            else ProgressBarRangeInfo(received.toFloat(), 0f..n.toFloat(), (n - 1).coerceAtLeast(0))
    }) {
        ReviewFactRow("Setup approvals", received?.let { "$it of $n" } ?: "Not available",
            ink, secondary, "formation_approval_line", last = true)
        FormationProgressSegments(n, received, accent, Modifier.testTag("formation_approval_bars"))
        if (showCountCaption || received == null) Text(status, style = RoundtableType.bodySub13, color = accent,
            modifier = Modifier.testTag("formation_approval_status"))
        if (showLocalStatus && pending != null && pending > 0 && (progress.ownApprovalSaved || progress.canApprove)) {
            Spacer(Modifier.height(4.dp))
            Text(if (progress.ownApprovalSaved) "Your approval is saved." else "Your approval is still needed.",
                style = RoundtableType.footnote12, color = secondary)
        }
    }
}

@Composable
internal fun FormationCountMeter(label: String, count: Int?, total: Int, ink: Color, secondary: Color, accent: Color, tag: String,
    emptyCaption: String = "Checking", completeAccent: Color? = null) {
    val received = count?.takeIf { total > 0 && it in 0..total }
    Column(Modifier.fillMaxWidth().testTag(tag).semantics(mergeDescendants = true) {
        liveRegion = LiveRegionMode.Polite
        progressBarRangeInfo = if (received == null) ProgressBarRangeInfo.Indeterminate
            else ProgressBarRangeInfo(received.toFloat(), 0f..total.toFloat(), (total - 1).coerceAtLeast(0))
    }) {
        val caption = when {
            received == null -> emptyCaption
            received == total && completeAccent != null -> "$received of $total · Complete"
            else -> "$received of $total"
        }
        ReviewFactRow(label, caption, ink, secondary, "${tag}_count", last = true)
        FormationProgressSegments(total, received, accent, Modifier.testTag("${tag}_segments"), completeAccent)
    }
}

@Composable
private fun FormationProgressSegments(n: Int, received: Int?, accent: Color, modifier: Modifier = Modifier,
    completeAccent: Color? = null) {
    if (n <= 0) return
    val pulse = rememberRtPulse(active = received != null && received < n)
    Canvas(modifier.fillMaxWidth().height(16.dp)) {
        val gap = 8.dp.toPx()
        val width = ((size.width - gap * (n - 1)) / n).coerceAtLeast(0f)
        val height = 4.dp.toPx()
        val y = (size.height - height) / 2
        val radius = CornerRadius(height / 2)
        if (received == n && completeAccent != null) {
            drawRoundRect(completeAccent, Offset(0f, y), Size(size.width, height), radius)
            return@Canvas
        }
        repeat(n) { index ->
            val x = index * (width + gap)
            val topLeft = Offset(x, y)
            val barSize = Size(width, height)
            when {
                received == null -> drawRoundRect(accent.copy(alpha = .18f), topLeft, barSize, radius)
                index < received -> drawRoundRect(accent, topLeft, barSize, radius)
                else -> {
                    // An outlined, unfilled segment stays distinct even with Reduce Motion.
                    // Read animated state during drawing so the surrounding facts stay still.
                    val glow = pulse.value.alpha
                    for (spreadDp in listOf(3f, 1.5f)) {
                        val spread = spreadDp.dp.toPx()
                        drawRoundRect(accent.copy(alpha = glow * .075f),
                            Offset(x, y - spread), Size(width, height + spread * 2),
                            CornerRadius(height / 2 + spread))
                    }
                    drawRoundRect(accent.copy(alpha = .10f), topLeft, barSize, radius)
                    drawRoundRect(accent.copy(alpha = .35f + glow * .35f), topLeft, barSize, radius,
                        style = Stroke(1.dp.toPx()))
                }
            }
        }
    }
    Spacer(Modifier.height(6.dp))
}
