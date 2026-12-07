/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.theme.LocalRoundtableColors
import org.roundtable.ui.theme.RoundtableLightColors
import org.roundtable.ui.theme.RoundtableType

@Composable
internal fun SigningWarningBanner(
    status: SigningProposalStatus,
    inset: Dp,
    repairOutcome: String? = null,
    reviewReplacement: (() -> Unit)? = null,
    actionEnabled: Boolean = true,
) {
    val fill = if (status.warning == SigningWarningTone.BLOCKED) Color(0xFFFF9B8E) else Color(0xFFFFCA5C)
    val ink = Color(0xFF24190F)
    val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
    Row(
        Modifier.fillMaxWidth().padding(start = inset, top = inset, end = inset)
            .clip(RoundedCornerShape(12.dp)).background(fill)
            .testTag("proposal_signing_warning")
            .semantics { liveRegion = LiveRegionMode.Polite }
            .padding(horizontal = 14.dp, vertical = 13.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Canvas(Modifier.padding(top = 1.dp).size(20.dp)) {
            val w = size.width
            val h = size.height
            val border = Path().apply {
                moveTo(w * .5f, h * .12f)
                lineTo(w * .93f, h * .88f)
                lineTo(w * .07f, h * .88f)
                close()
            }
            drawPath(border, ink, style = Stroke(width = 1.65.dp.toPx(), join = StrokeJoin.Round))
            drawLine(ink, Offset(w * .5f, h * .38f), Offset(w * .5f, h * .57f), 1.65.dp.toPx(), cap = StrokeCap.Round)
            drawCircle(ink, radius = .95.dp.toPx(), center = Offset(w * .5f, h * .72f))
        }
        BoxWithConstraints(Modifier.weight(1f)) {
            val message: @Composable () -> Unit = {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(status.label, style = RoundtableType.displayTitle(RoundtableType.rowName17), color = ink)
                    status.message?.let { Text(it, style = RoundtableType.body14, color = ink) }
                    repairOutcome?.let { Text(it, style = RoundtableType.body14, color = ink) }
                }
            }
            val review: @Composable () -> Unit = {
                if (reviewReplacement != null) {
                    CompositionLocalProvider(LocalRoundtableColors provides RoundtableLightColors.copy(bg = fill, ink = ink)) {
                        PrimaryPill("Review replacement", reviewReplacement, height = 44, enabled = actionEnabled,
                            labelStyle = RoundtableType.pill13, horizontalPadding = 16.dp,
                            testTag = "tally_review_replacement")
                    }
                }
            }
            if (reviewReplacement != null && maxWidth >= 550.dp * fontScale) {
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.weight(1f)) { message() }
                    review()
                }
            } else Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                message()
                review()
            }
        }
    }
}
