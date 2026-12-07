/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

val LocalOpeningPausedIllustration = staticCompositionLocalOf<ImageBitmap?> { null }

@Composable
internal fun SetupOutcome(
    tableName: String,
    status: String,
    message: String,
    actionLabel: String,
    onAction: (() -> Unit)?,
    terminal: Boolean = false,
    actionWidth: Dp = 212.dp,
    onBack: (() -> Unit)? = null,
    illustration: ImageBitmap? = null,
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val colors = roundtableColors
    val window = LocalWindowInfo.current.containerSize
    val density = LocalDensity.current
    val windowHeight = with(density) { window.height.toDp() }
    val minHeight = if (wide) (windowHeight * .78f).coerceAtMost(720.dp) else 0.dp
    BoxWithConstraints(
        Modifier.fillMaxWidth().heightIn(min = minHeight)
            .padding(horizontal = if (wide) 32.dp else 0.dp, vertical = if (wide) 34.dp else 44.dp),
        contentAlignment = if (wide) Alignment.Center else Alignment.TopCenter,
    ) {
        val alongside = illustration != null && wide && maxWidth >= 748.dp * density.fontScale
        val catWidth = if (alongside) (maxWidth * .31f).coerceIn(255.dp, 392.dp)
            else (maxWidth * .70f).coerceAtMost(248.dp)
        val catHeight = (catWidth * .77f).coerceAtMost(windowHeight * .34f)
        val content: @Composable (Modifier) -> Unit = { modifier ->
            Column(modifier) {
                if (terminal) Kicker(status, tone = KickerTone.DEAD, size = 11)
                else Text(status.uppercase(), style = RoundtableType.kicker10.copy(fontSize = 11.sp, letterSpacing = .14.em),
                    color = colors.textInk(68))
                Spacer(Modifier.height(12.dp))
                Text(tableName,
                    style = RoundtableType.displayTitle(if (wide) RoundtableType.title38 else RoundtableType.title30),
                    color = colors.ink, modifier = Modifier.semantics { heading() })
                Spacer(Modifier.height(12.dp))
                Text(message, style = if (wide) RoundtableType.body16 else RoundtableType.bodySub14,
                    color = colors.textInk(75), modifier = Modifier.testTag(if (terminal) "formation_failure_reason" else "opening_paused_reason"))
                if (onAction != null) {
                    Spacer(Modifier.height(24.dp))
                    PrimaryPill(label = actionLabel, onClick = onAction, height = if (wide) 48 else 50,
                        modifier = if (wide) Modifier.widthIn(max = actionWidth * density.fontScale.coerceAtLeast(1f)) else Modifier.fillMaxWidth(),
                        testTag = if (terminal) "formation_failure_done" else "saved_table_retry")
                }
                if (onBack != null) {
                    Spacer(Modifier.height(12.dp))
                    BackLink(label = "‹ Back to tables", onClick = onBack, testTag = "opening_back_to_tables",
                        modifier = if (wide) Modifier else Modifier.align(Alignment.CenterHorizontally))
                }
            }
        }
        if (alongside && illustration != null) {
            Row(Modifier.widthIn(max = 538.dp + catWidth).fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(38.dp)) {
                content(Modifier.weight(1f))
                Image(illustration, contentDescription = null, contentScale = ContentScale.Fit,
                    modifier = Modifier.width(catWidth).height(catHeight).testTag("opening_paused_cat"))
            }
        } else Column(Modifier.widthIn(max = 500.dp).fillMaxWidth()) {
            content(Modifier.fillMaxWidth())
            if (illustration != null) {
                Spacer(Modifier.height(26.dp))
                Image(illustration, contentDescription = null, contentScale = ContentScale.Fit,
                    modifier = Modifier.align(Alignment.CenterHorizontally)
                        .width(catWidth).height(catHeight).testTag("opening_paused_cat"))
            }
        }
    }
}
