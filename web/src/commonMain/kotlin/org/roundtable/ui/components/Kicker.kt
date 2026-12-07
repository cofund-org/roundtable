package org.roundtable.ui.components

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.TextUnit
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** Kicker colour: ink 32% / accent / good / dead. */
enum class KickerTone { MUTED, ACCENT, GOOD, DEAD }

@Composable
fun KickerTone.color(): Color = when (this) {
    KickerTone.MUTED -> roundtableColors.textInk(32)
    KickerTone.ACCENT -> roundtableColors.accent
    KickerTone.GOOD -> roundtableColors.good
    KickerTone.DEAD -> roundtableColors.dead
}

/**
 * The section label every screen opens with: 11 px (or 10 px) mono, tracked `.16em`, uppercase.
 * Pass [tracking] `.14em` for the pending-card variant.
 */
@Composable
fun Kicker(
    text: String,
    modifier: Modifier = Modifier,
    tone: KickerTone = KickerTone.MUTED,
    size: Int = 11,
    tracking: TextUnit = TextUnit.Unspecified,
    testTag: String? = null,
) {
    val base: TextStyle = if (size <= 10) RoundtableType.kicker10 else RoundtableType.kicker
    val style = if (tracking != TextUnit.Unspecified) base.copy(letterSpacing = tracking) else base
    Text(
        text = text.uppercase(),
        style = style,
        color = tone.color(),
        modifier = modifier.optionalTestTag(testTag),
    )
}
