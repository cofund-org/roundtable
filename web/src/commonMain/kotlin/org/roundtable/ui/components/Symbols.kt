/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.FirstBaseline
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.roundToInt
import kotlin.math.sin
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.frostAccent
import org.roundtable.ui.theme.roundtableColors

/*
 * The symbols no bundled font has, drawn.
 *
 * The browser draws text only from the bundled font files (Inter and JetBrains Mono). It has no
 * system fonts to fall back on, so a character those files lack comes out as an empty box, while
 * Android, desktop and iOS fill the same character from their own fonts, each differently. So every
 * symbol on a screen is either a character in the bundled font its style names (a mono row sets
 * the marks JetBrains Mono lacks in Inter, with `forSymbols`), or drawn here, the same everywhere.
 * DesktopGlyphCoverageTest checks the font of every text on the screens it renders, and scans the
 * shared source for characters neither font has.
 */

/**
 * FROST's label after its snowflake. U+2744 is in no bundled font, so the snowflake is drawn: six
 * arms with a V near each tip, in the label's colour, a little larger than its capitals, centred on
 * the label's first line when the label wraps. The words carry the meaning; the snowflake is not
 * read out. No design revision draws it; it is kept at the owner's request (DESIGN_DEVIATIONS.md X10).
 */
@Composable
fun FrostKicker(
    label: String,
    modifier: Modifier = Modifier,
    style: TextStyle = RoundtableType.kicker10,
    color: Color = roundtableColors.frostAccent,
) {
    val density = LocalDensity.current
    val em = with(density) { style.fontSize.toDp() }
    // Half the capital height of JetBrains Mono (0.72 em): the snowflake's centre sits there,
    // above the first line's baseline.
    val capitalMiddle = with(density) { (0.36f * style.fontSize.toPx()).roundToInt() }
    Row(modifier) {
        Canvas(Modifier.size(em * 0.95f).alignBy { it.measuredHeight / 2 + capitalMiddle }) {
            drawSnowflake(color, em.toPx())
        }
        Spacer(Modifier.width(em * 0.5f))
        Text(label, style = style, color = color, modifier = Modifier.alignBy(FirstBaseline))
    }
}

/**
 * Drawn on the pixel grid, so it stays a snowflake at 10 sp on a screen of one pixel per dp: the
 * stroke is whole pixels, and the figure's centre falls where the upright arm covers whole pixels.
 * Below 13 pixels across there is no room for the V branches, and the six arms alone are drawn.
 */
internal fun DrawScope.drawSnowflake(color: Color, emPx: Float) {
    val stroke = max(1f, floor(0.1f * emPx + 0.25f))
    var side = floor(size.minDimension)
    if ((side - stroke).roundToInt() % 2 != 0) side -= 1f
    val middle = Offset(side / 2f, side / 2f)
    val radius = side / 2f - stroke / 2f
    for (arm in 0 until 6) {
        val angle = (arm * 60f - 90f) * PI.toFloat() / 180f
        val direction = Offset(cos(angle), sin(angle))
        drawLine(color, middle, middle + direction * radius, stroke, StrokeCap.Round)
        if (side < 13f) continue
        val fork = middle + direction * (radius * 0.6f)
        for (turn in floatArrayOf(-1f, 1f)) {
            val branch = angle + turn * PI.toFloat() / 4f
            drawLine(color, fork, fork + Offset(cos(branch), sin(branch)) * (radius * 0.3f), stroke, StrokeCap.Round)
        }
    }
}

/**
 * The design's disclosure arrow: Inter's ▼ at 8 sp, ▲ while open, 7 dp after its label in a Row
 * centred on it. The 8 px ▼ after an accent link is HTML 1581 (with a 6 px gap) and design-9's
 * "About MuSig2" toggle (with the 7 px gap used here, and a turn rather than a second glyph when
 * open), which the wallet-type chooser no longer shows; the developer log's menus use it. A Text
 * of its own rather than a smaller span inside the label, so it sits on the label's
 * centre line without raising the line. The label beside it should take `weight(1f, fill = false)`
 * and one line, so a long label never pushes the arrow out of its row.
 */
@Composable
fun DisclosureCaret(open: Boolean, color: Color, modifier: Modifier = Modifier) {
    Text(if (open) "▲" else "▼", style = DisclosureCaretStyle, color = color, modifier = modifier)
}

private val DisclosureCaretStyle: TextStyle = RoundtableType.textPill13.copy(fontSize = 8.sp, lineHeight = 8.sp)

/**
 * The design's signature meter (`sigProgress`, HTML 4394: `▮▯  1 of 2`): a filled bar for each
 * signature collected and an outlined bar for each one still needed, one character cell of
 * [RoundtableType.sigProgress] apiece, then the design's two spaces. No bundled font has ▮ or ▯,
 * so the bars are drawn; the count after them is text, and is what a screen reader hears.
 */
@Composable
fun SignatureMeter(filled: Int, empty: Int, color: Color, modifier: Modifier = Modifier) {
    val em = with(LocalDensity.current) { RoundtableType.sigProgress.fontSize.toDp() }
    // JetBrains Mono's 0.6 em advance plus the style's 0.16 em tracking.
    val cell = em * 0.76f
    val bars = filled.coerceAtLeast(0) + empty.coerceAtLeast(0)
    Canvas(modifier.size(width = cell * (bars + 2), height = em)) {
        val unit = em.toPx()
        val bar = Size(0.28f * unit, 0.6f * unit)
        val stroke = 0.09f * unit
        val top = (size.height - bar.height) / 2f
        repeat(bars) { index ->
            val left = index * cell.toPx() + (0.6f * unit - bar.width) / 2f
            if (index < filled) {
                drawRect(color, Offset(left, top), bar)
            } else {
                drawRect(color, Offset(left + stroke / 2f, top + stroke / 2f),
                    Size(bar.width - stroke, bar.height - stroke), style = Stroke(stroke))
            }
        }
    }
}

/**
 * The wallet header's table-switcher chevron, the design's own 10×7 SVG (HTML 833):
 * `M1 1.5L5 5.5l4-4`, a 1.5 stroke with round caps and joins.
 */
@Composable
internal fun TableSwitcherChevron(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(10.dp, 7.dp)) {
        val unit = size.width / 10f
        val path = Path().apply {
            moveTo(1f * unit, 1.5f * unit)
            lineTo(5f * unit, 5.5f * unit)
            lineTo(9f * unit, 1.5f * unit)
        }
        drawPath(path, color, style = Stroke(width = 1.5f * unit, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}
