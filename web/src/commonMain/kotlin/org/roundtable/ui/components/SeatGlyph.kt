package org.roundtable.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.roundtableColors
import kotlin.math.cos
import kotlin.math.sin

/**
 * `seatGlyph(n, signers, 14)`: a 14 dp box with [n] 3.2 dp dots on a 5.4 dp radius, first seat at
 * 12 o'clock, clockwise; accent when the 1-based index is in [lit], else ink 16%.
 */
@Composable
fun SeatGlyphCircular(
    n: Int,
    lit: Set<Int>,
    modifier: Modifier = Modifier,
    size: Int = 14,
) {
    val colors = roundtableColors
    val on = colors.accent
    val off = colors.ink(16)
    Canvas(modifier = modifier.size(size.dp)) {
        val c = this.size.width / 2f
        val r = c - 1.6.dp.toPx()
        val dot = 3.2.dp.toPx() / 2f
        for (i in 0 until n) {
            val a = -kotlin.math.PI / 2 + i * 2 * kotlin.math.PI / n
            val x = c + (cos(a) * r).toFloat()
            val y = c + (sin(a) * r).toFloat()
            drawCircle(color = if ((i + 1) in lit) on else off, radius = dot, center = Offset(x, y))
        }
    }
}

/** The Tables-row variant: [n] 6 dp dots in a row, 4 dp gap, the first [litCount] accent. */
@Composable
fun SeatGlyphLinear(
    n: Int,
    litCount: Int,
    modifier: Modifier = Modifier,
) {
    val colors = roundtableColors
    Row(modifier = modifier, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        for (i in 0 until n) {
            StatusDot(color = if (i < litCount) colors.accent else colors.ink(16), size = 6)
        }
    }
}
