package org.roundtable.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableMotion
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.rtIn

/**
 * Laid over a dead mark: a 1 dp `dead 45%` hairline across the vertical middle and the
 * `ABANDONED` stamp ([stampStyle], `dead` on a `bg` plate, [platePadding] either side) centred on
 * it. Enters with `rtIn .42s steps(6)`.
 *
 * Phone: mono 700 10 / padding 0 11. The design's desktop stamp is `600 11px mono .2em` with
 * `padding: 0 14px` (0 16 on the forming column) — the wide mark configs carry those two values.
 */
@Composable
fun AbandonedOverlay(
    modifier: Modifier = Modifier,
    label: String = "ABANDONED",
    stampStyle: TextStyle = RoundtableType.abandoned,
    platePadding: Dp = 11.dp,
    testTag: String? = null,
) {
    val colors = roundtableColors
    val rule = colors.dead(45)
    Box(
        modifier = modifier
            .fillMaxSize()
            .optionalTestTag(testTag)
            .rtIn(
                steps = RoundtableMotion.ABANDONED_IN_STEPS,
                durationMillis = RoundtableMotion.ABANDONED_IN_DURATION_MS,
            )
            .drawBehind {
                val y = size.height / 2f
                drawLine(rule, Offset(0f, y), Offset(size.width, y), 1.dp.toPx())
            },
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label.uppercase(),
            style = stampStyle,
            color = colors.dead,
            modifier = Modifier
                .background(colors.bg)
                .padding(horizontal = platePadding),
        )
    }
}
