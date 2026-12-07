package org.roundtable.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * Screen title (Inter 700, tight tracking) with the design's optional lines under it: an accent
 * mono line (`2-of-3`, 10 dp below) and a body sub line (ink 55%, 10 dp below; bodySub13 by
 * default, [bodySubStyle] = bodySub14 on invitation detail and joining). Callers place it 12 dp
 * under a [Kicker]. [size] is 28, 30, 32 or 34; [style] overrides the size-derived style (e.g.
 * `title30Tight` for the Payments title).
 */
@Composable
fun ScreenTitle(
    text: String,
    modifier: Modifier = Modifier,
    size: Int = 28,
    heading: Boolean = false,
    accentLine: String? = null,
    accentColor: Color? = null,
    bodySub: String? = null,
    bodySubStyle: TextStyle = RoundtableType.bodySub13,
    style: TextStyle? = null,
    testTag: String? = null,
    bodySubTestTag: String? = null,
) {
    val titleStyle: TextStyle = style ?: when (size) {
        30 -> RoundtableType.title30
        32 -> RoundtableType.title32
        34 -> RoundtableType.title34
        else -> RoundtableType.title28
    }
    val colors = roundtableColors
    Column(modifier = modifier.optionalTestTag(testTag)) {
        Text(
            text = text,
            style = titleStyle,
            color = colors.ink,
            modifier = if (heading) Modifier.semantics { heading() } else Modifier,
        )
        if (accentLine != null) {
            Spacer(Modifier.height(10.dp))
            Text(text = accentLine, style = RoundtableType.monoAccent13, color = accentColor ?: colors.accent)
        }
        if (bodySub != null) {
            Spacer(Modifier.height(10.dp))
            Text(
                text = bodySub,
                style = bodySubStyle,
                color = colors.ink(55),
                modifier = Modifier.optionalTestTag(bodySubTestTag),
            )
        }
    }
}
