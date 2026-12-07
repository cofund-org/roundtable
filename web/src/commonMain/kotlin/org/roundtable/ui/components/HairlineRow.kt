package org.roundtable.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** 1 dp rule along the top, bottom, start, or end edge. */
fun Modifier.hairline(
    color: Color,
    top: Boolean = true,
    bottom: Boolean = false,
    start: Boolean = false,
    end: Boolean = false,
): Modifier = drawBehind {
    val stroke = 1.dp.toPx()
    if (top) drawLine(color, Offset(0f, stroke / 2f), Offset(size.width, stroke / 2f), stroke)
    if (bottom) {
        drawLine(color, Offset(0f, size.height - stroke / 2f), Offset(size.width, size.height - stroke / 2f), stroke)
    }
    if (start) {
        val x = if (layoutDirection == LayoutDirection.Ltr) stroke / 2f else size.width - stroke / 2f
        drawLine(color, Offset(x, 0f), Offset(x, size.height), stroke)
    }
    if (end) {
        val x = if (layoutDirection == LayoutDirection.Ltr) size.width - stroke / 2f else stroke / 2f
        drawLine(color, Offset(x, 0f), Offset(x, size.height), stroke)
    }
}

/** The hairline colour: ink 7% on the ground, ink 6% inside a `surf` card. */
@Composable
fun hairlineColor(inCard: Boolean = false): Color =
    if (inCard) roundtableColors.ink(6) else roundtableColors.ink(7)

/**
 * A list row separated from its neighbour by a 1 dp rule: on the top edge on the ground (ink 7%),
 * on the bottom edge inside a `surf` LIST card (ink 6%, the design rules `border-bottom` there so
 * no rule sits under the card's 4 dp top padding). Vertical padding per list: 14 (members),
 * 15 (seats / invites / activity), 16 (steps), 17 (table cards).
 */
@Composable
fun HairlineRow(
    modifier: Modifier = Modifier,
    verticalPadding: Int = 15,
    inCard: Boolean = false,
    minHeight: Int? = null,
    topRule: Boolean = !inCard,
    bottomRule: Boolean = inCard,
    verticalAlignment: Alignment.Vertical = Alignment.CenterVertically,
    horizontalArrangement: Arrangement.Horizontal = Arrangement.Start,
    testTag: String? = null,
    content: @Composable RowScope.() -> Unit,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .optionalTestTag(testTag)
            .hairline(hairlineColor(inCard), top = topRule, bottom = bottomRule)
            .then(if (minHeight != null) Modifier.heightIn(min = minHeight.dp) else Modifier)
            .padding(vertical = verticalPadding.dp),
        verticalAlignment = verticalAlignment,
        horizontalArrangement = horizontalArrangement,
        content = content,
    )
}

/**
 * Key / value row: [keyStyle] (key14; key15 on the wide frames) in ink 45% (ink 60% inside cards),
 * mono value right-aligned. [minHeight] 46 / 48 / 52. [stacked] puts a sentence-length value under
 * the key, wrapping. An optional [footnote] (footnote12 ink 32%) sits under the row. The rule is
 * on the top edge on the ground and on the bottom edge inside a LIST card (see [HairlineRow]).
 *
 * [baseline] sits the key and the value on a shared baseline instead of centring each in the row.
 * The design does that on the ground rows — HTML 664 (min-height 42) and 1235 (48) — and centres
 * inside a card: the Review card's rows (1183) and the settings rows (1375) are both
 * `align-items:center` at min-height 52. The default stays centred because that is what every
 * current caller renders; switching the two ground shapes is the screens lane's call.
 */
@Composable
fun FactRow(
    key: String,
    value: String,
    modifier: Modifier = Modifier,
    minHeight: Int = 46,
    inCard: Boolean = false,
    stacked: Boolean = false,
    baseline: Boolean = false,
    valueStyle: TextStyle = RoundtableType.monoValue13,
    valueColor: Color? = null,
    keyStyle: TextStyle = RoundtableType.key14,
    footnote: String? = null,
    testTag: String? = null,
    valueTestTag: String? = null,
) {
    FactRow(
        key = key,
        modifier = modifier,
        minHeight = minHeight,
        inCard = inCard,
        stacked = stacked,
        baseline = baseline,
        keyStyle = keyStyle,
        footnote = footnote,
        testTag = testTag,
    ) {
        Text(
            text = value,
            style = valueStyle,
            color = valueColor ?: roundtableColors.ink,
            textAlign = if (stacked) TextAlign.Start else TextAlign.End,
            modifier = Modifier.optionalTestTag(valueTestTag),
        )
    }
}

/** [FactRow] with a composable value slot (for tagged or styled values). */
@Composable
fun FactRow(
    key: String,
    modifier: Modifier = Modifier,
    minHeight: Int = 46,
    inCard: Boolean = false,
    stacked: Boolean = false,
    baseline: Boolean = false,
    keyStyle: TextStyle = RoundtableType.key14,
    footnote: String? = null,
    testTag: String? = null,
    value: @Composable () -> Unit,
) {
    val colors = roundtableColors
    val keyColor = colors.textInk(if (inCard) 60 else 45)
    Column(
        modifier = modifier
            .fillMaxWidth()
            .optionalTestTag(testTag)
            .hairline(hairlineColor(inCard), top = !inCard, bottom = inCard),
    ) {
        if (stacked) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = minHeight.dp)
                    .padding(vertical = 12.dp),
                verticalArrangement = Arrangement.Center,
            ) {
                Text(text = key, style = keyStyle, color = keyColor)
                Spacer(Modifier.height(6.dp))
                value()
            }
        } else {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = minHeight.dp)
                    .padding(vertical = 8.dp),
                verticalAlignment = if (baseline) Alignment.Top else Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = key,
                    style = keyStyle,
                    color = keyColor,
                    modifier = if (baseline) Modifier.alignByBaseline() else Modifier,
                )
                Spacer(Modifier.width(16.dp))
                // The slot is opaque, so baseline alignment needs a wrapper that republishes the
                // value's own first baseline to the row.
                if (baseline) Box(Modifier.alignByBaseline()) { value() } else value()
            }
        }
        if (footnote != null) {
            Text(
                text = footnote,
                style = RoundtableType.footnote12,
                color = colors.textInk(32),
                modifier = Modifier.padding(bottom = 12.dp),
            )
        }
    }
}
