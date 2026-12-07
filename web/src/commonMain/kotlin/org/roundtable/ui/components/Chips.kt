package org.roundtable.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.unit.em
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** Equal-width segmented chips with an 8 dp gap. Children take `Modifier.weight(1f)` themselves. */
@Composable
fun ChipRow(
    modifier: Modifier = Modifier,
    gap: Dp = 8.dp,
    content: @Composable RowScope.() -> Unit,
) {
    Row(
        modifier = modifier.fillMaxWidth().selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(gap),
        content = content,
    )
}

/** Design-9 quorum cards: MuSig2 shows seat counts, with a purple sheen on the selected card. */
@Composable
fun QuorumChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
    musig: Boolean = false,
    wide: Boolean = false,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val radius = if (wide) 16.dp else 14.dp
    val shape = RoundedCornerShape(radius)
    val lit = selected && musig
    val foreground = when {
        lit -> Color.White
        selected -> colors.bg
        else -> colors.ink(60)
    }
    Column(
        modifier = modifier
            .pressScale(interaction, 0.97f)
            .then(if (lit) Modifier.musigSurface(radius, animated = enabled)
                else Modifier.clip(shape).background(if (selected) colors.ink else Color.Transparent))
            .border(1.dp, if (selected) Color.Transparent else colors.ink(16), shape)
            .rtSelectable(selected, onClick, enabled, interaction, testTag)
            .heightIn(min = if (wide) 64.dp else 52.dp)
            .padding(horizontal = if (musig) 3.dp else 6.dp, vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(label, style = RoundtableType.chipQuorum.copy(fontSize = if (wide) 19.sp else 16.sp,
            lineHeight = if (wide) 19.sp else 16.sp), color = foreground, textAlign = TextAlign.Center)
        if (lit) {
            Spacer(Modifier.height(5.dp))
            Text("all required", style = RoundtableType.chipQuorum.copy(fontSize = if (wide) 10.sp else 9.sp,
                lineHeight = if (wide) 10.sp else 9.sp, letterSpacing = .1.em, fontWeight = FontWeight.W600),
                color = Color.White.copy(alpha = .72f), textAlign = TextAlign.Center)
        }
    }
}

/**
 * Fee chip: h 62, r 14, pill13 label over a chipRate line (bg 55% selected / ink 38%);
 * selected ink/bg, unselected surf / ink 60%.
 */
@Composable
fun FeeChip(
    label: String,
    rate: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val shape = RoundedCornerShape(14.dp)
    Column(
        modifier = modifier
            .pressScale(interaction, 0.97f)
            .clip(shape)
            .background(if (selected) colors.ink else colors.surf)
            .rtSelectable(selected, onClick, enabled, interaction, testTag)
            .heightIn(min = 62.dp)
            .padding(horizontal = 6.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = label,
            style = RoundtableType.pill13,
            color = if (selected) colors.bg else colors.ink(60),
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(5.dp))
        Text(
            text = rate,
            style = RoundtableType.chipRate,
            color = if (selected) colors.bg(55) else colors.ink(38),
            textAlign = TextAlign.Center,
        )
    }
}

/**
 * The design's segmented control (HTML 1390 phone, 3199 wide): a `surf3` track at radius 10 padded
 * 3 dp all round, holding [SegmentedOption]s 3 dp apart. The track is the same at both frame sizes;
 * only the options grow, so the control is 32 dp tall on the phone and 34 dp on the wide frame.
 *
 * [ThemeChip] is the pill the September port used instead. Nothing calls it any more — the theme
 * row in `ui/screens/wallet/MembersTab.kt` is this pair — but it stays until its own lane removes it.
 */
@Composable
fun SegmentedRow(
    modifier: Modifier = Modifier,
    content: @Composable RowScope.() -> Unit,
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(roundtableColors.surf3)
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
        verticalAlignment = Alignment.CenterVertically,
        content = content,
    )
}

/**
 * One option inside a [SegmentedRow], at the design's two sizes: h 26, padding 0 11, Inter 600 11
 * on the phone (HTML 1392) and h 28, padding 0 13, Inter 600 12 on the wide frame (HTML 3201).
 * Radius 8, selected ink/bg and unselected transparent / ink 55%, at both sizes. The design gives
 * it no press scale.
 *
 * The wide label is [RoundtableType.pill12], which is already `600 12px/1 Inter` — the same style
 * the design uses here and for an alarm block's inline action. It is not re-declared locally.
 */
@Composable
fun SegmentedOption(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    wide: Boolean = false,
    testTag: String? = null,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(if (selected) colors.ink else Color.Transparent)
            .rtSelectable(selected, onClick, enabled, interaction, testTag)
            .heightIn(min = if (wide) 28.dp else 26.dp)
            .padding(horizontal = if (wide) 13.dp else 11.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            style = if (wide) RoundtableType.pill12 else RoundtableType.segLabel11,
            color = if (selected) colors.bg else colors.ink(55),
            maxLines = 1,
        )
    }
}

/**
 * Theme chip: h 38, padding 0 22, r 999, pill13; selected ink/bg, unselected transparent ink 55%,
 * no border, no press scale.
 *
 * Superseded by [SegmentedRow] + [SegmentedOption], which is what the design actually draws for a
 * segmented choice. Kept until the screens lane moves its one caller.
 */
@Composable
fun ThemeChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .clip(CircleShape)
            .background(if (selected) colors.ink else Color.Transparent)
            .rtSelectable(selected, onClick, enabled, interaction, testTag)
            .heightIn(min = 38.dp)
            .padding(horizontal = 22.dp, vertical = 6.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            style = RoundtableType.pill13,
            color = if (selected) colors.bg else colors.ink(55),
        )
    }
}
