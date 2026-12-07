package org.roundtable.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableMotion
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.rtIn

/**
 * The design's one warning surface (HTML 855 and 864 on the phone, 2653 and 2662 on the wide frame,
 * and the device panel's error block at 1754): a 14 dp-radius block on `alarmBg` behind a 1 dp
 * `alarmRule` border, holding the text at full ink with an optional leading glyph 12 dp to its left.
 * It is an *inset* — the design never tints a whole card or sheet in the alarm colour, it drops this
 * block inside a neutral one.
 *
 * [block] is the standalone form (`padding 14`, HTML 1754, the design's only phone site; the wide
 * frame's is 3453 at `padding 16`); the default is the banner form (`padding 12 14`, HTML 855/864).
 * [animateIn] is the device panel's `rtIn .28s steps(4,end)`.
 *
 * The box owns the gap between its lines, because the two forms set different ones and the design
 * puts the margin on the child rather than on the column: the block's second line is
 * `margin-top:7px` (HTML 1756) and the banner's action is `margin-top:8px` (HTML 859, 868). Nothing
 * inside may add a top margin of its own — that is how a banner text + [AlarmAction] pair briefly
 * shipped at 7 + 8 = 15 dp.
 */
@Composable
fun AlarmBox(
    modifier: Modifier = Modifier,
    block: Boolean = false,
    animateIn: Boolean = false,
    animateInMillis: Int = RoundtableMotion.IN_DURATION_MS,
    icon: (@Composable () -> Unit)? = null,
    testTag: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = roundtableColors
    val shape = RoundedCornerShape(14.dp)
    val padding = if (block) PaddingValues(14.dp) else PaddingValues(horizontal = 14.dp, vertical = 12.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .then(if (animateIn) Modifier.rtIn(durationMillis = animateInMillis) else Modifier)
            .clip(shape)
            .background(colors.alarmBg)
            .border(1.dp, colors.alarmRule, shape)
            .optionalTestTag(testTag)
            .padding(padding),
        verticalAlignment = Alignment.Top,
    ) {
        if (icon != null) {
            // The design nudges the glyph 1–2 px down so it sits on the first line's x-height.
            Box(Modifier.padding(top = 2.dp)) { icon() }
            Spacer(Modifier.width(12.dp))
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(if (block) 7.dp else 8.dp),
            content = content,
        )
    }
}

/**
 * An [AlarmBox] line: `400 12px/1.5` at full ink (HTML 858, 867). [muted] is the supporting line
 * under a title, at ink 55% (HTML 1756).
 */
@Composable
fun AlarmText(text: String, modifier: Modifier = Modifier, muted: Boolean = false, testTag: String? = null) {
    val colors = roundtableColors
    Text(
        text = text,
        style = RoundtableType.footnote12,
        color = if (muted) colors.ink(55) else colors.ink,
        modifier = modifier.optionalTestTag(testTag),
    )
}

/** An [AlarmBox] title: `600 14px/1.35` in the alarm colour (HTML 1755). */
@Composable
fun AlarmTitle(text: String, modifier: Modifier = Modifier, testTag: String? = null) {
    Text(
        text = text,
        style = RoundtableType.rowName14,
        color = roundtableColors.alarm,
        modifier = modifier.optionalTestTag(testTag),
    )
}

/**
 * An [AlarmBox] inline action: `600 12px/1` in the alarm colour (HTML 859 "Review", 868 "Check
 * again"). Presses to 60% like the design's other bare-text targets, and dims to the 70% the design
 * declares under a pointer — `style-hover="opacity:.7"` on all four of its sites (859 and 868 on the
 * phone, 2657 and 2666 on the wide frame).
 *
 * One [interactionAlpha] rather than a [pressAlpha] chained to a [hoverAlpha]: on a desktop a
 * pressed control is also hovered, and two graphics layers would multiply to `.42`.
 *
 * The 8 dp the design puts above it is the banner [AlarmBox]'s own line gap, not this composable's
 * padding; adding it here too would stack two margins.
 */
@Composable
fun AlarmAction(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    Box(modifier = modifier) {
        Text(
            text = label,
            style = RoundtableType.pill12,
            color = if (enabled) colors.alarm else colors.ink(32),
            modifier = Modifier
                .interactionAlpha(
                    interaction,
                    pressedAlpha = BARE_TEXT_ACTION_PRESS_ALPHA,
                    hoveredAlpha = BARE_TEXT_ACTION_HOVER_ALPHA,
                )
                .rtClickable(
                    onClick = onClick,
                    enabled = enabled,
                    interactionSource = interaction,
                    testTag = testTag,
                ),
        )
    }
}

/**
 * The design's filled inline note (HTML 1243 and 1743 on the phone, 3042 and 3442 on the wide
 * frame): a `surf2` block with no border, at radius 12. [dot] adds the 6 dp accent dot with an
 * 8 dp gap that HTML 1243 leads with (the dot itself is 1244).
 * [gap] is the space between stacked lines; the design's notes are single-line, so it defaults to
 * none and a caller stacking lines passes the gap its own design block sets.
 */
@Composable
fun NoteBox(
    modifier: Modifier = Modifier,
    radius: Dp = 12.dp,
    padding: PaddingValues = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
    dot: Boolean = false,
    gap: Dp = 0.dp,
    testTag: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = roundtableColors
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(radius))
            .background(colors.surf2)
            .optionalTestTag(testTag)
            .padding(padding),
        verticalAlignment = if (dot) Alignment.CenterVertically else Alignment.Top,
    ) {
        if (dot) {
            StatusDot(color = colors.accent, size = 6)
            Spacer(Modifier.width(8.dp))
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(gap), content = content)
    }
}

/**
 * The count plate on the wallet's table switcher (HTML 835): a `min-width 18 / height 18` accent
 * pill carrying `600 10px/1` mono in `bg`, padded `0 5`.
 *
 * It shows whatever count the caller hands it. The design binds a workspace-wide `needsTotal`; the
 * app has only a per-table attention count, so a caller must pass that and not invent an aggregate.
 */
@Composable
fun CountBadge(count: Int, modifier: Modifier = Modifier, testTag: String? = null) {
    val colors = roundtableColors
    Box(
        modifier = modifier
            .clip(CircleShape)
            .background(colors.accent)
            .optionalTestTag(testTag)
            // `min-width:18px;height:18px;padding:0 5px;box-sizing:border-box`: the plate grows
            // past 18 dp only when the number needs it.
            .height(18.dp)
            .defaultMinSize(minWidth = 18.dp)
            .padding(horizontal = 5.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text = count.toString(), style = RoundtableType.badgeCount10, color = colors.bg)
    }
}

/**
 * The design's quorum meter (HTML 976 the pending card and 894 the check card we do not build, plus
 * 2779 and 2694 on the wide frame — all four of its `height:3px` meters; it has none on the
 * in-flight rows and no MuSig stage at all): [total] equal segments, 3 dp tall at
 * radius 3, the first [filled] of them in the accent and the rest at ink 16%, with a 6 dp gap.
 *
 * Presentation only: both numbers come from counts the snapshot already carries. It says nothing a
 * caller did not already know — it draws a fraction, it does not decide one.
 */
@Composable
fun SegmentBar(
    filled: Int,
    total: Int,
    modifier: Modifier = Modifier,
    gap: Dp = 6.dp,
    thickness: Dp = 3.dp,
    testTag: String? = null,
) {
    if (total <= 0) return
    val colors = roundtableColors
    Row(
        modifier = modifier.fillMaxWidth().optionalTestTag(testTag),
        horizontalArrangement = Arrangement.spacedBy(gap),
    ) {
        repeat(total) { index ->
            Box(
                Modifier
                    .weight(1f)
                    .height(thickness)
                    .clip(RoundedCornerShape(thickness))
                    .background(if (index < filled) colors.accent else colors.ink(16)),
            )
        }
    }
}
