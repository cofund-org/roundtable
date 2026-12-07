package org.roundtable.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * Primary pill: filled ink, `bg` text, radius 999, full width, `heightIn(min = height)` so the
 * label may wrap at large font scales. 60 dp (pill16) by default; 58 keeps pill16; 56 (wallet
 * Send / Receive) uses pill15 with a 9 dp icon gap and presses to `.97` instead of `.985`; the
 * card pills are 50 (pill15, arrow padding 0 22, 18 sp `→`) and 46 (pill14).
 * Disabled: ink 10% on ink 35%. [trailingArrow] gives the `space-between` layout with the arrow.
 *
 * Those defaults are keyed on [height] because on the phone frames the height determines the
 * geometry. The wide frames break that correspondence (a 56 dp pill at 600 16, a 58 dp pill with
 * 32 dp side padding), so [labelStyle], [pressScale], [horizontalPadding] and [iconGap] override
 * any of them per call site rather than adding more height cases.
 */
@Composable
fun PrimaryPill(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
    trailingArrow: Boolean = false,
    height: Int = 60,
    icon: (@Composable () -> Unit)? = null,
    contentDescription: String? = null,
    labelStyle: TextStyle? = null,
    pressScale: Float? = null,
    horizontalPadding: Dp? = null,
    iconGap: Dp? = null,
) {
    val paint = primaryPillPaint(roundtableColors, enabled)
    FilledPill(
        label = label,
        onClick = onClick,
        modifier = modifier,
        enabled = enabled,
        testTag = testTag,
        trailingArrow = trailingArrow,
        height = height,
        icon = icon,
        contentDescription = contentDescription,
        background = paint.fill,
        border = null,
        foreground = paint.label,
        labelStyle = labelStyle,
        pressScaleOverride = pressScale,
        horizontalPadding = horizontalPadding,
        iconGap = iconGap,
    )
}

/**
 * Secondary (outline) pill: transparent, 1 dp ink 18% border, ink text; same geometry as
 * [PrimaryPill] (including its per-call-site overrides).
 *
 * [danger] turns the border and label `dead` while the pointer is on it or a finger is down (the
 * Reject variant, and the Decline outline button of HTML 3111 — the design's one hover that moves a
 * border *and* a colour, `border-color:var(--dead);color:var(--dead)`); with [filled] it
 * becomes the design's destructive pill instead — a solid `dead` fill under a literal white label
 * (HTML 713 "Reject" `color:#fff`, 1316 "Decline" `color:#FFFFFF`, literal white in *both* themes
 * and the only place the design sets a foreground outside the token set; the wide frame repeats
 * them at 2507 and 3093). Disabled, it drops to [disabledPillPaint] — the
 * same inert pair [PrimaryPill] uses, because a disabled button affords nothing and so should not
 * keep wearing the colour of what it would have done.
 *
 * [filled] on its own renders it like a primary pill — the "Open wallet" outline→filled switch.
 * [hoverBackground] is the desktop hover fill (the wide wallet's Receive pill, HTML 2674: ink 5%;
 * the wide Receive screen's "New address", HTML 3338: the same) and [hoverBorder] the desktop hover
 * border. Neither fires on a touch screen.
 *
 * Disabled is the design's waiting pill (HTML 703): the border holds at ink 18% and only the label
 * drops, to ink 45%.
 */
@Composable
fun SecondaryPill(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
    height: Int = 60,
    danger: Boolean = false,
    filled: Boolean = false,
    icon: (@Composable () -> Unit)? = null,
    contentDescription: String? = null,
    labelStyle: TextStyle? = null,
    pressScale: Float? = null,
    horizontalPadding: Dp? = null,
    iconGap: Dp? = null,
    hoverBackground: Color? = null,
    hoverBorder: Color? = null,
) {
    if (filled && danger) {
        val paint = destructivePillPaint(roundtableColors, enabled)
        FilledPill(
            label = label,
            onClick = onClick,
            modifier = modifier,
            enabled = enabled,
            testTag = testTag,
            trailingArrow = false,
            height = height,
            icon = icon,
            contentDescription = contentDescription,
            background = paint.fill,
            border = null,
            foreground = paint.label,
            labelStyle = labelStyle,
            pressScaleOverride = pressScale,
            horizontalPadding = horizontalPadding,
            iconGap = iconGap,
        )
        return
    }
    if (filled) {
        PrimaryPill(
            label = label,
            onClick = onClick,
            modifier = modifier,
            enabled = enabled,
            testTag = testTag,
            trailingArrow = false,
            height = height,
            icon = icon,
            contentDescription = contentDescription,
            labelStyle = labelStyle,
            pressScale = pressScale,
            horizontalPadding = horizontalPadding,
            iconGap = iconGap,
        )
        return
    }
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val paint = outlinePillPaint(
        colors = colors,
        enabled = enabled,
        pressed = interaction.isPressed(),
        hovered = interaction.isHovered(),
        danger = danger,
        hoverBorder = hoverBorder,
    )
    FilledPill(
        label = label,
        onClick = onClick,
        modifier = modifier,
        enabled = enabled,
        testTag = testTag,
        trailingArrow = false,
        height = height,
        icon = icon,
        contentDescription = contentDescription,
        background = Color.Transparent,
        border = paint.border,
        foreground = paint.label,
        interactionSource = interaction,
        labelStyle = labelStyle,
        pressScaleOverride = pressScale,
        horizontalPadding = horizontalPadding,
        iconGap = iconGap,
        hoverBackground = hoverBackground,
    )
}

/** What a filled pill is painted with, in one place so a test can read the disabled pair. */
internal data class PillPaint(val fill: Color, val label: Color)

/**
 * A disabled filled pill. The design draws none, so this pair is ours; it is defined once because a
 * disabled button affords nothing and so should not still be wearing the colour of what it would
 * have done. Both halves drop: the fill to ink 10%, the label to ink 35%.
 */
internal fun disabledPillPaint(colors: RoundtableColors): PillPaint = PillPaint(colors.ink(10), colors.ink(35))

/** The primary pill's fill and label: filled ink under `bg` text, or [disabledPillPaint]. */
internal fun primaryPillPaint(colors: RoundtableColors, enabled: Boolean): PillPaint =
    if (enabled) PillPaint(colors.ink, colors.bg) else disabledPillPaint(colors)

/**
 * The destructive pill's fill and label. Enabled is the design's: a solid `dead` under a literal
 * white (HTML 713 "Reject", 1316 "Decline"). Disabled is [disabledPillPaint], the same pair the
 * primary pill uses. It used to hold the enabled white over a 35% red, which reads as live rather
 * than disabled and in the light theme is unreadable — #FFFFFF on #D42D1F at 35% over #FBFAF7 is a
 * pale pink label on a pale pink ground.
 */
internal fun destructivePillPaint(colors: RoundtableColors, enabled: Boolean): PillPaint =
    if (enabled) PillPaint(colors.dead, Color.White) else disabledPillPaint(colors)

/** What an outline pill's label and border are painted with. */
internal data class PillOutline(val label: Color, val border: Color)

/**
 * The outline pill's two colours, for both input devices at once, outside a composition so a test
 * can read them.
 *
 * [danger] is the design's destructive outline: HTML 3111's Decline takes both its border and its
 * label to `var(--dead)` on hover, the only site in the file whose `style-hover` moves a border and
 * a colour together. It used to fire on press alone, so the button reddened under a finger and
 * stayed inert under a cursor. [hoverBorder] is the plain border swap — HTML 989 / 2792 ink 20% →
 * ink 40%, HTML 1862 accent 22% → 45% — and never applies to a disabled pill, which affords
 * nothing to hover over.
 *
 * Disabled keeps the design's waiting pill (HTML 703): the border holds at ink 18%, the label drops.
 */
internal fun outlinePillPaint(
    colors: RoundtableColors,
    enabled: Boolean,
    pressed: Boolean,
    hovered: Boolean,
    danger: Boolean,
    hoverBorder: Color? = null,
): PillOutline {
    val hot = danger && enabled && (pressed || hovered)
    return PillOutline(
        label = when {
            !enabled -> colors.ink(45)
            hot -> colors.dead
            else -> colors.ink
        },
        border = if (hot) colors.dead else hoverTint(colors.ink(18), hoverBorder, enabled, hovered),
    )
}

/**
 * [TextPill]'s label colour. The design's largest hover family is exactly this shape: a bare-text
 * target resting at an ink fraction that goes to full `var(--ink)` under the pointer (17 sites —
 * HTML 434 / 2244 "Close", 2285 / 2378 `‹ Back`, 2393 the abandon exit, 3002 / 3286 / 3311 the wide
 * `‹ Wallet` links).
 *
 * [danger] is the second family, 8 sites that go to `var(--dead)` instead: HTML 706 / 2500 "Reject
 * this setup" and 1760 / 1775 / 3459 / 3474 "Stop". Without it those read as the ordinary link they
 * are not — a bare text pill lit them to ink, which says "this is the way on" about the one control
 * that abandons the setup.
 */
internal fun textPillTint(
    colors: RoundtableColors,
    enabled: Boolean,
    lit: Boolean,
    emphasis: Boolean,
    wide: Boolean,
    danger: Boolean,
): Color = interactionTint(
    resting = when {
        emphasis && wide -> colors.ink(55)
        emphasis -> colors.ink(60)
        else -> colors.ink(45)
    },
    lit = if (danger) colors.dead else colors.ink,
    disabled = colors.ink(25),
    enabled = enabled,
    hovered = lit,
)

@Composable
private fun FilledPill(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier,
    enabled: Boolean,
    testTag: String?,
    trailingArrow: Boolean,
    height: Int,
    icon: (@Composable () -> Unit)?,
    contentDescription: String?,
    background: Color,
    border: Color?,
    foreground: Color,
    interactionSource: MutableInteractionSource? = null,
    labelStyle: TextStyle? = null,
    pressScaleOverride: Float? = null,
    horizontalPadding: Dp? = null,
    iconGap: Dp? = null,
    hoverBackground: Color? = null,
    hoverBorder: Color? = null,
) {
    val interaction = interactionSource ?: remember { MutableInteractionSource() }
    val hovered = interaction.isHovered()
    val style = labelStyle ?: when {
        height <= 46 -> RoundtableType.pill14
        height <= 56 -> RoundtableType.pill15
        else -> RoundtableType.pill16
    }
    val scale = pressScaleOverride ?: if (height == 56) 0.97f else 0.985f
    val cardPill = height <= 50
    val horizontal = horizontalPadding ?: if (trailingArrow) (if (cardPill) 22.dp else 26.dp) else 20.dp
    val arrowSize = if (cardPill) 18.sp else 19.sp
    val fill = hoverTint(background, hoverBackground, enabled, hovered)
    val edge = border?.let { hoverTint(it, hoverBorder, enabled, hovered) }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .pressScale(interaction, scale)
            .clip(CircleShape)
            .background(fill)
            .then(if (edge != null) Modifier.border(1.dp, edge, CircleShape) else Modifier)
            .rtClickable(
                onClick = onClick,
                enabled = enabled,
                interactionSource = interaction,
                testTag = testTag,
                contentDescription = contentDescription,
            )
            .heightIn(min = height.dp)
            .padding(horizontal = horizontal, vertical = 10.dp),
        horizontalArrangement = if (trailingArrow) Arrangement.SpaceBetween else Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Box(Modifier.size(15.dp), contentAlignment = Alignment.Center) { icon() }
            Spacer(Modifier.width(iconGap ?: 9.dp))
        }
        Text(text = label, style = style, color = foreground, textAlign = TextAlign.Center)
        if (trailingArrow) {
            Text(text = "→", style = style.copy(fontSize = arrowSize, lineHeight = arrowSize), color = foreground)
        }
    }
}

/**
 * Text button: no fill, no border, no horizontal padding (the design's text buttons are bare
 * text: welcome-row items are `padding:12px 0` with a 14 dp gap to the separator dot, and the
 * full-width ones are centred); textPill (500 14) in ink 45%, ink while pressed or hovered. Heights
 * 52 / 48 / 42 / 36. [emphasis] is the welcome-row variant: 500 15 in ink 60% — and, when [wide]
 * is set with it, the design's desktop row (`500 16px/1`, ink 55%, hover → ink; HTML 1883-1886).
 * Hover is desktop-only feedback and never fires on a touch screen.
 *
 * [style] overrides all of that. The design's most common secondary link is `500 13px/1` (HTML 599,
 * 725 and 770 at `height:36px`, 2275 at 32, and 1760, 1775, 1919 and the other `‹ Back` links with
 * no height of their own), which neither [emphasis] nor [wide] reaches: pass
 * `height = 44, style = RoundtableType.textPill13`.
 *
 * 44 is ours, not the design's — none of its 23 secondary-link sites is 44; they are 36, 32, 24 or
 * unset. It is the platform touch-target minimum, which a desktop-drawn mockup has no reason to
 * express: a 13 px link inside a 36 dp box is comfortable under a cursor and marginal under a
 * thumb, and the type is unchanged either way, so only the tappable box grows. Deliberate; do not
 * "correct" it back to 36. See `DESIGN_DEVIATIONS.md` X6.
 *
 * [danger] lights the label to `var(--dead)` instead of `var(--ink)` — the design's destructive text
 * links, HTML 706 / 2500 "Reject this setup" and 1760 / 1775 / 3459 / 3474 "Stop". See
 * [textPillTint].
 */
@Composable
fun TextPill(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
    height: Int = 52,
    emphasis: Boolean = false,
    wide: Boolean = false,
    danger: Boolean = false,
    style: TextStyle? = null,
    contentDescription: String? = null,
    stateDescription: String? = null,
    leadingIcon: (@Composable (Color) -> Unit)? = null,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val fg = textPillTint(
        colors = colors,
        enabled = enabled,
        lit = interaction.isPressed() || interaction.isHovered(),
        emphasis = emphasis,
        wide = wide,
        danger = danger,
    )
    val resolvedStyle: TextStyle = style ?: when {
        emphasis && wide -> RoundtableType.textPill16
        emphasis -> RoundtableType.textPill15
        else -> RoundtableType.textPill
    }
    Box(
        modifier = modifier
            .clip(CircleShape)
            .rtClickable(
                onClick = onClick,
                enabled = enabled,
                interactionSource = interaction,
                testTag = testTag,
                contentDescription = contentDescription,
            )
            .then(
                if (stateDescription != null) {
                    Modifier.semantics { this.stateDescription = stateDescription }
                } else {
                    Modifier
                },
            )
            .heightIn(min = height.dp)
            .padding(vertical = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        if (leadingIcon == null) {
            Text(text = label, style = resolvedStyle, color = fg, textAlign = TextAlign.Center)
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                leadingIcon(fg)
                Text(text = label, style = resolvedStyle, color = fg, textAlign = TextAlign.Center)
            }
        }
    }
}

/** The 3 dp ink 32% dot between welcome-row text pills. */
@Composable
fun TextPillSeparator(modifier: Modifier = Modifier) {
    StatusDot(color = roundtableColors.ink(32), size = 3, modifier = modifier)
}

/**
 * Small pill variants (h 38, padding 0 18, pill13, pressed `.97`):
 * OUTLINE ink 18% border · FILLED ink/bg · SUCCESS good 16% fill, no border, good text (the
 * forming screen's `✓` joined chip) ·
 * CHIP `chip` fill, accent text (the `···` sent state) · DECLINED transparent, ink 30% ·
 * COMPACT40 h 40, padding 0 22, pill14, pressed `.96` ·
 * ACTION44 the design's inline action pill (HTML 275 and 516 "Connect Ledger", 938 "Check again";
 * no `typePendBtn` binding exists in the current design file or in any archived revision):
 * h 44, padding 0 20, ink/bg, pill14, a 10 dp icon gap, pressed `.97`.
 */
enum class SmallPillVariant { OUTLINE, FILLED, SUCCESS, CHIP, DECLINED, COMPACT40, ACTION44 }

@Composable
fun SmallPill(
    label: String,
    onClick: (() -> Unit)?,
    modifier: Modifier = Modifier,
    variant: SmallPillVariant = SmallPillVariant.OUTLINE,
    enabled: Boolean = true,
    testTag: String? = null,
    contentDescription: String? = null,
    stateDescription: String? = null,
    icon: (@Composable () -> Unit)? = null,
    horizontalPadding: Dp? = null,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val compact = variant == SmallPillVariant.COMPACT40
    val action44 = variant == SmallPillVariant.ACTION44
    val height = when {
        action44 -> 44.dp
        compact -> 40.dp
        else -> 38.dp
    }
    val horizontal = horizontalPadding ?: when {
        action44 -> 20.dp
        compact -> 22.dp
        else -> 18.dp
    }
    val style = if (compact || action44) RoundtableType.pill14 else RoundtableType.pill13
    val scale = if (compact) 0.96f else 0.97f
    val background = when (variant) {
        SmallPillVariant.FILLED, SmallPillVariant.COMPACT40, SmallPillVariant.ACTION44 -> colors.ink
        SmallPillVariant.SUCCESS -> colors.good(16)
        SmallPillVariant.CHIP -> colors.chip
        SmallPillVariant.OUTLINE, SmallPillVariant.DECLINED -> Color.Transparent
    }
    val border = when (variant) {
        SmallPillVariant.OUTLINE -> colors.ink(18)
        SmallPillVariant.FILLED, SmallPillVariant.COMPACT40, SmallPillVariant.ACTION44 -> colors.ink
        SmallPillVariant.SUCCESS, SmallPillVariant.CHIP, SmallPillVariant.DECLINED -> null
    }
    val foreground = when (variant) {
        SmallPillVariant.FILLED, SmallPillVariant.COMPACT40, SmallPillVariant.ACTION44 -> colors.bg
        SmallPillVariant.SUCCESS -> colors.good
        SmallPillVariant.CHIP -> colors.accent
        SmallPillVariant.DECLINED -> colors.ink(30)
        SmallPillVariant.OUTLINE -> colors.ink
    }
    val fg = if (enabled || variant == SmallPillVariant.DECLINED) foreground else foreground.copy(alpha = foreground.alpha * 0.45f)
    Row(
        modifier = modifier
            .pressScale(interaction, scale)
            .clip(CircleShape)
            .background(background)
            .then(if (border != null) Modifier.border(1.dp, border, CircleShape) else Modifier)
            .then(
                if (onClick != null) {
                    Modifier.rtClickable(
                        onClick = onClick,
                        enabled = enabled,
                        interactionSource = interaction,
                        testTag = testTag,
                        contentDescription = contentDescription,
                    )
                } else {
                    Modifier.optionalTestTag(testTag)
                },
            )
            .then(
                if (stateDescription != null) {
                    Modifier.semantics { this.stateDescription = stateDescription }
                } else {
                    Modifier
                },
            )
            .heightIn(min = height)
            .padding(horizontal = horizontal, vertical = 6.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Box(Modifier.size(19.dp), contentAlignment = Alignment.Center) { icon() }
            // HTML 275 gives the action pill a 10 px gap; the 38/40 pills keep the port's 9.
            Spacer(Modifier.width(if (action44) 10.dp else 9.dp))
        }
        Text(text = label, style = style, color = fg, textAlign = TextAlign.Center)
    }
}

/**
 * 38 dp round icon button, 1 dp ink 16% border, pressed `.94`.
 *
 * [size], [border] and [hoverBorder] carry the design's other round target, the proposal carousel's
 * `‹` / `›` nudges (HTML 2757, 2758): 32 dp, ink 18%, hovering to ink 40% under an ink-45% glyph
 * that goes to full ink. The glyph is [content]'s, so a caller that wants it to light passes its own
 * [interactionSource] and reads [isHovered] from it — the same way [SecondaryPill] does.
 */
@Composable
fun RoundIconButton(
    onClick: () -> Unit,
    contentDescription: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
    size: Dp = 38.dp,
    border: Color? = null,
    hoverBorder: Color? = null,
    interactionSource: MutableInteractionSource? = null,
    content: @Composable () -> Unit,
) {
    val colors = roundtableColors
    val interaction = interactionSource ?: remember { MutableInteractionSource() }
    val edge = hoverTint(border ?: colors.ink(16), hoverBorder, enabled, interaction.isHovered())
    Box(
        modifier = modifier
            .pressScale(interaction, 0.94f)
            .size(size)
            .clip(CircleShape)
            .border(1.dp, edge, CircleShape)
            .rtClickable(
                onClick = onClick,
                enabled = enabled,
                interactionSource = interaction,
                testTag = testTag,
                contentDescription = contentDescription,
            ),
        contentAlignment = Alignment.Center,
    ) {
        content()
    }
}
