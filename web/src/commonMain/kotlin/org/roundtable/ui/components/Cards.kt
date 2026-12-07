package org.roundtable.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * OVER: surf2, r 16, padding 16 (r 18 / padding 20 when [RtCard]'s `wide` is set — the design's
 * desktop card), optional ink 9% border.
 * PEND: pend, r 18 (20 when [large]), padding 18, pressed `.99`, and no entrance — the design's
 *       pending cards (HTML 962 the phone carousel, 1639 the Tables needs card, 2765 the wide
 *       carousel) declare no `animation` at all. The September port rose them with
 *       `rtIn .35s ease-out`, which only `design/archive/2026-09-10` ever declared (its lines 663
 *       and 1718) and which no later revision keeps. Removed; see `DESIGN_DEVIATIONS.md` X4.
 * LIST: surf, ink 9% border, r 20, padding 4×18.
 * INFO: surf, ink 10% border, r 18, padding 16.
 */
enum class CardVariant { OVER, PEND, LIST, INFO }

/**
 * [wide] is the design's desktop OVER card (radius 18, padding 20; DESKTOP_SYNTHESIS §1.2, HTML
 * 2199 / 2385 / 2512). [pressed] overrides the pressed scale of a clickable card (the desktop pending
 * card has no pressed state).
 *
 * [hoverBorder] and [hoverBackground] are the desktop hover states the design gives a *clickable*
 * card, and they are ignored without an [onClick] — a card that does nothing has nothing to say
 * about the pointer resting on it. The design's sites: HTML 989 / 2792, the dashed "Browse all"
 * card that ends the proposal rail, ink 20% → ink 40%; HTML 2264 a file row in the picker sheet and
 * HTML 3492 a command-palette result, which fill to ink 4% and `var(--surf3)`. Neither fires on a
 * touch screen.
 */
@Composable
fun RtCard(
    variant: CardVariant,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    enabled: Boolean = true,
    testTag: String? = null,
    contentDescription: String? = null,
    bordered: Boolean = variant != CardVariant.OVER && variant != CardVariant.PEND,
    large: Boolean = false,
    wide: Boolean = false,
    pressed: Float = 0.99f,
    hoverBackground: Color? = null,
    hoverBorder: Color? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val clickableAndEnabled = onClick != null && enabled
    val hovered = interaction.isHovered()
    val radius = when (variant) {
        CardVariant.OVER -> if (wide) 18.dp else 16.dp
        CardVariant.PEND -> if (large) 20.dp else 18.dp
        CardVariant.LIST -> 20.dp
        CardVariant.INFO -> 18.dp
    }
    val shape = RoundedCornerShape(radius)
    val background = when (variant) {
        CardVariant.OVER -> colors.surf2
        CardVariant.PEND -> colors.pend
        CardVariant.LIST, CardVariant.INFO -> colors.surf
    }
    val borderColor = when (variant) {
        CardVariant.INFO -> colors.ink(10)
        else -> colors.ink(9)
    }
    val padding = when (variant) {
        CardVariant.OVER -> if (wide) PaddingValues(20.dp) else PaddingValues(16.dp)
        CardVariant.INFO -> PaddingValues(16.dp)
        CardVariant.PEND -> PaddingValues(18.dp)
        CardVariant.LIST -> PaddingValues(horizontal = 18.dp, vertical = 4.dp)
    }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.pressScale(interaction, pressed) else Modifier)
            .clip(shape)
            .background(hoverTint(background, hoverBackground, clickableAndEnabled, hovered))
            .then(
                if (bordered) {
                    Modifier.border(1.dp, hoverTint(borderColor, hoverBorder, clickableAndEnabled, hovered), shape)
                } else {
                    Modifier
                },
            )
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
            .padding(padding),
        content = content,
    )
}

/**
 * The terminal-state card: `OVER` (mono 600 → Bold 10, .16em, dead) on the same baseline as a
 * 600 14/19 title (gap 9), a footnote12 ink 45% body 9 dp below, then a slot for pills 16 dp
 * below (the design's card pill `margin-top:16px`).
 *
 * [wide] is the design's desktop card: radius 18 / padding 20, title `600 15/1.35`, body 13.
 */
@Composable
fun OverCard(
    title: String,
    modifier: Modifier = Modifier,
    body: String? = null,
    kicker: String = "OVER",
    bordered: Boolean = false,
    wide: Boolean = false,
    testTag: String? = null,
    bodyTestTag: String? = null,
    actions: (@Composable ColumnScope.() -> Unit)? = null,
) {
    val colors = roundtableColors
    RtCard(
        variant = CardVariant.OVER,
        modifier = modifier,
        bordered = bordered,
        wide = wide,
        testTag = testTag,
    ) {
        // Enlarged labels must not squeeze the heading into word fragments.
        // Keep the familiar inline header at ordinary text sizes.
        if (LocalDensity.current.fontScale >= 1.5f) {
            Text(kicker.uppercase(), style = RoundtableType.kicker10.copy(fontWeight = FontWeight.W700),
                color = colors.dead)
            Spacer(Modifier.height(6.dp))
            Text(title, style = if (wide) RoundtableType.cardTitle15 else RoundtableType.rowName14,
                color = colors.ink)
        } else Row {
            Text(
                text = kicker.uppercase(),
                style = RoundtableType.kicker10.copy(fontWeight = FontWeight.W700),
                color = colors.dead,
                modifier = Modifier.alignByBaseline(),
            )
            Spacer(Modifier.width(9.dp))
            Text(
                text = title,
                style = if (wide) RoundtableType.cardTitle15 else RoundtableType.rowName14,
                color = colors.ink,
                modifier = Modifier.alignByBaseline(),
            )
        }
        if (body != null) {
            Spacer(Modifier.height(9.dp))
            Text(
                text = body,
                style = if (wide) RoundtableType.footnote13 else RoundtableType.footnote12,
                color = colors.ink(45),
                modifier = Modifier.optionalTestTag(bodyTestTag),
            )
        }
        if (actions != null) {
            Spacer(Modifier.height(16.dp))
            actions()
        }
    }
}
