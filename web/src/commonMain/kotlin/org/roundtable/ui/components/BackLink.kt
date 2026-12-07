/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.components

import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

internal fun backLinkColor(colors: RoundtableColors, enabled: Boolean, pressed: Boolean, hovered: Boolean): Color {
    val resting = colors.ink(75)
    return interactionTint(
        resting = resting,
        lit = colors.ink,
        disabled = resting.copy(alpha = resting.alpha * 0.5f),
        enabled = enabled,
        pressed = pressed,
        hovered = hovered,
    )
}

/** Back navigation with a visible label and a minimum 44 dp target in each direction. */
@Composable
fun BackLink(
    label: String = "‹ Back",
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
    contentDescription: String? = null,
) {
    val interaction = remember { MutableInteractionSource() }
    val color = backLinkColor(roundtableColors, enabled, interaction.isPressed(), interaction.isHovered())
    Box(
        modifier = modifier
            .rtClickable(
                onClick = onClick,
                enabled = enabled,
                interactionSource = interaction,
                testTag = testTag,
                contentDescription = contentDescription,
            )
            .defaultMinSize(minWidth = 44.dp, minHeight = 44.dp)
            .padding(vertical = 6.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        Text(label, style = RoundtableType.textPill15, color = color)
    }
}
