/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.roundToInt
import org.roundtable.ui.theme.RoundtableMotion
import org.roundtable.ui.theme.musigAccent
import org.roundtable.ui.theme.musigHighlight
import org.roundtable.ui.theme.frostAccent
import org.roundtable.ui.theme.frostSurface
import org.roundtable.ui.theme.frostHighlight
import org.roundtable.ui.theme.rememberMotionScale
import org.roundtable.ui.theme.roundtableColors

/** Design-9's shared MuSig2 surface: purple 4.2 s sheen and 3.4 s halo, in either theme. */
@Composable
internal fun Modifier.musigSurface(radius: Dp, animated: Boolean = true): Modifier {
    val colors = roundtableColors
    return walletSheenSurface(radius, colors.musigAccent, colors.musigHighlight, colors.accent, animated)
}

/** The FROST proposal palette, with the same moving light and soft halo as MuSig2. */
@Composable
internal fun Modifier.frostSheenSurface(radius: Dp, animated: Boolean = true): Modifier {
    val colors = roundtableColors
    return walletSheenSurface(radius, colors.frostSurface, colors.frostHighlight, colors.frostAccent, animated)
}

@Composable
private fun Modifier.walletSheenSurface(radius: Dp, base: Color, highlight: Color, glow: Color, animated: Boolean): Modifier {
    val shape = RoundedCornerShape(radius)
    val sheen = rememberSheenAnimation(animated, halo = false)
    val halo = rememberSheenAnimation(animated, halo = true)
    return this
        .shadow(10.dp, shape, clip = false, ambientColor = glow.copy(alpha = .35f), spotColor = glow.copy(alpha = .45f))
        .drawBehind {
            val spread = 4.dp.toPx() * halo.value
            drawRoundRect(glow.copy(alpha = .34f - .22f * halo.value),
                topLeft = Offset(-spread / 2, -spread / 2),
                size = Size(size.width + spread, size.height + spread),
                cornerRadius = CornerRadius(radius.toPx() + spread / 2), style = Stroke(spread.coerceAtLeast(.1f)))
        }
        .clip(shape)
        .drawBehind {
            // CSS background-size 260%; background-position 180% → -80%.
            val start = size.width * (-2.88f + 4.16f * sheen.value)
            drawRect(Brush.linearGradient(
                0f to base, .40f to base,
                .47f to highlight, .54f to base, 1f to base,
                start = Offset(start, 0f), end = Offset(start + 2.6f * size.width, .70f * size.width)))
        }
}

@Composable
private fun rememberSheenAnimation(active: Boolean, halo: Boolean): State<Float> {
    val scale = rememberMotionScale()
    // Keep the same color treatment and a stationary highlight with Reduce Motion.
    if (!active || scale <= 0f) return remember { mutableStateOf(.5f) }
    val transition = rememberInfiniteTransition(label = if (halo) "walletHalo" else "walletSheen")
    return transition.animateFloat(0f, 1f, infiniteRepeatable(
        tween(((if (halo) 1700 else 4200) * scale).roundToInt().coerceAtLeast(1),
            easing = if (halo) RoundtableMotion.EaseInOut else LinearEasing),
        repeatMode = if (halo) RepeatMode.Reverse else RepeatMode.Restart,
    ), label = "walletLight")
}
