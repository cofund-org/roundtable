package org.roundtable.ui.theme

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.AnimationSpec
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.keyframes
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.roundToInt
import org.roundtable.ui.platform.platformMotionScale

/**
 * The design's keyframes (design/RoundTable Wallet.dc.html lines 23–28):
 *
 * - `rtIn`   fade + 6 px rise. The design applies it at four speeds: `.28s steps(4,end)` (log
 *            rows, the device panel's error block; 28 lines), `.42s steps(6,end)` (the ABANDONED
 *            stamp; 16 lines), `.2s ease-out` (an error line appearing; 12 lines) and
 *            `.22s ease-out` (a section expanding — the relay list at HTML 310 and 2114 — and the
 *            wide device drawer at 3419).
 * - `rtUp`   translate 14 px + fade: `.26s cubic-bezier(.2,.9,.25,1)` for a bottom sheet
 *            (HTML 441), `.22s` on the same curve for a centred dialog.
 * - `rtBusy` 1.8 s `steps(1,end)` through busy0..busy4 — a hard cut every 360 ms.
 * - `rtPulse` 2.4 s ease-in-out: opacity .9→.35, scale 1→1.35.
 *
 * `rtScan` now drives the capability-gated invitation viewfinder in `InvitationQrScreens.kt`;
 * its one local implementation uses this file's motion scale and ease-in-out curve. `rtRing` is
 * applied to nothing in the design. Design-9 adds `rtSheen` and `rtHalo` to the selected MuSig2
 * seat and proposal cards; their shared implementation in `MuSigSurface.kt` honours this scale.
 *
 * Every helper honours the platform animator duration scale: at 0 the entrance helpers snap to
 * their final state and the infinite helpers hold a steady value.
 */
object RoundtableMotion {
    const val IN_DURATION_MS: Int = 280
    const val IN_STEPS: Int = 4

    const val ABANDONED_IN_DURATION_MS: Int = 420
    const val ABANDONED_IN_STEPS: Int = 6
    const val UP_DURATION_MS: Int = 260

    /** `rtUp .22s` — the centred dialog (HTML 422, 2232, 2251), faster than a bottom sheet. */
    const val DIALOG_UP_DURATION_MS: Int = 220

    /**
     * `rtIn .2s ease-out` — an inline error appearing. The design uses it on 12 lines; HTML 709 (the
     * reject-setup confirm) and 1014, 2503 are representative. Staged for `ui/screens/`.
     */
    const val IN_FAST_MS: Int = 200

    /**
     * `rtIn .22s ease-out` — a section expanding: the relay list at HTML 310 and 2114. The design's
     * only other site is the wide device drawer at 3419. Staged for `ui/screens/`.
     */
    const val IN_REVEAL_MS: Int = 220
    const val BUSY_PERIOD_MS: Int = 1800
    const val BUSY_STEP_MS: Int = 360
    const val PULSE_PERIOD_MS: Int = 2400
    val InRise: Dp = 6.dp
    val UpRise: Dp = 14.dp

    /** `cubic-bezier(.2,.9,.25,1)`. */
    val UpEasing: Easing = CubicBezierEasing(0.2f, 0.9f, 0.25f, 1f)

    /** CSS `ease-out`. */
    val EaseOut: Easing = CubicBezierEasing(0f, 0f, 0.58f, 1f)

    /** CSS `ease-in-out`. */
    val EaseInOut: Easing = CubicBezierEasing(0.42f, 0f, 0.58f, 1f)

    /** `steps(n, end)`: hold the segment's start value until the segment ends. */
    val StepEnd: Easing = Easing { fraction -> if (fraction >= 1f) 1f else 0f }

    /**
     * A 0→1 spec that is either CSS `steps(steps, end)` (hard cuts, no interpolation) or, when
     * [steps] is null, an eased tween.
     */
    fun inSpec(steps: Int?, durationMillis: Int, easing: Easing = EaseOut): AnimationSpec<Float> {
        if (steps == null || steps <= 1) return tween(durationMillis, easing = easing)
        return keyframes {
            this.durationMillis = durationMillis
            0f at 0 using StepEnd
            for (i in 1 until steps) {
                (i.toFloat() / steps) at (durationMillis * i / steps) using StepEnd
            }
            1f at durationMillis
        }
    }
}

/**
 * The platform animator duration scale (Android: Settings → Developer options; desktop: always 1).
 * 0 disables animations; previews and unreadable settings count as 1.
 */
val LocalMotionScaleOverride = staticCompositionLocalOf<Float?> { null }

@Composable
fun rememberMotionScale(): Float = LocalMotionScaleOverride.current ?: if (LocalInspectionMode.current) 1f else platformMotionScale()

/**
 * Progress 0→1 of an entrance that starts when [key] enters the composition. Returns 1 at once
 * when the animator scale is 0.
 */
@Composable
fun rememberEntrance(
    key: Any? = Unit,
    steps: Int? = RoundtableMotion.IN_STEPS,
    durationMillis: Int = RoundtableMotion.IN_DURATION_MS,
    easing: Easing = RoundtableMotion.EaseOut,
): State<Float> {
    val scale = rememberMotionScale()
    val progress = remember(key) { Animatable(0f) }
    LaunchedEffect(key, scale) {
        if (scale <= 0f) {
            progress.snapTo(1f)
        } else {
            progress.animateTo(1f, RoundtableMotion.inSpec(steps, (durationMillis * scale).roundToInt(), easing))
        }
    }
    return progress.asState()
}

/** `rtIn`: fade in and rise 6 dp. `steps = null` gives the eased variant. */
@Composable
fun Modifier.rtIn(
    steps: Int? = RoundtableMotion.IN_STEPS,
    durationMillis: Int = RoundtableMotion.IN_DURATION_MS,
    rise: Dp = RoundtableMotion.InRise,
    key: Any? = Unit,
): Modifier {
    val progress by rememberEntrance(key, steps, durationMillis)
    val risePx = with(LocalDensity.current) { rise.toPx() }
    return graphicsLayer {
        alpha = progress
        translationY = (1f - progress) * risePx
    }
}

/** `rtUp`: the sheet entrance — translate 14 dp up while fading in on the design's bezier. */
@Composable
fun Modifier.rtUp(
    durationMillis: Int = RoundtableMotion.UP_DURATION_MS,
    rise: Dp = RoundtableMotion.UpRise,
    key: Any? = Unit,
): Modifier {
    val progress by rememberEntrance(key, steps = null, durationMillis = durationMillis, easing = RoundtableMotion.UpEasing)
    val risePx = with(LocalDensity.current) { rise.toPx() }
    return graphicsLayer {
        alpha = progress
        translationY = (1f - progress) * risePx
    }
}

/**
 * `rtBusy`: the index 0..4 into [RoundtableColors.busy], hard-stepping every 360 ms while
 * [active]. Returns -1 when inactive (or when animations are disabled) so the caller draws its
 * resting colour.
 */
@Composable
fun rememberRtBusy(active: Boolean): State<Int> {
    val scale = rememberMotionScale()
    if (!active || scale <= 0f) {
        return remember { mutableIntStateOf(-1) }
    }
    val transition = rememberInfiniteTransition(label = "rtBusy")
    val phase = transition.animateFloat(
        initialValue = 0f,
        targetValue = 5f,
        animationSpec = infiniteRepeatable(
            tween((RoundtableMotion.BUSY_PERIOD_MS * scale).roundToInt(), easing = LinearEasing),
            RepeatMode.Restart,
        ),
        label = "rtBusyPhase",
    )
    return remember(phase) { derivedStateOf { phase.value.toInt().coerceIn(0, 4) } }
}

/** The busy hue for the current theme, or [resting] when not busy. */
@Composable
fun rtBusyColor(active: Boolean, resting: Color): Color {
    val index by rememberRtBusy(active)
    val colors = roundtableColors
    return if (index < 0) resting else colors.busy[index]
}

/** One `rtPulse` cycle: opacity and scale. */
data class RtPulse(val alpha: Float, val scale: Float)

/**
 * `rtPulse`: eased 0→1→0 over [periodMillis] while [active]; opacity .9→.35 and scale 1→1.35.
 * Holds the resting values when inactive or when animations are disabled.
 */
@Composable
fun rememberRtPulse(active: Boolean, periodMillis: Int = RoundtableMotion.PULSE_PERIOD_MS): State<RtPulse> {
    val scale = rememberMotionScale()
    if (!active || scale <= 0f) {
        return remember { derivedStateOf { RtPulse(alpha = 0.9f, scale = 1f) } }
    }
    val transition = rememberInfiniteTransition(label = "rtPulse")
    val t = transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            tween((periodMillis * scale / 2).roundToInt(), easing = RoundtableMotion.EaseInOut),
            RepeatMode.Reverse,
        ),
        label = "rtPulsePhase",
    )
    return remember(t) {
        derivedStateOf {
            val p = t.value
            RtPulse(alpha = 0.9f + (0.35f - 0.9f) * p, scale = 1f + 0.35f * p)
        }
    }
}
