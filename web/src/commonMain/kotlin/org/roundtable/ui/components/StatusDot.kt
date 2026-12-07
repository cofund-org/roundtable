package org.roundtable.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableMotion
import org.roundtable.ui.theme.rememberRtPulse
import org.roundtable.ui.theme.rememberMotionScale
import kotlin.math.roundToInt
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.rtBusyColor

/**
 * A filled circle: 7 dp seat dot (good / accent / ink 25%), 6 dp member dot, 5 dp relay dot with
 * `rtPulse` (2.4 s), 3 dp separator. [pulse] runs the pulse; [pulsePeriodMillis] 2000 for the
 * accent version.
 */
@Composable
fun StatusDot(
    color: Color,
    modifier: Modifier = Modifier,
    size: Int = 7,
    pulse: Boolean = false,
    pulsePeriodMillis: Int = RoundtableMotion.PULSE_PERIOD_MS,
    testTag: String? = null,
) {
    val pulseState by rememberRtPulse(pulse, pulsePeriodMillis)
    Box(
        modifier = modifier
            .optionalTestTag(testTag)
            .size(size.dp)
            .then(
                if (pulse) {
                    Modifier.graphicsLayer {
                        val p = pulseState
                        alpha = p.alpha
                        scaleX = p.scale
                        scaleY = p.scale
                    }
                } else {
                    Modifier
                },
            )
            .background(color, CircleShape),
    )
}

/**
 * The logo dot (27 dp on welcome, 24 in headers, 8 beside a kicker). [busy] hard-steps through
 * busy0..busy4 every 360 ms; [dead] paints it `dead`; otherwise ink.
 */
@Composable
fun BusyDot(
    modifier: Modifier = Modifier,
    size: Int = 27,
    busy: Boolean = false,
    dead: Boolean = false,
    testTag: String? = null,
    contentDescription: String? = null,
) {
    val colors = roundtableColors
    val resting = if (dead) colors.dead else colors.ink
    val color = rtBusyColor(active = busy && !dead, resting = resting)
    Box(
        modifier = modifier
            .optionalTestTag(testTag)
            .then(
                if (contentDescription != null) {
                    Modifier.semantics { this.contentDescription = contentDescription }
                } else {
                    Modifier
                },
            )
            .size(size.dp)
            .background(color, CircleShape),
    )
}

/** A quiet, continuous arc for indeterminate work, stationary when motion is disabled. */
@Composable
internal fun ActivitySpinner(color: Color, modifier: Modifier = Modifier, description: String? = null) {
    val scale = rememberMotionScale()
    val rotation: State<Float> = if (scale <= 0f) remember { mutableStateOf(0f) } else {
        val transition = rememberInfiniteTransition(label = "activitySpinner")
        transition.animateFloat(0f, 360f, infiniteRepeatable(
            animation = tween((1400 * scale).roundToInt().coerceAtLeast(1), easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ), label = "rotation")
    }
    val accessibility = if (description == null) Modifier else Modifier.semantics {
        contentDescription = description
        progressBarRangeInfo = ProgressBarRangeInfo.Indeterminate
    }
    Canvas(modifier.size(16.dp).then(accessibility).graphicsLayer { rotationZ = rotation.value }) {
        val stroke = 1.5.dp.toPx()
        val inset = stroke / 2
        drawCircle(color.copy(alpha = .14f), radius = (size.minDimension - stroke) / 2, style = Stroke(stroke))
        drawArc(
            brush = Brush.sweepGradient(0f to color.copy(alpha = .08f), .78f to color, 1f to color),
            startAngle = 0f, sweepAngle = 280f, useCenter = false,
            topLeft = Offset(inset, inset), size = Size(size.width - stroke, size.height - stroke),
            style = Stroke(stroke, cap = StrokeCap.Round),
        )
    }
}
