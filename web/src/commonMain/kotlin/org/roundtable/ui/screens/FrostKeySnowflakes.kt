package org.roundtable.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.ceil
import kotlin.math.cos
import kotlin.math.sin
import org.roundtable.ui.mark.RoundtableMarkGenerator
import org.roundtable.ui.mark.rememberMarkFrame
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.frostAccent
import org.roundtable.ui.theme.roundtableColors

private const val Turn = (2.0 * PI).toFloat()
private const val SpinFramesPerTurn = 600
private const val TextFramesPerShift = 13
private const val FramesBetweenCrystals = 96
private const val CrystalPoses = 6

// The same illustrative characters as the RoundTable mark.
private const val FrostText = RoundtableMarkGenerator.EV_SRC

private const val TextColumns = 54

@Composable
internal fun FrostKeySnowflakes(active: Boolean, modifier: Modifier = Modifier) {
    val colors = roundtableColors
    val contours = remember { listOf(snowflakeOutline()) }
    val color = lerp(colors.frostAccent, colors.ink, if (colors.isDark) .17f else .24f)
    val reflection = if (colors.isDark) Color(0xFFC6AFEF) else Color(0xFF7665AC)
    GlyphCrystalBand(active, contours, color, reflection, CrystalMotion.SPIN, modifier)
}

/** How each shape in a [GlyphCrystalBand] turns as it passes. */
internal enum class CrystalMotion {
    /** A full turn in the plane, for a shape that looks the same every sixth of a turn. */
    SPIN,
    /** Stays upright, rocking a little and turning to and fro about its upright axis. */
    SWAY,
}

/**
 * A band of shapes cut from streaming mark characters, drifting past and turning as they go: FROST's
 * snowflakes while its key is made, Post-quantum's padlocks while its keys are. [contours] is one
 * shape as closed outlines, in units where the shape spans about ±74; the outlines are filled
 * even-odd, so an outline inside another is a hole.
 */
@Composable
internal fun GlyphCrystalBand(
    active: Boolean, contours: List<List<Offset>>, color: Color, reflection: Color, motion: CrystalMotion,
    modifier: Modifier = Modifier,
) {
    val colors = roundtableColors
    val measurer = rememberTextMeasurer(cacheSize = 0)
    val density = LocalDensity.current
    val layouts = remember(measurer, density) {
        val style = with(density) { RoundtableType.markText(5.8.dp.toSp(), FontWeight.SemiBold, 0.dp.toSp()) }
        val loop = FrostText.repeat(2)
        List(FrostText.length) { offset ->
            val line = loop.substring(offset, offset + TextColumns)
            measurer.measure(AnnotatedString(line), style, softWrap = false, maxLines = 1)
        }
    }
    val frame = rememberMarkFrame(running = active, tickMillis = 55L)
    val background = colors.bg

    Canvas(modifier.fillMaxWidth().height(184.dp).clipToBounds()) {
        if (size.width <= 0f) return@Canvas
        val unit = size.height / 190f
        val spacing = unit * 208f
        val progress = (frame % (CrystalPoses * FramesBetweenCrystals)) / FramesBetweenCrystals.toFloat()
        val position = progress.toInt()
        val fraction = progress - position
        val neighbors = (size.width / (2f * spacing)).toInt() + 2
        for (offset in -neighbors..neighbors) {
            val x = center.x + (offset - fraction) * spacing
            if (x < -unit * 88f || x > size.width + unit * 88f) continue
            val pose = (position + offset).mod(CrystalPoses)
            val distance = ((x - center.x) / (size.width * .5f)).coerceIn(-1f, 1f)
            val scale = unit * (1f - .06f * distance * distance)
            drawGlyphCrystal(contours, layouts, Offset(x, center.y), scale, pose, frame, color, reflection, motion)
        }

        val fade = (size.width * .10f).coerceAtMost(34.dp.toPx())
        drawRect(Brush.horizontalGradient(
            0f to background,
            fade / size.width to background.copy(alpha = 0f),
            1f - fade / size.width to background.copy(alpha = 0f),
            1f to background,
        ))
    }
}

private fun DrawScope.drawGlyphCrystal(
    contours: List<List<Offset>>, layouts: List<TextLayoutResult>, origin: Offset, unit: Float,
    pose: Int, frame: Int, color: Color, reflection: Color, motion: CrystalMotion,
) {
    val angle = Turn * pose / CrystalPoses
    val turn = Turn * (frame % SpinFramesPerTurn) / SpinFramesPerTurn
    val roll: Float
    val pitch: Float
    val yaw: Float
    when (motion) {
        CrystalMotion.SPIN -> {
            roll = .035f + angle * .12f + turn
            pitch = .18f + .10f * cos(angle)
            yaw = -.14f + .23f * sin(angle)
        }
        CrystalMotion.SWAY -> {
            roll = .07f * sin(2f * turn + angle)
            pitch = .12f + .06f * cos(angle)
            yaw = .6f * sin(turn + angle)
        }
    }
    val cr = cos(roll)
    val sr = sin(roll)
    val cp = cos(pitch)
    val sp = sin(pitch)
    val cy = cos(yaw)
    val sy = sin(yaw)
    fun project(point: Offset): Offset {
        val x = point.x * cr - point.y * sr
        val y = point.x * sr + point.y * cr
        val x2 = x * cy
        val z2 = -x * sy
        val y3 = y * cp - z2 * sp
        val depth = y * sp + z2 * cp
        return origin + Offset(x2, y3) * (unit * 340f / (340f - depth))
    }

    val outline = Path().apply { fillType = PathFillType.EvenOdd }
    for (contour in contours) {
        contour.forEachIndexed { index, point ->
            val position = project(point)
            if (index == 0) outline.moveTo(position.x, position.y) else outline.lineTo(position.x, position.y)
        }
        outline.close()
    }

    val shimmer = Turn * (frame % 200) / 200f + angle
    val stream = frame / TextFramesPerShift + pose * 19
    val rowPitch = 4.65.dp.toPx()
    val radius = ceil(80f * unit / rowPitch).toInt()
    clipPath(outline) {
        for (row in -radius..radius) {
            val layout = layouts[(stream + (row + radius) * TextColumns) % layouts.size]
            val accent = .5f + .5f * cos(shimmer - row * .43f)
            val ink = lerp(color, reflection, .35f * accent * accent)
            drawText(layout, color = ink.copy(alpha = .93f),
                topLeft = origin + Offset(-layout.size.width / 2f, row * rowPitch - layout.size.height / 2f))
        }
    }
}

private fun snowflakeOutline(): List<Offset> {
    // One side of a tapered arm, starting at the center and tracing both forks out to the tip.
    val edge = listOf(
        Offset(10f, -5.77f), Offset(17f, -5.9f),
        Offset(33f, -16.1f), Offset(39f, -16.6f), Offset(35f, -11f), Offset(27f, -5.4f),
        Offset(40f, -4.7f), Offset(53f, -13.9f), Offset(59f, -14.3f), Offset(55f, -9f), Offset(49f, -4f),
        Offset(62f, -3.2f), Offset(74f, 0f),
    )
    val arm = edge + edge.dropLast(1).asReversed().map { Offset(it.x, -it.y) }
    return (0 until 6).flatMap { index ->
        val at = index * Turn / 6f - PI.toFloat() / 2f
        val axis = Offset(cos(at), sin(at))
        val cross = Offset(-axis.y, axis.x)
        arm.map { point -> axis * point.x + cross * point.y }
    }
}
