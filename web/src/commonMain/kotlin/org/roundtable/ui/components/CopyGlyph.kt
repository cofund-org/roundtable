package org.roundtable.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.dp

/** Shared copy mark used alongside selectable Bitcoin values. */
@Composable
internal fun CopyGlyph(color: Color, modifier: Modifier = Modifier.size(13.dp)) {
    Canvas(modifier) {
        val s = size.minDimension / 14f
        val stroke = Stroke(width = 1.3f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawRoundRect(
            color = color,
            topLeft = Offset(4.75f * s, 0.75f * s),
            size = Size(8.5f * s, 8.5f * s),
            cornerRadius = CornerRadius(2f * s),
            style = stroke,
        )
        val path = Path().apply {
            moveTo(9.25f * s, 11.4f * s)
            lineTo(9.25f * s, 12.25f * s)
            quadraticTo(9.25f * s, 13.25f * s, 8.25f * s, 13.25f * s)
            lineTo(1.75f * s, 13.25f * s)
            quadraticTo(0.75f * s, 13.25f * s, 0.75f * s, 12.25f * s)
            lineTo(0.75f * s, 5.75f * s)
            quadraticTo(0.75f * s, 4.75f * s, 1.75f * s, 4.75f * s)
            lineTo(2.6f * s, 4.75f * s)
        }
        drawPath(path, color, style = stroke)
    }
}
