/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.mark

import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import kotlin.math.roundToInt

/** The website's baked grain mask, supplied by the browser host for the welcome backdrop. */
val LocalWelcomeMarkAtlas = staticCompositionLocalOf<ImageBitmap?> { null }

// From the RoundTable docs at d53d0ac. Use the full-strength alpha from
// dist/mark-glyphs-purple.png uniformly across the backdrop.
// Glyphs are padded and baked at 2×, with separate bands for weights 400, 500, and 700.
private const val ATLAS_CHARACTERS = "\",./123456789:[]abcdefgiklmnopqrstuvwxyz{}"
private const val ATLAS_COLUMNS = 7
private const val BAND_ROWS = 6
private const val PADDING = 24
private const val ROW_PITCH = 20f
private val glyphSize = IntSize(64, 72)

internal fun DrawScope.drawGrainMark(
    atlas: ImageBitmap,
    frame: RoundtableMarkFrame,
    origin: Offset,
    columnPitch: Float,
    rowPitch: Float,
    ring: Color,
    dots: Color,
    hot: Color,
) {
    val scale = rowPitch / ROW_PITCH
    val atlasColumnPitch = columnPitch / scale
    withTransform({
        translate(origin.x, origin.y)
        scale(scale, scale, pivot = Offset.Zero)
    }) {
        drawGrainRows(atlas, frame.ringRows, band = 0, ring, atlasColumnPitch)
        drawGrainRows(atlas, frame.dotRows, band = 1, dots, atlasColumnPitch)
        drawGrainRows(atlas, frame.hotRows, band = 2, hot, atlasColumnPitch)
    }
}

private fun DrawScope.drawGrainRows(
    atlas: ImageBitmap,
    rows: List<String>,
    band: Int,
    color: Color,
    columnPitch: Float,
) {
    val tint = ColorFilter.tint(color)
    for ((rowIndex, row) in rows.withIndex()) {
        val y = (rowIndex * ROW_PITCH).roundToInt() - PADDING
        for ((column, char) in row.withIndex()) {
            if (char == ' ') continue
            val index = ATLAS_CHARACTERS.indexOf(char)
            if (index < 0) continue
            drawImage(
                image = atlas,
                srcOffset = IntOffset(
                    (index % ATLAS_COLUMNS) * glyphSize.width,
                    (band * BAND_ROWS + index / ATLAS_COLUMNS) * glyphSize.height,
                ),
                srcSize = glyphSize,
                dstOffset = IntOffset((column * columnPitch).roundToInt() - PADDING, y),
                dstSize = glyphSize,
                colorFilter = tint,
            )
        }
    }
}
