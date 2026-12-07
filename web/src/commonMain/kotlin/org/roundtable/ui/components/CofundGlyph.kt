package org.roundtable.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathOperation
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp

/** Monochrome mark from https://getcofund.com/cofund-logo.svg, including its cutout. */
@Composable
internal fun CofundGlyph(tint: Color) {
    val mark = remember {
        fun path(data: String) = PathParser().parsePathString(data).toPath()
        val body = Path.combine(PathOperation.Union, path(OUTER), path(INNER))
        Path.combine(PathOperation.Difference, body, path(CUTOUT))
    }
    Canvas(Modifier.size(width = 13.25.dp, height = 16.dp)) {
        scale(size.width / 149f, size.height / 180f, pivot = Offset.Zero) { drawPath(mark, tint) }
    }
}

private const val CUTOUT = "M148.112 76.4141H80.6045C79.2225 76.4141 78.1018 77.5341 78.1016 78.916V113.146C78.1016 114.529 79.2223 115.649 80.6045 115.649H148.112V144.507L80.2744 143.896C78.8805 143.883 77.7447 145.011 77.749 146.405L77.8525 179.494C65.8866 178.389 54.5723 175.538 44.3594 170.965V47.793C44.3594 46.4108 45.4801 45.29 46.8623 45.29H148.112V76.4141Z"

private const val OUTER = "M148.114 180V0H91.5429C41.4 0 0 30.6 0 90C0 149.4 41.4 180 91.5429 180H148.114ZM118.543 153.514H93.6C61.2 153.514 30.8571 136.029 30.8571 90C30.8571 43.9714 61.2 26.2286 93.6 26.2286H118.543V153.514Z"

private const val INNER = "M21.2115 51.4288C21.2115 33.6768 35.6023 19.2859 53.3543 19.2859H101.569C119.321 19.2859 133.711 33.6768 133.711 51.4288V131.786C133.711 149.538 119.321 163.929 101.569 163.929H53.3543C35.6023 163.929 21.2115 149.538 21.2115 131.786V51.4288Z"
