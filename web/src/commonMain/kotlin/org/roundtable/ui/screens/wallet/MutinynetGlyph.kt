/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import org.roundtable.ui.theme.roundtableColors

/** The pixel artwork supplied with design-9's Mutinynet explorer link. */
@Composable
internal fun MutinynetGlyph(modifier: Modifier = Modifier) {
    val ink = roundtableColors.ink
    val path = remember { PathParser().parsePathString(MUTINYNET_PATH).toPath() }
    Canvas(modifier) {
        scale(size.width / 36f, size.height / 30f, pivot = Offset.Zero) { drawPath(path, ink) }
    }
}

private const val MUTINYNET_PATH = "M32 0h3v1h-3zM29 1h3v1h-3zM33 1h3v1h-3zM29 2h3v1h-3zM33 2h3v1h-3zM29 3h1v1h-1zM28 4h2v1h-2zM27 5h3v1h-3zM4 6h10v1h-10zM26 6h4v1h-4zM3 7h3v1h-3zM9 7h6v1h-6zM26 7h4v1h-4zM3 8h3v1h-3zM9 8h6v1h-6zM26 8h4v1h-4zM1 9h3v1h-3zM11 9h6v1h-6zM24 9h6v1h-6zM1 10h3v1h-3zM11 10h6v1h-6zM24 10h6v1h-6zM1 11h2v1h-2zM11 11h6v1h-6zM24 11h6v1h-6zM1 12h7v1h-7zM9 12h9v1h-9zM23 12h7v1h-7zM1 13h7v1h-7zM9 13h9v1h-9zM22 13h8v1h-8zM1 14h7v1h-7zM9 14h3v1h-3zM14 14h4v1h-4zM21 14h3v1h-3zM26 14h4v1h-4zM3 15h3v1h-3zM9 15h3v1h-3zM14 15h6v1h-6zM21 15h2v1h-2zM26 15h4v1h-4zM3 16h3v1h-3zM9 16h3v1h-3zM14 16h6v1h-6zM21 16h2v1h-2zM26 16h4v1h-4zM9 17h3v1h-3zM14 17h9v1h-9zM26 17h4v1h-4zM9 18h3v1h-3zM15 18h6v1h-6zM26 18h4v1h-4zM9 19h3v1h-3zM15 19h6v1h-6zM26 19h4v1h-4zM9 20h3v1h-3zM15 20h6v1h-6zM26 20h4v1h-4zM9 21h3v1h-3zM17 21h3v1h-3zM26 21h6v1h-6zM9 22h3v1h-3zM17 22h3v1h-3zM26 22h6v1h-6zM9 23h2v1h-2zM17 23h3v1h-3zM26 23h6v1h-6zM9 24h2v1h-2zM26 24h6v1h-6zM9 25h2v1h-2zM26 25h6v1h-6zM9 26h2v1h-2zM26 26h6v1h-6zM0 27h3v1h-3zM8 27h1v1h-1zM26 27h6v1h-6zM0 28h3v1h-3zM8 28h1v1h-1zM26 28h6v1h-6zM1 29h7v1h-7zM27 29h6v1h-6z"
