/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.shell

import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.isSpecified

/**
 * The two renderings of the one adaptive `RoundtableApp` (DESKTOP_SYNTHESIS §1.1 / §3).
 *
 * - [PHONE]: the design's mobile frame — the 720 dp column with 24 dp gutters, the bottom tab
 *   bar, 44×44 chevrons. What every Android phone and the desktop `mobile` window mode render.
 * - [WIDE]: the design's `DESKTOP & TABLET · 1180×788` frame — the sidebar + top bar shell on the
 *   wallet, full-bleed two-column stages elsewhere, text back links.
 */
enum class RoundtableLayout { PHONE, WIDE }

/**
 * The narrowest window that renders [RoundtableLayout.WIDE]: sidebar 264 + the design's narrowest
 * content column (560) + ~2 × 38 dp of breathing room. Below it the phone layout (which already
 * centres a 720 dp column) is the correct rendering; the desktop `desktop` window minimum sits
 * above it and the `mobile` window mode (480) stays on the phone path.
 */
val WideLayoutMinWidth: Dp = 900.dp

/**
 * The layout for a root width: [RoundtableLayout.WIDE] from [WideLayoutMinWidth] up. An
 * unspecified or infinite width (a root measured without a bound) is not a window width and
 * renders the phone layout, the rendering that is correct at any width.
 */
fun roundtableLayoutFor(maxWidth: Dp): RoundtableLayout = when {
    !maxWidth.isSpecified || maxWidth == Dp.Infinity -> RoundtableLayout.PHONE
    maxWidth >= WideLayoutMinWidth -> RoundtableLayout.WIDE
    else -> RoundtableLayout.PHONE
}

/**
 * The layout the current subtree renders. Defaults to [RoundtableLayout.PHONE] so a screen
 * composed on its own (the UI tests' bare `MaterialTheme {}` roots included) keeps the phone
 * rendering; `RoundtableApp` resolves the real value once at its root through
 * [ProvideRoundtableLayout].
 */
/** A host can select a layout explicitly without replacing the root composition. */
val LocalRoundtableLayoutOverride = staticCompositionLocalOf<RoundtableLayout?> { null }

/** Unobscured window geometry in logical points; keyboards and safe-area padding are excluded. */
fun appleRoundtableLayoutFor(isTablet: Boolean, width: Float, height: Float): RoundtableLayout =
    if (isTablet && width.isFinite() && height.isFinite() && height > 0 && width > height && width >= WideLayoutMinWidth.value)
        RoundtableLayout.WIDE else RoundtableLayout.PHONE

val LocalRoundtableLayout = staticCompositionLocalOf { RoundtableLayout.PHONE }

/** The current [RoundtableLayout]. */
val roundtableLayout: RoundtableLayout
    @Composable
    @ReadOnlyComposable
    get() = LocalRoundtableLayout.current

/**
 * Resolves [LocalRoundtableLayout] from the root's own width (one [BoxWithConstraints], filling
 * its parent) and provides it to [content]. Wrap the app root in it; nothing else needs to
 * measure.
 */
@Composable
fun ProvideRoundtableLayout(
    modifier: Modifier = Modifier,
    layoutOverride: RoundtableLayout? = LocalRoundtableLayoutOverride.current,
    content: @Composable () -> Unit,
) {
    BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        val layout = layoutOverride ?: roundtableLayoutFor(maxWidth)
        CompositionLocalProvider(LocalRoundtableLayout provides layout, content = content)
    }
}
