/*
 * Adapted from Padawan Wallet concepts under the Apache License 2.0.
 * See THIRD_PARTY_LICENSES.md for source attribution.
 */
package org.roundtable.ui

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import org.roundtable.ui.platform.PlatformSystemBarAppearance
import org.roundtable.ui.theme.LocalRoundtableColors
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.forNetwork
import org.roundtable.ui.theme.LocalThemeColors
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.RoundtableDarkColors
import org.roundtable.ui.theme.RoundtableLightColors
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.ThemePreference
import org.roundtable.ui.theme.rememberThemePreference

/**
 * Monochrome + one accent (SYNTHESIS §4.1). The few Material widgets that remain read a colour
 * scheme bridged from the tokens; everything the port draws reads [LocalRoundtableColors].
 */
private fun bridgedColorScheme(c: RoundtableColors): ColorScheme {
    val base = if (c.isDark) darkColorScheme() else lightColorScheme()
    return base.copy(
        primary = c.ink,
        onPrimary = c.bg,
        primaryContainer = c.surf,
        onPrimaryContainer = c.ink,
        secondary = c.accent,
        onSecondary = c.bg,
        secondaryContainer = c.pend,
        onSecondaryContainer = c.ink,
        tertiary = c.good,
        onTertiary = c.bg,
        tertiaryContainer = c.good(15),
        onTertiaryContainer = c.ink,
        background = c.bg,
        onBackground = c.ink,
        surface = c.bg,
        onSurface = c.ink,
        surfaceVariant = c.surf,
        onSurfaceVariant = c.ink(55),
        surfaceContainer = c.surf,
        surfaceContainerLow = c.surf2,
        surfaceContainerHigh = c.surf3,
        surfaceContainerHighest = c.surf3,
        surfaceContainerLowest = c.bg,
        outline = c.ink(18),
        outlineVariant = c.ink(9),
        error = c.dead,
        onError = c.bg,
        // The design's warning surface is `alarmBg` behind `alarmRule` (HTML 864), not a wash of
        // the red itself.
        errorContainer = c.alarmBg,
        onErrorContainer = c.ink,
        scrim = c.scrim,
        // Tonal elevation blends surfaceTint over the surface; ink keeps that lift monochrome
        // instead of Material's purple wash (README principle 2: no tinted cards).
        surfaceTint = c.ink,
    )
}

private val bridgedTypography = Typography(
    displayLarge = RoundtableType.headline,
    displayMedium = RoundtableType.title34,
    displaySmall = RoundtableType.title32,
    headlineLarge = RoundtableType.title32,
    headlineMedium = RoundtableType.title30,
    headlineSmall = RoundtableType.title28,
    titleLarge = RoundtableType.headerTitle,
    titleMedium = RoundtableType.rowName16,
    titleSmall = RoundtableType.rowName15,
    bodyLarge = RoundtableType.body14,
    bodyMedium = RoundtableType.bodySub14,
    bodySmall = RoundtableType.bodySub13,
    labelLarge = RoundtableType.pill16,
    labelMedium = RoundtableType.pill13,
    labelSmall = RoundtableType.kicker,
)

private val shapes = Shapes(
    extraSmall = RoundedCornerShape(12.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(20.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

/**
 * The theme's colours for the network on screen ([forNetwork]), with Material's scheme bridged
 * again to match. The tree is the same for every network, so switching tables keeps its state.
 */
@Composable
fun ProvideNetworkColors(network: String, content: @Composable () -> Unit) {
    val base = roundtableColors
    val colors = remember(base, network) { base.forNetwork(network) }
    CompositionLocalProvider(LocalRoundtableColors provides colors, LocalThemeColors provides base) {
        MaterialTheme(colorScheme = bridgedColorScheme(colors), typography = bridgedTypography, shapes = shapes, content = content)
    }
}

/**
 * Resolves the persisted [ThemePreference] (Dark / Light / System, default System) to a token set,
 * provides it through [LocalRoundtableColors], and bridges a Material colour scheme and typography
 * for the Material widgets that remain. The platform keeps its window chrome (Android: system-bar
 * icon appearance and the window ground; the browser: the page around the canvas, which a phone's
 * browser shows behind its own bars) in step through [PlatformSystemBarAppearance]: with the
 * theme's ground, or the ground of a screen shown that paints its own ([ScreenGround]).
 */
@Composable
fun RoundtableTheme(content: @Composable () -> Unit) {
    val preference by rememberThemePreference()
    val systemDark = rememberRoundtableSystemDarkTheme()
    val dark = when (preference) {
        ThemePreference.SYSTEM -> systemDark
        ThemePreference.DARK -> true
        ThemePreference.LIGHT -> false
    }
    val colors = if (dark) RoundtableDarkColors else RoundtableLightColors

    val grounds = remember { ScreenGrounds() }
    val shown = grounds.shown.lastOrNull()
    PlatformSystemBarAppearance(shown?.dark ?: dark, shown?.background ?: colors.bg, shown?.mobileBackground ?: colors.bg)
    CompositionLocalProvider(LocalRoundtableColors provides colors, LocalScreenGrounds provides grounds) {
        MaterialTheme(
            colorScheme = bridgedColorScheme(colors),
            typography = bridgedTypography,
            shapes = shapes,
            content = content,
        )
    }
}

/**
 * Says that the calling screen paints its own [background] edge to edge (the invitation scanner's
 * black), so that while it is shown the platform's chrome matches it rather than the theme's
 * ground: Android's bar icons and window, and in a browser the page around the canvas, which a
 * phone's browser shows behind its own bars. [dark]: whether that ground is dark. The most
 * recently shown such screen wins; when it leaves, the chrome follows the theme again.
 */
@Composable
fun ScreenGround(dark: Boolean, background: Color, mobileBackground: Color = background) {
    val grounds = LocalScreenGrounds.current ?: return
    DisposableEffect(grounds, dark, background, mobileBackground) {
        val ground = ShownGround(dark, background, mobileBackground)
        grounds.shown += ground
        onDispose { grounds.shown -= ground }
    }
}

/** The grounds of the screens shown that paint their own, in the order they appeared. */
private class ScreenGrounds {
    val shown = mutableStateListOf<ShownGround>()
}

/** One screen's ground; each is its own entry, so two screens with the same ground both count. */
private class ShownGround(val dark: Boolean, val background: Color, val mobileBackground: Color)

private val LocalScreenGrounds = staticCompositionLocalOf<ScreenGrounds?> { null }
