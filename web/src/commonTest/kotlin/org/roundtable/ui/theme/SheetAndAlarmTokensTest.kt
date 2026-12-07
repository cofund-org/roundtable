package org.roundtable.ui.theme

import androidx.compose.ui.graphics.Color
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * What the sheet and alarm tokens have to be true of, rather than what hex they happen to be.
 *
 * The design keeps three overlay recipes (design/RoundTable Wallet.dc.html 431, 1850, 1934) and the
 * port had collapsed them onto the file picker's. The picker's scrim is a percentage of `page`,
 * which in the light theme is a light wash over a light ground and barely dims anything; the sheets
 * ask for `--sheetScrim`, a dark dimmer in *both* themes. These are the properties that made the
 * difference visible, so they are the ones worth pinning.
 */
class SheetAndAlarmTokensTest {
    private fun luminance(c: Color): Float = 0.2126f * c.red + 0.7152f * c.green + 0.0722f * c.blue

    /** `src` at its own alpha composited over the opaque `dst`. */
    private fun over(src: Color, dst: Color): Color {
        val a = src.alpha
        return Color(
            red = src.red * a + dst.red * (1f - a),
            green = src.green * a + dst.green * (1f - a),
            blue = src.blue * a + dst.blue * (1f - a),
        )
    }

    /**
     * A dimmer, not a tint: the scrim's own colour has to be darker than the page under it, and
     * compositing it has to take a visible share of that page's light away. The share is relative
     * because the two grounds are three decades apart in luminance (#0A0A0A against #F3F1EC), so an
     * absolute drop would be unreachable in the dark theme and trivial in the light one.
     */
    @Test fun theSheetScrimDarkensThePageInBothThemes() {
        for (colors in listOf(RoundtableDarkColors, RoundtableLightColors)) {
            val plain = luminance(colors.page)
            val opaqueScrim = luminance(colors.sheetScrim.copy(alpha = 1f))
            assertTrue(
                opaqueScrim < plain,
                "sheetScrim must be darker than the page (isDark=${colors.isDark}): $opaqueScrim vs $plain",
            )
            val dimmed = luminance(over(colors.sheetScrim, colors.page))
            assertTrue(
                dimmed <= plain * 0.8f,
                "sheetScrim must take at least a fifth of the page's light (isDark=${colors.isDark}): " +
                    "$dimmed vs $plain",
            )
        }
    }

    /**
     * The picker's own scrim is the one that does not, in the light theme — which is why the sheets
     * may not borrow it. If this ever stops being true the design has changed `--page`, and the
     * three recipes should be re-read before anything is "simplified" back together.
     */
    @Test fun thePickerScrimIsNotADimmerInTheLightTheme() {
        val colors = RoundtableLightColors
        val washed = luminance(over(colors.page(62), colors.bg))
        assertTrue(washed > 0.8f, "page 62% over a light ground is a wash, not a dimmer: $washed")
    }

    /** `--sheet` lifts the sheet off the panel plane in dark; in light the design makes them equal. */
    @Test fun theSheetGroundIsItsOwnPlaneOnlyInTheDarkTheme() {
        assertNotEquals(RoundtableDarkColors.panel, RoundtableDarkColors.sheet)
        assertEquals(RoundtableLightColors.panel, RoundtableLightColors.sheet)
    }

    /**
     * The wide device rail paints [RoundtableColors.sheet], not `--glass`. Glass is 72%/82% alpha
     * for a backdrop blur we cannot draw; without the frost that is a hole. Sheet is opaque in
     * both themes.
     */
    @Test fun theSheetGroundThatPaintsTheWideRailIsOpaque() {
        assertEquals(1f, RoundtableDarkColors.sheet.alpha)
        assertEquals(1f, RoundtableLightColors.sheet.alpha)
        assertTrue(RoundtableLightColors.glass.alpha < 1f)
        assertTrue(RoundtableDarkColors.glass.alpha < 1f)
    }

    /** The alarm block reads as a block: its ground is not the page, and its rule is not its ground. */
    @Test fun theAlarmBlockIsSeparableFromItsSurroundings() {
        for (colors in listOf(RoundtableDarkColors, RoundtableLightColors)) {
            assertNotEquals(colors.bg, colors.alarmBg, "isDark=${colors.isDark}")
            assertNotEquals(colors.surf, colors.alarmBg, "isDark=${colors.isDark}")
            assertNotEquals(colors.alarmBg, colors.alarmRule, "isDark=${colors.isDark}")
        }
    }

    /**
     * `--alarm` earns its place only in the light theme: the design sets it to the same hex as
     * `--dead` in dark and to a deeper red in light. Recording that here keeps the next reader from
     * deleting it as a duplicate after looking at one theme.
     */
    @Test fun alarmSplitsFromDeadOnlyInTheLightTheme() {
        assertEquals(RoundtableDarkColors.dead, RoundtableDarkColors.alarm)
        assertNotEquals(RoundtableLightColors.dead, RoundtableLightColors.alarm)
        assertTrue(
            luminance(RoundtableLightColors.alarm) < luminance(RoundtableLightColors.dead),
            "the light-theme alarm red is the deeper of the two",
        )
    }
}
