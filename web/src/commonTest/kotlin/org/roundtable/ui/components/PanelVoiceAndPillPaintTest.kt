/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.components

import androidx.compose.ui.graphics.Color
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableDarkColors
import org.roundtable.ui.theme.RoundtableLightColors

/**
 * Two colour decisions the composables make that no presentation test can see, because the model
 * carries words and the composable chooses what to paint them in. Both were wrong in a way a render
 * shows and a string assertion does not.
 */
class PanelVoiceAndPillPaintTest {
    /**
     * A disabled label has to invert with the theme, so it is always the theme's own ink at an
     * alpha. A literal white cannot: it is the enabled destructive pill's foreground, and it is the
     * one colour in the pill family that means "this is still live".
     */
    @Test fun aDisabledPillLabelIsTheThemesInkAndNeverALiteralWhite() {
        for (colors in listOf(RoundtableDarkColors, RoundtableLightColors)) {
            val label = disabledPillPaint(colors).label
            assertEquals(opaque(colors.ink), opaque(label), "isDark=${colors.isDark}")
            assertTrue(label.alpha < 1f, "a disabled label is a fraction of ink (isDark=${colors.isDark})")
            assertNotEquals(Color.White, label, "isDark=${colors.isDark}")
        }
        // The light theme is where holding the white went wrong, so say what it cost. A label
        // lighter than its own ground is a lit label, which is what "enabled" looks like here.
        val light: RoundtableColors = RoundtableLightColors
        val whiteOnTheOldRed = luminance(over(light.dead(35), light.bg))
        assertTrue(
            luminance(Color.White) > whiteOnTheOldRed,
            "the enabled white sat above its own ground: $whiteOnTheOldRed",
        )
        val paint = disabledPillPaint(light)
        val ground = over(paint.fill, light.bg)
        assertTrue(
            luminance(over(paint.label, ground)) < luminance(ground),
            "the disabled label reads as ink on its ground, not as a lit label",
        )
    }

    private fun opaque(c: Color) = Color(c.red, c.green, c.blue)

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
}
