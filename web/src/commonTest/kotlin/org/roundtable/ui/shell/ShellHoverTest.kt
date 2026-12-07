/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.shell

import androidx.compose.ui.graphics.Color
import org.roundtable.ui.components.backLinkColor
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableDarkColors
import org.roundtable.ui.theme.RoundtableLightColors

/**
 * The wide shell's four pointer states — the sidebar's table row and VIEW rows, the top bar's needs
 * chip and the stage's back link — each resolved outside a composition so it can be read here. The
 * shell is the one part of the app a desktop user is always looking at, so these are the hovers
 * that decide whether the window feels alive.
 *
 * The design declares all four (HTML 1824, 1838, 1862, and 2285 / 2378 / 2393 / 3002 / 3286 / 3311)
 * and declares nothing else in this lane, which is why there is no fifth case here.
 */
class ShellHoverTest {
    private val themes: List<RoundtableColors> = listOf(RoundtableDarkColors, RoundtableLightColors)

    /** HTML 1824: `style-hover="background: ink 4%"`, over a row that otherwise paints nothing. */
    @Test fun theSidebarTableRowFillsFaintlyUnderAPointer() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            assertEquals(colors.ink(4), sidebarTableRowBackground(colors, hovered = true), where)
            assertEquals(Color.Transparent, sidebarTableRowBackground(colors, hovered = false), where)
        }
    }

    /**
     * HTML 1838 hovers the row to `var(--ink)` and HTML 4408 paints the selected one `CREAM` — the
     * same colour, so a hovered row is a preview of the row it is about to become. The unselected
     * resting colour is the design's `ink 42%`.
     */
    @Test fun aViewRowLightsToTheColourSelectingItWouldGive() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            assertEquals(colors.ink(42), sidebarViewRowColor(colors, selected = false, hovered = false), where)
            assertEquals(colors.ink, sidebarViewRowColor(colors, selected = false, hovered = true), where)
            assertEquals(colors.ink, sidebarViewRowColor(colors, selected = true, hovered = false), where)
            assertEquals(
                sidebarViewRowColor(colors, selected = true, hovered = false),
                sidebarViewRowColor(colors, selected = false, hovered = true),
                where,
            )
        }
    }

    /**
     * HTML 1862: the chip's whole hover is `border-color: accent 45%`. Pinning the two percentages
     * matters more than pinning the shape — a border that moved to the label's full accent would
     * read as a second selected state in a bar that already has one.
     */
    @Test fun theNeedsChipBrightensItsBorderAndStopsShortOfFullAccent() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            assertEquals(colors.accent(22), needsChipBorder(colors, hovered = false), where)
            assertEquals(colors.accent(45), needsChipBorder(colors, hovered = true), where)
            assertNotEquals(colors.accent, needsChipBorder(colors, hovered = true), where)
        }
    }

    @Test fun theBackLinkAnswersBothAPointerAndAFinger() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            val link = { pressed: Boolean, hovered: Boolean -> backLinkColor(colors, true, pressed, hovered) }
            assertEquals(colors.ink(75), link(false, false), where)
            assertEquals(colors.ink, link(false, true), where)
            assertEquals(colors.ink, link(true, false), where)
        }
    }

    /** A disabled back link holds its resting colour at half alpha and never lights. */
    @Test fun aDisabledBackLinkNeverLights() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            val resting = colors.ink(75)
            val half = resting.copy(alpha = resting.alpha * 0.5f)
            assertEquals(half, backLinkColor(colors, enabled = false, pressed = true, hovered = true), where)
            assertNotEquals(colors.ink, backLinkColor(colors, enabled = false, pressed = false, hovered = true), where)
        }
    }

    /** Touch input keeps the resting paint and still gets press feedback. */
    @Test fun theShellKeepsItsRestingPaintOnATouchScreen() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            assertEquals(Color.Transparent, sidebarTableRowBackground(colors, hovered = false), where)
            assertEquals(colors.ink(42), sidebarViewRowColor(colors, selected = false, hovered = false), where)
            assertEquals(colors.ink, sidebarViewRowColor(colors, selected = true, hovered = false), where)
            assertEquals(colors.accent(22), needsChipBorder(colors, hovered = false), where)
            assertEquals(colors.ink(75), backLinkColor(colors, enabled = true, pressed = false, hovered = false), where)
            assertEquals(colors.ink, backLinkColor(colors, enabled = true, pressed = true, hovered = false), where)
        }
    }
}
