/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.ui.graphics.Color
import kotlin.test.Test
import kotlin.test.assertEquals
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableDarkColors
import org.roundtable.ui.theme.RoundtableLightColors

/**
 * The pointer states of the way in — welcome, tables, create, invitation, forming, consent.
 *
 * The design declares exactly three hovers in this lane that a component does not already carry:
 * the sidebar's table row (HTML 1824) and its new-table row (1833), and the connected-device
 * `Change` (289 / 530 / 2093 / 2336). The rest of the lane's targets either route through a kit
 * component that resolves its own hover — every pill, card and back link — or are drawn from a
 * design tag that declares no `style-hover` at all, and the two tests about what stays dark are as
 * load-bearing as the three about what lights: a hover invented for consistency's sake is a
 * difference between this app and the design that nobody wrote down.
 */
class EntryFormationHoverTest {
    private val themes: List<RoundtableColors> = listOf(RoundtableDarkColors, RoundtableLightColors)

    /** HTML 1824: `style-hover="background: ink 4%"` on a sidebar row that otherwise paints none. */
    @Test fun aSidebarTableRowFillsFaintlyUnderAPointer() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            val fill = tableRowBackground(colors, compact = true, selected = false, wide = true, hovered = true)
            assertEquals(colors.ink(4), fill, where)
            assertEquals(
                Color.Transparent,
                tableRowBackground(colors, compact = true, selected = false, wide = true, hovered = false),
                where,
            )
        }
    }

    /**
     * The same composable draws the phone switcher's row (HTML 1701) and the collection's own
     * (HTML 1662), and neither design tag carries a `style-hover` — 1662 carries a `style-active`
     * instead, which is a press and a different affordance. Only the frame tells them apart, so
     * this is the assertion that keeps the sidebar's fill from leaking onto the other two.
     *
     * "No fill" is literally none. HTML 4753 resolves the switcher row's background to `transparent`
     * unless it is the active table, and 1662 declares no background at all, so an unhovered row of
     * either kind must paint nothing — not the opaque `colors.bg`, which is invisible only where the
     * ground is `bg` and elsewhere is a plate (the switcher's `Sheet` ground is `colors.panel`).
     */
    @Test fun theSwitcherRowAndTheCollectionRowTakeNoFill() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            assertEquals(
                Color.Transparent,
                tableRowBackground(colors, compact = true, selected = false, wide = false, hovered = true),
                "the phone switcher row, $where",
            )
            assertEquals(
                Color.Transparent,
                tableRowBackground(colors, compact = false, selected = false, wide = true, hovered = true),
                "the collection row, $where",
            )
        }
    }

    /**
     * A selected sidebar row is already painted ink 5%, above the ink 4% the hover would give it,
     * so lighting it would dim it. It keeps its own tint under the pointer.
     */
    @Test fun aSelectedSidebarRowIsAlreadyBrighterThanTheHover() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            assertEquals(
                colors.ink(5),
                tableRowBackground(colors, compact = true, selected = true, wide = true, hovered = true),
                where,
            )
            assertEquals(
                tableRowBackground(colors, compact = true, selected = true, wide = true, hovered = false),
                tableRowBackground(colors, compact = true, selected = true, wide = true, hovered = true),
                where,
            )
        }
    }

    /** HTML 1833: `style-hover="color:var(--ink)"`, and no `style-active` to fold in with it. */
    @Test fun theSidebarNewTableRowLightsToInk() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            assertEquals(colors.ink(55), sidebarNewTableColor(colors, hovered = false), where)
            assertEquals(colors.ink, sidebarNewTableColor(colors, hovered = true), where)
        }
    }

    /**
     * All four `Change` links — HTML 289 / 530 / 2093 / 2336, one per frame — declare
     * `style-hover="opacity:.75"`. Pinning that literal is the whole of what can be checked without
     * a composition, and it is strictly the strongest check: `.75` is in the design's hover set and
     * in no other role, so any other value is either a `style-active` opacity or absent from the
     * design entirely. Asserting those two facts as well would only restate this one.
     *
     * What no test in this module can reach is that `CreateScreen` and `InvitationScreen` still
     * *apply* it — `commonTest` has no Compose UI harness, so a modifier on a screen is unobservable
     * and deleting either `.hoverAlpha(...)` call would keep the suite green. That gap is the
     * module's, not this constant's. `hoverAlpha` itself is covered in `HoverAndCursorTest`.
     */
    @Test fun theChangeLinkDimsByADesignHoverStep() {
        assertEquals(0.75f, CHANGE_SIGNER_HOVER_ALPHA)
    }

    /**
     * The Android and iOS guarantee, for this lane's own resolvers: with nothing hovering, each
     * returns the design's resting paint — ink 55% for the new-table row, and no fill at all for a
     * table row, on every frame. A touch screen produces no hover event — Compose synthesises
     * pointer Enter/Exit for a mouse alone — so this is the whole of what a finger can ever see
     * here. (`Change` dims through `hoverAlpha`, whose inert branch is pinned in
     * `HoverAndCursorTest`.)
     */
    @Test fun everyEntryHoverIsInertWhenNothingIsHovering() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            assertEquals(colors.ink(55), sidebarNewTableColor(colors, hovered = false), where)
            for (compact in listOf(false, true)) {
                for (wide in listOf(false, true)) {
                    assertEquals(
                        Color.Transparent,
                        tableRowBackground(colors, compact, selected = false, wide = wide, hovered = false),
                        "compact=$compact wide=$wide, $where",
                    )
                }
            }
        }
    }
}
