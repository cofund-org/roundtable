/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.components

import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.PointerIcon
import androidx.compose.ui.input.pointer.pointerHoverIcon
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableDarkColors
import org.roundtable.ui.theme.RoundtableLightColors

/**
 * The desktop pointer states: the hand cursor that rides on clickability, and the five hover
 * families the design declares. Every decision is resolved by a function outside a composition
 * precisely so it can be read here — a hover is otherwise only visible to a person with a mouse.
 *
 * The last test is the one that matters on Android and iOS: it pins that with `hovered = false`
 * every resolver returns exactly what it returned before hover existed, so a touch user sees no
 * difference. Compose guarantees the `hovered = false` half itself — `InternalPointerEvent`
 * .activeHoverEvent is `changes[id]?.type == PointerType.Mouse`, and the Enter/Exit synthesis in
 * `HitPathTracker.Node.buildCache` sits behind it, so a finger produces no hover event on any
 * platform. This pins our half: that false is still the design's resting paint.
 */
class HoverAndCursorTest {
    private val themes: List<RoundtableColors> = listOf(RoundtableDarkColors, RoundtableLightColors)

    /** The design's complete `style-active` opacity set, across all 5,559 lines. */
    private val designPressAlphas = setOf(0.55f, 0.6f, 0.65f)

    /** The design's complete `style-hover` opacity set. `.7` and `.75` appear in no other role. */
    private val designHoverAlphas = setOf(0.65f, 0.7f, 0.75f)

    private fun Modifier.elements(): List<Modifier.Element> =
        foldIn(mutableListOf<Modifier.Element>()) { acc, element -> acc.apply { add(element) } }

    // ---- the cursor ----------------------------------------------------------------------------

    /**
     * The design's rule, verbatim: 233 `cursor:pointer` declarations, every one on a tag that also
     * has an `onClick`, and none on a tag without one. Ours is the same rule expressed once, so the
     * hand is a consequence of being clickable rather than of someone remembering.
     */
    @Test fun anEnabledClickTargetCarriesTheHandCursorAndNothingElse() {
        val hand = handCursor(enabled = true).elements()
        assertEquals(1, hand.size, "the hand is one modifier element, not a chain: $hand")
        assertEquals(Modifier.pointerHoverIcon(PointerIcon.Hand).elements(), hand)
    }

    /**
     * The design drops the hand itself when the target is not actionable — HTML 4573
     * `cursor: f.valid ? 'pointer' : 'default'` and HTML 4978
     * `cursor: dec || joined || sent ? 'default' : 'pointer'`. A disabled control gets no element at
     * all, not a Default one: leaving the node in place would override an ancestor's cursor.
     */
    @Test fun aDisabledClickTargetCarriesNoCursorAtAll() {
        assertEquals(emptyList(), handCursor(enabled = false).elements())
    }

    /** So the assertion above can fail: the hand is a specific icon, not any icon. */
    @Test fun theHandIsNotJustAnyCursor() {
        assertNotEquals(
            Modifier.pointerHoverIcon(PointerIcon.Default).elements(),
            handCursor(enabled = true).elements(),
        )
    }

    // ---- kind 1: the opacity step (31 of the design's 68 hover sites) --------------------------

    /**
     * A desktop click is a press *on top of* a hover. Chaining `pressAlpha` to `hoverAlpha` would
     * put two graphics layers on the node and multiply them — `.6 × .7 = .42`, a dimming the design
     * declares nowhere — so one modifier resolves both and the press wins.
     */
    @Test fun aPressedControlTakesItsPressValueAndNotTheProductOfBoth() {
        assertEquals(0.6f, interactionAlphaValue(pressed = true, hovered = true, 0.6f, 0.7f))
        assertNotEquals(0.42f, interactionAlphaValue(pressed = true, hovered = true, 0.6f, 0.7f))
    }

    @Test fun aHoveredControlTakesItsHoverValueAndAnUntouchedOneStaysOpaque() {
        assertEquals(0.7f, interactionAlphaValue(pressed = false, hovered = true, 0.6f, 0.7f))
        assertEquals(1f, interactionAlphaValue(pressed = false, hovered = false, 0.6f, 0.7f))
    }

    /**
     * `AlarmAction` and `PasteAction` share the design's bare-text pair: `.6` pressed (HTML 1101)
     * and `.7` hovered (HTML 2906, 859, 868). The two sets are disjoint apart from `.65`, so a
     * swapped pair is a design error this catches rather than a matter of taste.
     */
    @Test fun theBareTextActionUsesADesignPressValueAndADesignHoverValue() {
        assertTrue(
            BARE_TEXT_ACTION_PRESS_ALPHA in designPressAlphas,
            "$BARE_TEXT_ACTION_PRESS_ALPHA is not a `style-active` opacity the design declares",
        )
        assertTrue(
            BARE_TEXT_ACTION_HOVER_ALPHA in designHoverAlphas,
            "$BARE_TEXT_ACTION_HOVER_ALPHA is not a `style-hover` opacity the design declares",
        )
        assertTrue(
            BARE_TEXT_ACTION_PRESS_ALPHA < BARE_TEXT_ACTION_HOVER_ALPHA,
            "a press is the more emphatic state, so it may not dim less than a hover",
        )
    }

    // ---- kinds 2 and 3: tint to ink (17 sites) and tint to dead (8) ----------------------------

    /**
     * The largest hover family. A bare text link rests at ink 45% and goes to full ink under the
     * pointer — HTML 434 / 2244 "Close", 2285 / 2378 `‹ Back`, 3002 / 3286 / 3311 `‹ Wallet`.
     */
    @Test fun aTextLinkRestsDimAndLightsToInk() {
        for (colors in themes) {
            val tint = { lit: Boolean -> colors.textPill(lit = lit, danger = false) }
            assertEquals(colors.ink(45), tint(false), "isDark=${colors.isDark}")
            assertEquals(colors.ink, tint(true), "isDark=${colors.isDark}")
        }
    }

    /**
     * The second family, and the one the port had backwards. HTML 706 / 2500 "Reject this setup" and
     * 1760 / 1775 / 3459 / 3474 "Stop" hover to `var(--dead)`, not to ink. A plain text pill lit them
     * to ink, which says "this is the way on" about the one control that abandons the setup.
     */
    @Test fun aDestructiveTextLinkLightsToDeadAndNotToInk() {
        for (colors in themes) {
            assertEquals(colors.dead, colors.textPill(lit = true, danger = true), "isDark=${colors.isDark}")
            assertNotEquals(
                colors.textPill(lit = true, danger = false),
                colors.textPill(lit = true, danger = true),
                "a destructive link and an ordinary one may not light the same (isDark=${colors.isDark})",
            )
            // Resting, the two are the same link: only the lit state carries the warning.
            assertEquals(
                colors.textPill(lit = false, danger = false),
                colors.textPill(lit = false, danger = true),
                "isDark=${colors.isDark}",
            )
        }
    }

    @Test fun aDisabledTextLinkNeverLights() {
        for (colors in themes) {
            for (danger in listOf(false, true)) {
                assertEquals(
                    colors.ink(25),
                    textPillTint(colors, enabled = false, lit = true, emphasis = false, wide = false, danger = danger),
                    "danger=$danger isDark=${colors.isDark}",
                )
            }
        }
    }

    /**
     * HTML 3111, the Decline outline button on payment review: the design's only `style-hover` that
     * moves a border and a colour together, both to `var(--dead)`. It used to fire on press alone, so
     * the button reddened under a finger and stayed inert under a cursor — which on a desktop app is
     * every time it is used.
     */
    @Test fun theDestructiveOutlineRedensUnderAPointerAndNotOnlyUnderAFinger() {
        for (colors in themes) {
            val hoveredOnly = outlinePillPaint(colors, enabled = true, pressed = false, hovered = true, danger = true)
            assertEquals(PillOutline(label = colors.dead, border = colors.dead), hoveredOnly, "isDark=${colors.isDark}")
            val pressedOnly = outlinePillPaint(colors, enabled = true, pressed = true, hovered = false, danger = true)
            assertEquals(hoveredOnly, pressedOnly, "isDark=${colors.isDark}")
            val resting = outlinePillPaint(colors, enabled = true, pressed = false, hovered = false, danger = true)
            assertEquals(PillOutline(label = colors.ink, border = colors.ink(18)), resting, "isDark=${colors.isDark}")
        }
    }

    /** An outline pill with no `danger` is the same pill hovered or not: the design gives it none. */
    @Test fun anOrdinaryOutlinePillDoesNotRedden() {
        for (colors in themes) {
            assertEquals(
                outlinePillPaint(colors, enabled = true, pressed = false, hovered = false, danger = false),
                outlinePillPaint(colors, enabled = true, pressed = false, hovered = true, danger = false),
                "isDark=${colors.isDark}",
            )
        }
    }

    /** A disabled control affords nothing, so the pointer resting on it says nothing. */
    @Test fun aDisabledOutlinePillNeitherRedensNorTakesItsHoverBorder() {
        for (colors in themes) {
            val disabled = outlinePillPaint(
                colors, enabled = false, pressed = true, hovered = true, danger = true, hoverBorder = colors.ink(40),
            )
            val waiting = PillOutline(label = colors.ink(45), border = colors.ink(18))
            assertEquals(waiting, disabled, "isDark=${colors.isDark}")
        }
    }

    // ---- kinds 4 and 5: the border change (7 sites) and the background fill (5) ----------------

    /**
     * One resolver carries both surface families, because both are a colour swapped while the
     * pointer rests on an enabled target: HTML 989 / 2792 ink 20% → 40% on the browse card and
     * HTML 1862 accent 22% → 45% on the needs chip; HTML 2674 / 3338 ink 5% and 3492 `var(--surf3)`
     * as a fill.
     */
    @Test fun aHoverSurfaceAppliesOnlyWhileHoveredAndEnabled() {
        for (colors in themes) {
            val resting = colors.ink(18)
            val hover = colors.ink(40)
            assertEquals(hover, hoverTint(resting, hover, enabled = true, hovered = true), "isDark=${colors.isDark}")
            assertEquals(resting, hoverTint(resting, hover, enabled = true, hovered = false), "isDark=${colors.isDark}")
            assertEquals(resting, hoverTint(resting, hover, enabled = false, hovered = true), "isDark=${colors.isDark}")
        }
    }

    /** A component that declares no hover surface keeps the one it is painted with. */
    @Test fun aComponentWithNoHoverSurfaceIsUnchangedByTheChange() {
        for (colors in themes) {
            assertEquals(
                colors.surf,
                hoverTint(colors.surf, hover = null, enabled = true, hovered = true),
                "isDark=${colors.isDark}",
            )
        }
    }

    // ---- the platform guarantee ----------------------------------------------------------------

    /**
     * Android and iOS. Compose emits a hover interaction only for `PointerType.Mouse`, so on a touch
     * screen every resolver here is asked with `hovered = false` — and this pins that the answer is
     * then byte-for-byte the paint the app already shipped. A hover state that changed anything at
     * `hovered = false` would be a visual regression on the two targets that cannot produce one.
     */
    @Test fun everyHoverStateIsInertWhenNothingIsHovering() {
        for (colors in themes) {
            val where = "isDark=${colors.isDark}"
            // Kind 1: the opacity step collapses to the press-only behaviour it replaced.
            assertEquals(1f, interactionAlphaValue(pressed = false, hovered = false, 0.6f, 0.7f), where)
            assertEquals(0.6f, interactionAlphaValue(pressed = true, hovered = false, 0.6f, 0.7f), where)
            // Kinds 2 and 3: an unlit link is its resting ink, danger or not.
            assertEquals(colors.ink(45), colors.textPill(lit = false, danger = false), where)
            assertEquals(colors.ink(45), colors.textPill(lit = false, danger = true), where)
            // Kind 3 on the outline pill: the press still reddens, exactly as it did before.
            assertEquals(
                PillOutline(label = colors.dead, border = colors.dead),
                outlinePillPaint(colors, enabled = true, pressed = true, hovered = false, danger = true),
                where,
            )
            assertEquals(
                PillOutline(label = colors.ink, border = colors.ink(18)),
                outlinePillPaint(colors, enabled = true, pressed = false, hovered = false, danger = false),
                where,
            )
            // Kinds 4 and 5: a declared hover surface is simply not applied.
            assertEquals(colors.surf, hoverTint(colors.surf, colors.surf3, enabled = true, hovered = false), where)
            assertEquals(
                PillOutline(label = colors.ink, border = colors.ink(18)),
                outlinePillPaint(
                    colors, enabled = true, pressed = false, hovered = false, danger = false,
                    hoverBorder = colors.ink(40),
                ),
                where,
            )
        }
    }

    /** The default text-pill shape, so the tests above read as the thing they are testing. */
    private fun RoundtableColors.textPill(lit: Boolean, danger: Boolean): Color =
        textPillTint(this, enabled = true, lit = lit, emphasis = false, wide = false, danger = danger)
}
