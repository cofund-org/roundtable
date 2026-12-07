/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The pointer decisions the wallet screens make for themselves rather than inherit from a component.
 * Both are places where one composable stands for two elements of the design and those two elements
 * disagree, so a later reader could reasonably think the call sites ought to be made to match:
 *
 * - `ProposalCard` is the browser's row and the rail's card. The row dims and does not scale; the
 *   card scales and does not dim.
 * - the wallet balance is the phone's unit toggle and the wide frame's. The phone presses and does
 *   not light; the wide frame does both, at one value.
 *
 * Everything else these screens added is a value handed to a helper the foundation already tests (an
 * alpha, a lit colour, a `respondToPress = false`), and re-asserting those here would only restate
 * `interactionAlphaValue` and `interactionTint` back to themselves. The two back links gated to the
 * wide frame are of that kind: each passes `respondToHover = wide` to `InteractionSource.tint`, and
 * what `tint` then does with it is `HoverAndCursorTest`'s subject.
 *
 * What is NOT pinned here, and cannot be without a composition: that `ProposalCard` gives its value
 * to both ends of `interactionAlpha` rather than to `hoverAlpha`. That decision is argued where it
 * is made, in [proposalCardPointerAlpha]'s own comment.
 */
class WalletPointerStateTest {
    /** The design's complete `style-active` opacity set, across all 5,559 lines. */
    private val designPressAlphas = setOf(0.55f, 0.6f, 0.65f)

    /** The design's complete `style-hover` opacity set. `.7` and `.75` appear in no other role. */
    private val designHoverAlphas = setOf(0.65f, 0.7f, 0.75f)

    /**
     * HTML 1491 and 3292, the browse rows: `style-hover="opacity:.75"` and no `style-active`.
     * HTML 962 and 2765, the rail cards: `style-active="transform:scale(.99)"` and no `style-hover`.
     * The rail's dimming is absent rather than 1f under another name — the card gets no alpha layer
     * at all, and giving it one to match its sibling is exactly the uniformity the design withholds.
     */
    @Test fun aBrowseRowDimsUnderThePointerAndARailCardDoesNot() {
        assertEquals(0.75f, proposalCardPointerAlpha(browseRow = true))
        assertNull(proposalCardPointerAlpha(browseRow = false))
    }

    /**
     * `.75` is a hover value in the design and never a press one, so a later "correction" of it to
     * a `style-active` number would be reading the wrong half of the vocabulary — the mistake
     * `Pressable.kt`'s own note and `DESIGN_DEVIATIONS.md` X7 are about.
     */
    @Test fun theBrowseRowsDimmingIsAHoverValueAndNotAPressValue() {
        val dim = requireNotNull(proposalCardPointerAlpha(browseRow = true))
        assertTrue(dim in designHoverAlphas, "$dim is not one of the design's hover opacities")
        assertFalse(dim in designPressAlphas, "$dim is one of the design's press opacities")
    }

    /**
     * The same split run the other way, which is the half that is easy to leave ungated. HTML 962
     * and 2765 put `transform:scale(.99)` on the rail card and HTML 1491 and 3292 declare no
     * `style-active` on the browse row at all, so the row must not scale. Gating the alpha and not
     * the scale would enforce the design's asymmetry in one direction and undo it in the other —
     * and the scale is the half a finger can see, since a browse row's hover is inert on touch.
     */
    @Test fun aRailCardScalesOnPressAndABrowseRowDoesNot() {
        assertEquals(0.99f, proposalCardPressScale(browseRow = false))
        assertNull(proposalCardPressScale(browseRow = true))
    }

    /**
     * Each frame of the balance toggle gets the state its own design tag declares, and only that
     * one. HTML 848, the phone: `style-active="opacity:.6"`, no hover. HTML 2646, the wide frame:
     * `style-hover="opacity:.75"`, no active.
     *
     * The wide frame presses to its hover value deliberately — CSS keeps `:hover` through `:active`
     * — but the phone's `.6` is its own `style-active` and not a hover value read as one, which is
     * the mistake `Pressable.kt`'s note and `DESIGN_DEVIATIONS.md` X7 are about.
     */
    @Test fun theBalanceTogglePressesOnBothFramesAndLightsOnOnlyTheWideOne() {
        assertEquals(0.6f, balanceTogglePressAlpha(wide = false))
        assertEquals(1f, balanceToggleHoverAlpha(wide = false))
        assertEquals(0.75f, balanceTogglePressAlpha(wide = true))
        assertEquals(0.75f, balanceToggleHoverAlpha(wide = true))
    }

    /** The phone's press is a press value; the wide frame's pair is a hover value at both ends. */
    @Test fun theBalanceTogglesTwoFramesTakeTheirValuesFromTheRightVocabulary() {
        assertTrue(balanceTogglePressAlpha(wide = false) in designPressAlphas)
        assertFalse(balanceTogglePressAlpha(wide = false) in designHoverAlphas)
        assertTrue(balanceToggleHoverAlpha(wide = true) in designHoverAlphas)
        assertFalse(balanceToggleHoverAlpha(wide = true) in designPressAlphas)
    }
}
