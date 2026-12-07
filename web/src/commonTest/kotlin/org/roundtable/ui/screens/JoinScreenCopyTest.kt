/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.roundtable.RoundtableHostCapabilities
import org.roundtable.ui.components.interactionAlphaValue

/**
 * What the join screen is allowed to say, and how its one row responds to a pointer.
 *
 * The screen has no rendering test here — `:roundtable-ui`'s suite is pure logic — so its copy
 * lives in [JoinCopy] and is pinned from this side. Most of these tests are about words the screen
 * must **not** contain: the design offers a camera route this app does not have, names a file type
 * this app does not write, and promises a file association two of the three platforms lack — each
 * the kind of thing a later port back to the mockup would quietly reintroduce. The last one is the
 * mirror of that, a claim about this app rather than the design: opening an invitation reaches the
 * network, so the footer may not say it does not.
 */
class JoinScreenCopyTest {

    @Test fun theScreenSaysExactlyWhatWasAgreed() {
        assertEquals("Join a table", JoinCopy.Kicker)
        assertEquals("Open an invitation.", JoinCopy.Headline)
        assertEquals("A small signed file. It names one table and one seat in it.", JoinCopy.Body)
        assertEquals("A small signed file — or the QR code that carries the same invitation.", JoinCopy.BodyWithScanner)
        assertEquals("Load an invitation", JoinCopy.LoadKicker)
        assertEquals("Scan a QR code", JoinCopy.ScanQr)
        assertEquals("Scan with the camera", JoinCopy.ScanQrWide)
        assertEquals("Choose a file", JoinCopy.ChooseFile)
        assertEquals("Choose a file…", JoinCopy.ChooseFileWide)
        assertEquals("browse for a .seat invitation", JoinCopy.ChooseFileHint)
        assertEquals(
            "An invitation is a small .seat file. Opening one shows you the table and the " +
                "seat, and asks its relays whether the table is still open — nothing is joined " +
                "until you accept.",
            JoinCopy.Footer,
        )
        assertEquals(
            "QR frames are decoded locally. A completed invitation opens a review that checks the " +
                "invitation relays to see whether the table is still open — nothing is joined until you accept.",
            JoinCopy.FooterWithScanner,
        )
    }

    /**
     * The scan row is omitted, not disabled (`DESIGN_DEVIATIONS.md` B4), and nothing left on the
     * screen may hint at it — not a label, not a sub-label, not the body sentence the design writes
     * as "A small signed file — or the QR code that stands in for one." A screen that mentions a
     * camera it does not have is the same broken promise as a row that does nothing.
     */
    @Test fun unsupportedHostsOfferAndMentionNoScanner() {
        for (line in JoinCopy.visible(RoundtableHostCapabilities())) {
            for (banned in listOf("qr", "scan", "camera", "photo")) {
                assertFalse(line.lowercase().contains(banned), "\"$line\" mentions \"$banned\"")
            }
        }
    }

    @Test fun capableHostsOfferTheScannerAndTellTheTruthAboutRelayReview() {
        val visible = JoinCopy.visible(RoundtableHostCapabilities(canScanInvitationQr = true))
        assertTrue(visible.contains(JoinCopy.ScanQr))
        assertTrue(visible.contains(JoinCopy.ScanQrWide))
        assertTrue(visible.contains(JoinCopy.ScanQrDescription))
        assertTrue(JoinCopy.FooterWithScanner.contains("decoded locally"))
        assertTrue(JoinCopy.FooterWithScanner.contains("review"))
        assertTrue(JoinCopy.FooterWithScanner.contains("invitation relays"))
        assertFalse(JoinCopy.FooterWithScanner.contains("Nothing is uploaded"))
    }

    @Test fun everyExtensionNamedIsTheOneThisAppActuallyReads() {
        assertTrue(JoinCopy.Footer.contains(".seat"))
        assertTrue(JoinCopy.ChooseFileHint.contains(".seat"))
        for (line in JoinCopy.All) assertFalse(line.contains(".roundtable"), "\"$line\" names .roundtable")
    }

    /**
     * The footer must not repeat the design's file-association promise (HTML 189 / 1996). Android
     * registers the invitation MIME type; the desktop build declares no association and iOS no
     * document type, and both of those render this screen.
     */
    @Test fun theFooterPromisesNoFileAssociationThisAppDoesNotHave() {
        for (banned in listOf("claims the", "every platform", "Finder", "Explorer", "brings you straight here")) {
            assertFalse(JoinCopy.Footer.contains(banned), "the footer claims \"$banned\"")
        }
    }

    /**
     * Opening an invitation is not inert, and the footer is the last thing read before it happens.
     * Admission opens a review and the review observes: `V3RoundtableRepository`'s invitation loop
     * calls `observe()` about once a second, which drives a `NoticeSession` against the formation
     * relays named in the file — which is why the review's first status is
     * `RoundtableInvitationReviewStatus.CHECKING`, drawn as "Checking table status". A footer that
     * said opening *only* showed you something would be a privacy claim this app cannot keep.
     */
    @Test fun theFooterDoesNotCallOpeningInert() {
        assertTrue(JoinCopy.Footer.contains("relays"))
        for (footer in listOf(JoinCopy.Footer, JoinCopy.FooterWithScanner)) {
            for (banned in listOf("only shows", "nothing leaves", "without contacting", "stays on this device", "nothing is uploaded")) {
                assertFalse(footer.lowercase().contains(banned), "the footer claims \"$banned\"")
            }
        }
    }

    /**
     * HTML 182 `style-active="opacity:.6"` and 1990 `style-hover="opacity:.65"` — the phone's press
     * and the wide frame's hover, resolved in one layer so a pressed-and-hovered desktop row is
     * `.6` rather than the `.39` two chained layers would multiply to.
     */
    @Test fun theRowDimsToTheDesignsTwoOpacitiesAndNeverToTheirProduct() {
        assertEquals(0.6f, JoinRowPressedAlpha)
        assertEquals(0.65f, JoinRowHoveredAlpha)
        val alpha = { pressed: Boolean, hovered: Boolean ->
            interactionAlphaValue(pressed, hovered, JoinRowPressedAlpha, JoinRowHoveredAlpha)
        }
        assertEquals(1f, alpha(false, false))
        assertEquals(0.65f, alpha(false, true))
        assertEquals(0.6f, alpha(true, false))
        assertEquals(0.6f, alpha(true, true))
    }
}
