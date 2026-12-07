/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.roundtable.InvitationSeatSnapshot
import org.roundtable.InvitationSeatStatus
import org.roundtable.RoundtableHostCapabilities
import org.roundtable.RoundtableInvitationQrPhase
import org.roundtable.RoundtableInvitationQrUiState
import org.roundtable.RoundtableInvitationScannerPhase
import org.roundtable.RoundtableInvitationScannerUiState
import org.roundtable.RoundtableInvitationSource
import org.roundtable.RoundtableSnapshot

class InvitationQrUiContractTest {
    private fun formation(status: InvitationSeatStatus) = RoundtableSnapshot.CreatorFormation(
        runtimeNotice = "",
        threshold = 2,
        participantCount = 3,
        admittedJoinCount = 0,
        seats = listOf(InvitationSeatSnapshot(3, status)),
        progressMessage = "",
    )

    @Test
    fun qrAffordanceRequiresBothHostCapabilityAndFormingShareability() {
        val supported = RoundtableHostCapabilities(canDisplayInvitationQr = true)
        val unsupported = RoundtableHostCapabilities()
        for (status in listOf(InvitationSeatStatus.READY_TO_SHARE, InvitationSeatStatus.SHARE_SHEET_OPENED,
            InvitationSeatStatus.CLAIM_STATUS_UNKNOWN)) {
            val row = formingSeats(formation(status)).single()
            assertTrue(row.canShowInvitationQr(supported), "$status should remain available")
            assertFalse(row.canShowInvitationQr(unsupported))
        }
        for (status in listOf(InvitationSeatStatus.CLAIMED, InvitationSeatStatus.NO_LONGER_AVAILABLE)) {
            assertFalse(formingSeats(formation(status)).single().canShowInvitationQr(supported))
        }
    }

    @Test
    fun sourceChangesOnlyTheReviewKicker() {
        assertEquals("INVITATION · OPENED FILE", invitationSourceKicker(RoundtableInvitationSource.FILE))
        assertEquals("INVITATION · SCANNED", invitationSourceKicker(RoundtableInvitationSource.QR))
        assertEquals("INVITATION", invitationSourceKicker(RoundtableInvitationSource.UNKNOWN))
    }

    @Test
    fun scannerCopyStatesLocalDecodeAndSubsequentRelayReview() {
        val copy = invitationScannerCopy(
            RoundtableInvitationScannerUiState(
                phase = RoundtableInvitationScannerPhase.COLLECTING,
                framesCollected = 2,
                frameCount = 4,
            ),
        )
        assertEquals("Reading invitation · 2 of 4 frames", copy.status)
        assertTrue(copy.detail.contains("decoded locally"))
        assertTrue(copy.detail.contains("review"))
        assertTrue(copy.detail.contains("invitation relays"))
        assertFalse(copy.detail.lowercase().contains("nothing is uploaded"))
    }

    @Test
    fun scannerSweepMatchesTheDesignKeyframes() {
        assertEquals(InvitationScannerSweepFrame(-1f, 0.2f), invitationScannerSweepFrame(0f))
        assertEquals(InvitationScannerSweepFrame(0f, 1f), invitationScannerSweepFrame(0.5f))
        assertEquals(InvitationScannerSweepFrame(1f, 0.2f), invitationScannerSweepFrame(1f))
    }

    @Test
    fun founderProgressContainsNoFrameContentOrTransferIdentifier() {
        val single = RoundtableInvitationQrUiState(3, RoundtableInvitationQrPhase.READY, frameCount = 1)
        val multipart = RoundtableInvitationQrUiState(3, RoundtableInvitationQrPhase.READY, frameIndex = 1, frameCount = 4)
        assertEquals("Invitation code ready", invitationQrProgressLabel(single))
        assertEquals("Frame 2 of 4", invitationQrProgressLabel(multipart))
        assertEquals("Preparing invitation code", invitationQrProgressLabel(RoundtableInvitationQrUiState(3)))
    }

    @Test
    fun qrCapabilitiesDefaultOff() {
        val capabilities = RoundtableHostCapabilities()
        assertFalse(capabilities.canDisplayInvitationQr)
        assertFalse(capabilities.canScanInvitationQr)
    }
}
