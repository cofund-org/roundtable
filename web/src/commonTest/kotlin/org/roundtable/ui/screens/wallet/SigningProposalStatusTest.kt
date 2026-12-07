/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import org.roundtable.RoundtableMotionDirection
import org.roundtable.RoundtableMotionPhase
import org.roundtable.RoundtableMotionStatus
import org.roundtable.RoundtableMotionSummary
import org.roundtable.RoundtablePaymentDelivery
import org.roundtable.RoundtablePaymentDeliveryKind
import org.roundtable.RoundtablePaymentDeliveryPhase
import org.roundtable.RoundtableTallyStatus
import org.roundtable.RoundtableTallyWorkState
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class SigningProposalStatusTest {
    private val sending = RoundtablePaymentDelivery(
        RoundtablePaymentDeliveryKind.CONTRIBUTION, RoundtablePaymentDeliveryPhase.SHARING,
        relayCount = 3, minimumAcknowledgedRelays = 1, requiredMessages = 2, handedOffMessages = 1,
        workActive = true,
    )
    private val tally = RoundtableTallyStatus(
        revision = 1u, projectionPending = false, draft = null, work = RoundtableTallyWorkState.UNKNOWN,
        approved = true, prepared = true, signatureSaved = true, signatureQueued = true,
        signatureAccepted = false, completionKnown = false, inputs = 1, threshold = 2,
        displayManifest = null, displayGroup = null, signatures = 1,
        canApprove = false, canCheckSavedSignatures = true, sessions = emptyList(),
    )
    private val motion = RoundtableMotionSummary(
        "payment", RoundtableMotionDirection.PROPOSED_BY_YOU, "recipient", 20_000, 285,
        RoundtableMotionStatus(RoundtableMotionPhase.WAITING_FOR_OTHERS, true, 1, 2,
            null, 0, null, tally = tally),
        paymentDetailsAvailable = true, canApproveAndSign = false, localDelivery = sending,
    )

    @Test fun activeDeliveryStaysQuietUntilWorkStops() {
        assertEquals(
            SigningProposalStatus("Signature saved here", "Waiting for relay acknowledgment."),
            proposalSigningStatus(motion),
        )
        assertEquals(
            SigningProposalStatus("Signature delivery paused", "Your signature is saved on this device.", SigningWarningTone.CAUTION),
            proposalSigningStatus(motion.copy(localDelivery = sending.copy(workActive = false))),
        )
    }

    @Test fun blockedSigningTakesPrecedenceOverActiveDelivery() {
        val blocked = motion.copy(status = motion.status.copy(tally = tally.copy(work = RoundtableTallyWorkState.BLOCKED)))
        assertEquals(SigningWarningTone.BLOCKED, proposalSigningStatus(blocked)?.warning)
        assertEquals(SigningWarningTone.CAUTION, proposalSigningStatus(motion.copy(localDelivery = null))?.warning)
    }

    @Test fun terminalAndDeclineStatesIgnoreOldSignatureDelivery() {
        val paused = sending.copy(workActive = false)
        for (phase in listOf(RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED, RoundtableMotionPhase.CANNOT_COMPLETE)) {
            assertNull(proposalSigningStatus(motion.copy(status = motion.status.copy(phase = phase), localDelivery = paused)))
        }
        assertNull(proposalSigningStatus(motion.copy(localDelivery = paused.copy(kind = RoundtablePaymentDeliveryKind.DECLINE))))
        assertNull(proposalSigningStatus(motion.copy(status = motion.status.copy(tally = null))))
        val signed = motion.copy(status = motion.status.copy(tally = tally.copy(completionKnown = true)), localDelivery = paused)
        assertEquals(SigningProposalStatus("Payment fully signed"), proposalSigningStatus(signed))
    }
}
