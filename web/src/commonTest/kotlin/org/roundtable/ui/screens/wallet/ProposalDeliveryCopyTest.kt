package org.roundtable.ui.screens.wallet

import org.roundtable.*
import kotlin.test.Test
import kotlin.test.assertEquals

class ProposalDeliveryCopyTest {
    private val shipping = RoundtablePaymentDelivery(
        RoundtablePaymentDeliveryKind.CONTRIBUTION, RoundtablePaymentDeliveryPhase.SHARING,
        relayCount = 2, minimumAcknowledgedRelays = 0, requiredMessages = 1, handedOffMessages = 0,
        workActive = true,
    )
    private val proposal = RoundtableMotionSummary(
        "payment", RoundtableMotionDirection.PROPOSED_BY_YOU, "recipient", 20_000, 285,
        RoundtableMotionStatus(RoundtableMotionPhase.WAITING_FOR_OTHERS, true, 1, 2, null, 0, null),
        paymentDetailsAvailable = true, canApproveAndSign = false,
        localDelivery = shipping,
    )

    @Test fun deliveryHasOneShortStatusAndKeepsTheProposalTitle() {
        assertEquals("PROPOSAL", proposalCardKicker(proposal).text)
        for (kind in RoundtablePaymentDeliveryKind.entries) {
            for (active in listOf(true, false)) {
                val delivery = shipping.copy(kind = kind, workActive = active)
                val subject = if (kind == RoundtablePaymentDeliveryKind.CONTRIBUTION) "Signature" else "Decline"
                val state = if (active) "pending" else "paused"
                val status = motionStatusLabel(proposal.copy(localDelivery = delivery))
                assertEquals("$subject saved · delivery $state", status)
                assertEquals(status, delivery.noticeText())
            }
        }
    }

    @Test fun confirmedPaymentTakesPrecedenceOverStaleDelivery() {
        val mined = proposal.copy(status = proposal.status.copy(
            phase = RoundtableMotionPhase.CONFIRMED, confirmations = 1,
        ))
        assertEquals("Confirmed · 1 confirmation", motionStatusLabel(mined))
        assertEquals("CONFIRMED", proposalCardKicker(mined).text)
    }
}
