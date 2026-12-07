/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.roundtable.RoundtableFormationProof
import org.roundtable.RoundtableMotionDirection
import org.roundtable.RoundtableMotionPhase
import org.roundtable.RoundtableMotionStatus
import org.roundtable.RoundtableMotionSummary
import org.roundtable.RoundtableMotionReviewFacts
import org.roundtable.RoundtableParticipantRole
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletIdentity
import org.roundtable.RoundtableWalletTransaction
import org.roundtable.WalletTab
import org.roundtable.ui.format.explorerTransactionLabel
import org.roundtable.ui.format.explorerTransactionUrl
import org.roundtable.ui.platform.formatProposalDate

class ActivityDetailPresentationTest {
    @Test fun transactionInspectionUsesOnlyAvailableVerifiedFacts() {
        val txid = "b".repeat(64)
        val activity = RoundtableWalletTransaction(txid, -82_742, 242, false, true, 200, confirmations = 6)
        val facts = RoundtableMotionReviewFacts(100_000, 17_258, 200, 500, true, 0)
        val motion = outgoingMotion(txid).copy(inspectionFacts = facts)
        assertEquals(facts, activityDetailPresentation(activity, motion).inspectionFacts)
        assertNull(activityDetailPresentation(activity, motion.copy(paymentDetailsAvailable = false)).inspectionFacts)
        assertNull(activityDetailPresentation(activity, null).inspectionFacts)
    }

    @Test fun pendingIncomingUsesOneStatusAndNoUnknownDepthMeter() {
        val activity = RoundtableWalletTransaction("a".repeat(64), 25_000, null, false, false, null)
        val model = activityDetailPresentation(activity, motion = null)
        assertEquals("Received", model.label)
        assertTrue(model.incoming)
        assertEquals("+", model.sign)
        assertEquals("25,000", model.figure)
        assertEquals("25,000 sats", model.amount)
        assertNull(model.networkFee)
        assertNull(model.totalDebit)
        assertNull(model.destinationAddress)
        assertNull(model.firstSeenAt)
        assertNull(model.confirmedAt)
        assertEquals("Pending confirmation", model.confirmationLine)
        assertNull(model.filledBars)
        assertFalse(model.confirmed)
    }

    @Test fun confirmedOutgoingUsesMotionAmountFeeAndRecipient() {
        val txid = "b".repeat(64)
        val activity = RoundtableWalletTransaction(txid, -82_742, 242, false, true, 1_788_870_000L, confirmations = 6)
        val model = activityDetailPresentation(activity, outgoingMotion(txid))
        assertEquals("Sent", model.label)
        assertFalse(model.incoming)
        assertEquals("−", model.sign)
        assertEquals("82,500", model.figure)
        assertEquals("82,500 sats", model.amount)
        assertEquals("242 sats", model.networkFee)
        assertEquals("82,742 sats", model.totalDebit)
        assertEquals("bcrt1qrecipient", model.destinationAddress)
        assertEquals("82,500 sats", model.destinationAmount)
        assertEquals("Confirmed", model.confirmationLine)
        assertEquals(6, model.filledBars)
        assertTrue(model.confirmed)
        assertTrue(!model.confirmedAt.isNullOrBlank())
        assertNull(model.firstSeenAt)
    }

    @Test fun confirmedRecipientComesFromTheWalletWithoutAProposal() {
        val tx = RoundtableWalletTransaction("b".repeat(64), -82_742, 242, false, true, 200,
            recipientAddress = "bcrt1qrecipient")
        val detail = activityDetailPresentation(tx, null)
        assertEquals("bcrt1qrecipient", detail.destinationAddress)
        assertEquals("82,500 sats", detail.destinationAmount)
        assertNull(activityDetailPresentation(tx.copy(recipientAddress = null), null).destinationAmount)
    }

    @Test fun confirmedWithoutACountDoesNotClaimSixConfirmations() {
        val activity = RoundtableWalletTransaction("c".repeat(64), 1_000, null, false, true, null)
        val model = activityDetailPresentation(activity, motion = null)
        assertNull(model.confirmedAt)
        assertEquals("Confirmed", model.confirmationLine)
        assertNull(model.filledBars)
    }

    @Test fun walletDepthAdvancesEvenWhenTheProposalCountStaysAtZero() {
        val txid = "f".repeat(64)
        val motion = outgoingMotion(txid).let { it.copy(status = it.status.copy(confirmations = 0)) }
        for (depth in listOf(1, 2, 6, 40)) {
            val activity = RoundtableWalletTransaction(txid, -82_742, 242, false, true, 200, confirmations = depth)
            val model = activityDetailPresentation(activity, motion)
            assertEquals(minOf(depth, 6), model.filledBars)
            assertEquals(if (depth >= 6) "Confirmed" else "$depth of 6 confirmations", model.confirmationLine)
        }
    }

    @Test fun selfTransferAmountAndFeeRemainSeparateWithoutAProposal() {
        val tx = RoundtableWalletTransaction("c".repeat(64), -309, 309, true, true, 300,
            confirmations = 1, selfTransferSats = 30_000, firstSeenSeconds = 200)
        val detail = activityDetailPresentation(tx, null)
        assertEquals("30,000 sats", detail.amount)
        assertEquals("309 sats", detail.networkFee)
        assertEquals("", detail.sign)
        assertEquals(formatProposalDate(200), detail.firstSeenAt)
        assertEquals(formatProposalDate(300), detail.confirmedAt)
        assertEquals("Amount unavailable", activityDetailPresentation(tx.copy(selfTransferSats = null), null).amount)
    }

    @Test fun incomingHistoryHasDepthWithoutAMatchingProposal() {
        val activity = RoundtableWalletTransaction("a".repeat(64), 1_000, null, false, true, 200, confirmations = 27)
        val model = activityDetailPresentation(activity, null)
        assertEquals("Confirmed", model.confirmationLine)
        assertEquals(6, model.filledBars)
    }

    @Test fun unknownWalletDepthDoesNotUseAStaleProposalCount() {
        val txid = "b".repeat(64)
        for (depth in listOf(null, 0, -1)) {
            val activity = RoundtableWalletTransaction(txid, -82_742, 242, false, true, 200, confirmations = depth)
            val model = activityDetailPresentation(activity, outgoingMotion(txid))
            assertEquals("Confirmed", model.confirmationLine)
            assertNull(model.filledBars)
        }
    }

    @Test fun reorgUsesWalletHistoryEvenWhileTheProposalStillSaysConfirmed() {
        val txid = "b".repeat(64)
        val activity = RoundtableWalletTransaction(txid, -82_742, 242, false, true, 200, confirmations = 2)
        val model = activityDetailPresentation(activity, outgoingMotion(txid))
        assertEquals("2 of 6 confirmations", model.confirmationLine)
        assertEquals(2, model.filledBars)
        val pending = activityDetailPresentation(activity.copy(confirmed = false, confirmations = 0), outgoingMotion(txid))
        assertEquals("Pending confirmation", pending.confirmationLine)
        assertNull(pending.confirmedAt)
        assertEquals(formatProposalDate(200), pending.firstSeenAt)
        assertEquals(0, pending.filledBars)
    }

    @Test fun matchingMotionPrefersTheBroadcastTransactionId() {
        val txid = "d".repeat(64)
        val motion = outgoingMotion(txid).copy(id = "motion-id")
        val snapshot = wallet(motions = listOf(motion))
        assertEquals(motion, activityMatchingMotion(snapshot, txid))
        assertEquals(motion, activityMatchingMotion(snapshot, "motion-id"))
        assertNull(activityMatchingMotion(snapshot, "missing"))
    }

    @Test fun explorerIsHiddenOnRegtestAndNamedOnMutinynet() {
        val txid = "e".repeat(64)
        assertNull(explorerTransactionUrl("regtest", txid))
        assertNull(explorerTransactionLabel("regtest"))
        assertEquals("https://mutinynet.com/tx/$txid", explorerTransactionUrl("mutinynet", txid))
        assertEquals("Open in Mutinynet", explorerTransactionLabel("Mutinynet"))
        assertEquals("https://mempool.space/signet/tx/$txid", explorerTransactionUrl("signet", txid))
        assertEquals("Open in explorer", explorerTransactionLabel("signet"))
        assertNull(explorerTransactionUrl("mutinynet", ""))
    }

    private fun outgoingMotion(txid: String) = RoundtableMotionSummary(
        id = txid,
        direction = RoundtableMotionDirection.PROPOSED_BY_YOU,
        recipientAddress = "bcrt1qrecipient",
        amountSats = 82_500,
        feeSats = 242,
        status = RoundtableMotionStatus(
            phase = RoundtableMotionPhase.CONFIRMED,
            signedByThisDevice = true,
            signaturesCollected = 2,
            signaturesRequired = 2,
            transactionId = txid,
            confirmations = 6,
            failure = null,
        ),
        paymentDetailsAvailable = true,
        canApproveAndSign = false,
    )

    private fun wallet(motions: List<RoundtableMotionSummary>) = RoundtableSnapshot.Wallet(
        runtimeNotice = "",
        role = RoundtableParticipantRole.FOUNDER,
        selectedTab = WalletTab.WALLET,
        threshold = 2,
        participantCount = 3,
        confirmedBalanceSats = 0,
        pendingBalanceSats = 0,
        receiveAddress = "bcrt1qwallet",
        identity = RoundtableWalletIdentity(
            "wallet-a", "external", "internal", RoundtableFormationProof.Member("draft"),
        ),
        motions = motions,
    )
}
