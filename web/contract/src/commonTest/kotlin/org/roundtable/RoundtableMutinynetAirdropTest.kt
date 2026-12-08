/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RoundtableMutinynetAirdropTest {
    private val synced = RoundtableWalletFreshness(RoundtableWalletSyncState.COMPLETE, 1uL, 1uL, 1uL, 1uL)

    /** A founder's new wallet: scanned, empty, never paid. */
    private val fresh = RoundtableSnapshot.Wallet(
        "", RoundtableParticipantRole.FOUNDER, WalletTab.WALLET, 2, 3,
        0, 0, "tb1qnew", RoundtableWalletIdentity("wallet", "external", "internal",
            RoundtableFormationProof.Member("draft")), transactions = emptyList(), walletFreshness = synced,
    )

    private val payment = RoundtableWalletTransaction("txid", 10_000, null, selfTransfer = false,
        confirmed = false, timestampSeconds = null)

    @Test fun aFoundersNewEmptyMutinynetWalletAsksForItsReceiveAddress() {
        assertEquals("tb1qnew", fresh.mutinynetAirdropAddress(mutinynet = true))
    }

    @Test fun noOtherNetworkAsks() {
        assertNull(fresh.mutinynetAirdropAddress(mutinynet = false))
    }

    @Test fun onlyTheFounderAsksSoATableIsPaidOnce() {
        assertNull(fresh.copy(role = RoundtableParticipantRole.INVITEE).mutinynetAirdropAddress(true))
    }

    @Test fun aWalletThatHasNotFinishedItsScanDoesNotAsk() {
        assertNull(fresh.copy(walletFreshness = null).mutinynetAirdropAddress(true))
        for (state in RoundtableWalletSyncState.entries - RoundtableWalletSyncState.COMPLETE) {
            assertNull(fresh.copy(walletFreshness = synced.copy(state = state)).mutinynetAirdropAddress(true))
        }
        // The legacy provider reports no history at all, which is not the same as an empty one.
        assertNull(fresh.copy(transactions = null).mutinynetAirdropAddress(true))
    }

    @Test fun aWalletThatWasEverPaidDoesNotAskAgain() {
        assertNull(fresh.copy(pendingBalanceSats = 10_000).mutinynetAirdropAddress(true))
        assertNull(fresh.copy(confirmedBalanceSats = 10_000).mutinynetAirdropAddress(true))
        // Spent down to nothing, as a restored founder seat may find it.
        assertNull(fresh.copy(transactions = listOf(payment)).mutinynetAirdropAddress(true))
        assertNull(fresh.copy(sentAwaitingActivity = listOf("txid")).mutinynetAirdropAddress(true))
    }

    @Test fun aTableThatIsNotAnOpenWalletDoesNotAsk() {
        assertNull(RoundtableSnapshot.Welcome("", false).mutinynetAirdropAddress(true))
        assertNull(fresh.copy(requiresReopen = true).mutinynetAirdropAddress(true))
        assertNull(fresh.copy(receiveAddress = "").mutinynetAirdropAddress(true))
    }

    private fun outcome(vararg answers: MutinynetAirdropAnswer) = MutinynetAirdropOutcome(answers.toList())

    @Test fun theSocketsWordsAreReadAndAnUnknownWordIsNoEvidence() {
        assertEquals(MutinynetAirdropAnswer.ACCEPTED, MutinynetAirdropAnswer.of("accepted"))
        assertEquals(MutinynetAirdropAnswer.REFUSED, MutinynetAirdropAnswer.of("refused"))
        assertEquals(MutinynetAirdropAnswer.UNANSWERED, MutinynetAirdropAnswer.of("unanswered"))
        assertEquals(MutinynetAirdropAnswer.UNREACHED, MutinynetAirdropAnswer.of("unreached"))
        assertEquals(MutinynetAirdropAnswer.UNREACHED, MutinynetAirdropAnswer.of("true"))
    }

    @Test fun aRelayIsGivenLongerToAnswerThanRelaysHaveTaken() {
        // relay.primal.net has acknowledged a post it kept 40 seconds after it was sent.
        assertTrue(MUTINYNET_AIRDROP_ANSWER_WAIT_MS > 40_000)
    }

    @Test fun oneRelayHavingTheRequestIsEnoughToHaveAsked() {
        val asked = outcome(MutinynetAirdropAnswer.UNANSWERED, MutinynetAirdropAnswer.ACCEPTED)
        assertTrue(asked.asked)
        assertEquals("faucet.requested", asked.event)
        assertEquals("accepted=1 refused=0 unanswered=1 total=2", asked.counts)
    }

    @Test fun aRequestNoRelayAnsweredInTimeIsNotARefusalAndIsAskedAgain() {
        // What the Mutinynet session showed: neither relay answered in time, and the coins came.
        val silent = outcome(MutinynetAirdropAnswer.UNANSWERED, MutinynetAirdropAnswer.UNANSWERED)
        assertEquals("faucet.unanswered", silent.event)
        assertEquals("accepted=0 refused=0 unanswered=2 total=2", silent.counts)
        // Nothing says a relay has it, so a wallet still empty at the next start asks again.
        assertFalse(silent.asked)
        // One relay's refusal does not make the other's silence a refusal.
        assertEquals("faucet.unanswered", outcome(MutinynetAirdropAnswer.REFUSED, MutinynetAirdropAnswer.UNANSWERED).event)
    }

    @Test fun aRequestNoRelayCanHaveWasNotSent() {
        for (answers in listOf(
            listOf(MutinynetAirdropAnswer.REFUSED, MutinynetAirdropAnswer.REFUSED),
            listOf(MutinynetAirdropAnswer.UNREACHED, MutinynetAirdropAnswer.REFUSED),
            listOf(MutinynetAirdropAnswer.UNREACHED, MutinynetAirdropAnswer.UNREACHED),
            emptyList(),
        )) {
            val unsent = MutinynetAirdropOutcome(answers)
            assertEquals("faucet.unsent", unsent.event, "$answers")
            assertFalse(unsent.asked)
        }
        assertEquals("accepted=0 refused=1 unanswered=0 total=2",
            outcome(MutinynetAirdropAnswer.UNREACHED, MutinynetAirdropAnswer.REFUSED).counts)
    }
}
