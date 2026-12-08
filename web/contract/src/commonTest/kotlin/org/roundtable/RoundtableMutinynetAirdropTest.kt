/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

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
}
