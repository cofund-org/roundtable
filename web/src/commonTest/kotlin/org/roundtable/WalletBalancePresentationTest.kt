/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.*
import org.roundtable.ui.format.btcFormat
import org.roundtable.ui.screens.tableRowFacts
import org.roundtable.ui.screens.wallet.balanceSubLine

class WalletBalancePresentationTest {
    private fun wallet(confirmed: Long, pending: Long) = RoundtableSnapshot.Wallet(
        "", RoundtableParticipantRole.FOUNDER, WalletTab.WALLET, 2, 3,
        confirmed, pending, "address", RoundtableWalletIdentity("wallet", "external", "internal",
            RoundtableFormationProof.Member("draft")), transactions = emptyList(),
    )

    @Test fun changeRemainsInTheBalanceThroughoutConfirmationAndReorg() {
        val funded = wallet(9_857, 0)
        val sent = funded.copy(confirmedBalanceSats = 0, pendingBalanceSats = 644)
        val confirmed = sent.copy(confirmedBalanceSats = 644, pendingBalanceSats = 0)
        assertEquals(9_857, funded.displayBalanceSats)
        for (snapshot in listOf(sent, confirmed, sent)) {
            assertEquals(644, snapshot.displayBalanceSats)
            assertEquals(644, tableRowFacts(RoundtableTableSummary("table", snapshot)).balanceSats)
            assertEquals("0.00000644", btcFormat(snapshot.displayBalanceSats))
        }
        assertEquals("Includes 644 sats pending confirmation", balanceSubLine(sent).text)
        assertTrue(balanceSubLine(sent).pendingBalance)
        assertFalse(balanceSubLine(confirmed).pendingBalance)
    }

    @Test fun confirmingOneOfSeveralPendingOutputsKeepsThePendingNote() {
        val before = wallet(5_000, 2_644)
        val after = before.copy(confirmedBalanceSats = 5_644, pendingBalanceSats = 2_000)
        assertEquals(7_644, before.displayBalanceSats)
        assertEquals(before.displayBalanceSats, after.displayBalanceSats)
        assertEquals("Includes 2,000 sats pending confirmation", balanceSubLine(after).text)
        assertEquals(12_000, wallet(0, 12_000).displayBalanceSats)
    }

    @Test fun balanceDoesNotDependOnHistoryVisibilityOrConnectionState() {
        val snapshot = wallet(100_000, 644)
        val history = RoundtableWalletTransaction("spent", -99_143, 143, false, true, null)
        for (variant in listOf(
            snapshot.copy(transactions = listOf(history)),
            snapshot.copy(proposalOverview = RoundtableProposalOverview(0, 0, 0, 0, emptyList(), 1)),
            snapshot.copy(backendHealth = RoundtableBackendHealth.UNAVAILABLE, walletUpdatesUnavailable = true),
        )) assertEquals(100_644, variant.displayBalanceSats)
    }

    @Test fun aGenuineZeroAndLargeValidBalancesArePreservedExactly() {
        assertEquals(0, wallet(0, 0).displayBalanceSats)
        assertFalse(balanceSubLine(wallet(0, 0)).pendingBalance)
        assertEquals(2_100_000_000_000_000, wallet(2_099_999_999_999_356, 644).displayBalanceSats)
    }
}
