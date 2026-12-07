/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.*
import org.roundtable.ui.screens.wallet.balanceSubLine
import org.roundtable.ui.screens.tableRowFacts

class RoundtableUiLifecycleRegressionTest {
    private fun wallet() = RoundtableSnapshot.Wallet("", RoundtableParticipantRole.FOUNDER,
        WalletTab.WALLET, 2, 3, 100000, 0, "address", RoundtableWalletIdentity("wallet-a", "external", "internal", RoundtableFormationProof.Member("draft")))
    private fun state(events: MutableList<RoundtableAction>) = RoundtablePresentation(events::add).apply {
        receiveTable("a", wallet()); selectTable("a")
    }
    private fun motion() = RoundtableMotionSummary("proposal-a", RoundtableMotionDirection.PROPOSED_BY_YOU,
        "recipient", 9000, 100, RoundtableMotionStatus(RoundtableMotionPhase.WAITING_FOR_OTHERS, true, 1, 2, "proposal-a", 0, null), true, false)

    @Test fun latePreparationMustNotReplaceReceiveAfterBack() {
        val state = state(mutableListOf())
        state.dispatch(RoundtableAction.OpenWalletPage("wallet-a", RoundtableWalletPage.SEND))
        state.dispatch(RoundtableAction.EditSendDraft("wallet-a", RoundtableSendDraft("recipient", "9000", "1")))
        val prepare = RoundtableAction.PreparePayment("recipient", 9000, 1, "wallet-a")
        state.dispatch(prepare)
        state.dispatch(RoundtableAction.BackToWallet("wallet-a"))
        state.dispatch(RoundtableAction.OpenWalletPage("wallet-a", RoundtableWalletPage.RECEIVE))
        assertEquals(RoundtableWalletPage.RECEIVE, state.walletUiState.page)
        state.effectFinished("a", prepare, null)
        state.paymentPrepared("a", "proposal-a")
        assertEquals(RoundtableWalletPage.RECEIVE, state.walletUiState.page)
        assertEquals("proposal-a", state.walletUiState.recoveredPreparationId)
        assertEquals(RoundtableSendDraft(), state.walletUiState.sendDraft)
    }

    @Test fun leavingAndReturningToSendDoesNotReviveTheOldNavigation() {
        val state = state(mutableListOf())
        state.receiveTable("b", wallet().copy(identity = wallet().identity.copy(walletId = "wallet-b")))
        state.dispatch(RoundtableAction.OpenWalletPage("wallet-a", RoundtableWalletPage.SEND))
        val prepare = RoundtableAction.PreparePayment("recipient", 9000, 1, "wallet-a")
        state.dispatch(prepare)
        state.selectTable("b")
        state.selectTable("a")
        state.effectFinished("a", prepare, null)
        state.paymentPrepared("a", "proposal-a")
        assertEquals(RoundtableWalletPage.SEND, state.walletUiState.page)
        assertNull(state.walletUiState.reviewId)
        assertEquals("proposal-a", state.walletUiState.recoveredPreparationId)
        state.dispatch(RoundtableAction.OpenMotion("proposal-a"))
        state.effectFinished("a", RoundtableAction.OpenMotion("proposal-a"), null)
        assertNull(state.walletUiState.recoveredPreparationId)
    }

    @Test fun aReplacedWalletCannotInheritAPreparedReview() {
        val state = state(mutableListOf())
        state.dispatch(RoundtableAction.OpenWalletPage("wallet-a", RoundtableWalletPage.SEND))
        state.dispatch(RoundtableAction.PreparePayment("recipient", 9000, 1, "wallet-a"))
        state.receiveTable("a", wallet().copy(identity = wallet().identity.copy(walletId = "replacement")))
        state.selectTable("a")
        state.paymentPrepared("a", "old-proposal")
        assertEquals("replacement", state.walletUiState.walletId)
        assertEquals(RoundtableWalletPage.NONE, state.walletUiState.page)
        assertNull(state.walletUiState.recoveredPreparationId)
    }

    @Test fun anOpenBrowserMustRefreshAfterTheNativeProposalRevisionChanges() {
        val events = mutableListOf<RoundtableAction>()
        val state = state(events)
        val row = motion()
        state.receiveTable("a", wallet().copy(motions = listOf(row), proposalOverview = RoundtableProposalOverview(1,0,0,0,emptyList(),1)))
        state.dispatch(RoundtableAction.BrowseProposals)
        state.effectFinished("a", RoundtableAction.BrowseProposals, null)
        state.proposalWindow("a", RoundtableProposalWindow(listOf(row), listOf("cursor-a"), "cursor-a", "cursor-a", false, false, 1), false)
        events.clear()
        val confirmed = row.copy(status = row.status.copy(phase = RoundtableMotionPhase.CONFIRMED, confirmations = 40))
        state.receiveTable("a", wallet().copy(motions = listOf(confirmed), proposalOverview = RoundtableProposalOverview(1,0,0,0,emptyList(),2)))
        assertTrue(state.walletUiState.proposalQueryRevision == 2L || events.any {
            (it as? RoundtableAction.ForTable)?.action == RoundtableAction.RefreshProposalPage
        })
        repeat(3) {
            state.receiveTable("a", wallet().copy(proposalOverview = RoundtableProposalOverview(1,0,0,0,emptyList(),2)))
        }
        assertEquals(1, events.size)
        state.effectFinished("a", RoundtableAction.RefreshProposalPage, null)
        assertTrue(state.walletUiState.loadingProposals)
        state.proposalWindow("a", window(confirmed, 2), false)
        assertFalse(state.walletUiState.loadingProposals)
        assertEquals(40, state.walletUiState.proposalRows.single().status.confirmations)
        assertEquals(1, events.size)
    }

    private fun window(row: RoundtableMotionSummary = motion(), revision: Long) =
        RoundtableProposalWindow(listOf(row), listOf("cursor-a"), "cursor-a", "cursor-a", false, false, revision)

    @Test fun aRevisionArrivingDuringAReadTriggersOneFollowUpRead() {
        val events = mutableListOf<RoundtableAction>()
        val state = state(events)
        state.dispatch(RoundtableAction.BrowseProposals)
        state.receiveTable("a", wallet().copy(proposalOverview = RoundtableProposalOverview(1,0,0,0,emptyList(),2)))
        assertEquals(1, events.size)
        state.effectFinished("a", RoundtableAction.BrowseProposals, null)
        state.proposalWindow("a", window(revision = 1), false)
        assertEquals(2, events.size)
        assertTrue(state.walletUiState.loadingProposals)
        state.proposalWindow("a", window(revision = 2), false)
        assertFalse(state.walletUiState.loadingProposals)
        assertEquals(2L, state.walletUiState.proposalQueryRevision)
    }

    @Test fun failedBrowserRefreshDoesNotLoopAndCanBeRetriedExplicitly() {
        val events = mutableListOf<RoundtableAction>()
        val state = state(events)
        state.dispatch(RoundtableAction.BrowseProposals)
        state.proposalWindow("a", window(revision = 1), false)
        val next = wallet().copy(proposalOverview = RoundtableProposalOverview(1,0,0,0,emptyList(),2))
        state.receiveTable("a", next)
        state.effectFinished("a", RoundtableAction.RefreshProposalPage, "Unavailable")
        repeat(3) { state.receiveTable("a", next) }
        assertEquals(2, events.size)
        assertEquals("Unavailable", state.walletUiState.proposalPageError)
        state.dispatch(RoundtableAction.RefreshProposalPage)
        assertEquals(3, events.size)
        assertNull(state.walletUiState.proposalPageError)
        state.proposalWindow("a", window(revision = 2), false)
        assertFalse(state.walletUiState.loadingProposals)
    }

    @Test fun browserUpdatesWaitUntilTheUserReturnsFromAReview() {
        val events = mutableListOf<RoundtableAction>()
        val state = state(events)
        state.dispatch(RoundtableAction.BrowseProposals)
        state.proposalWindow("a", window(revision = 1), false)
        state.dispatch(RoundtableAction.OpenMotion("proposal-a"))
        events.clear()
        state.receiveTable("a", wallet().copy(proposalOverview = RoundtableProposalOverview(1,0,0,0,emptyList(),2)))
        assertTrue(events.isEmpty())
        state.dispatch(RoundtableAction.BackToWallet("wallet-a"))
        assertEquals<List<RoundtableAction>>(listOf(RoundtableAction.ForTable("a", RoundtableAction.CloseMotion),
            RoundtableAction.ForTable("a", RoundtableAction.RefreshProposalPage)), events)
    }

    @Test fun hidingAnInFlightPaymentMustNotClaimEverythingIsSettled() {
        val snapshot = wallet().copy(motions = emptyList(), proposalOverview = RoundtableProposalOverview(0,0,0,0,emptyList(),2),
            nativePendingWork = RoundtablePendingWork(broadcast = true))
        assertEquals("", balanceSubLine(snapshot).text)
        assertEquals("", tableRowFacts(RoundtableTableSummary("a", snapshot)).status)
        val idle = snapshot.copy(nativePendingWork = RoundtablePendingWork())
        assertEquals("", tableRowFacts(RoundtableTableSummary("a", idle)).status)
        assertEquals("", tableRowFacts(RoundtableTableSummary("a", idle.copy(
            transactions = listOf(RoundtableWalletTransaction("tx", -9100, 100, false, false, null))))).status)
    }
}
