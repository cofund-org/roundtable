package org.roundtable

import kotlin.test.*

class RoundtablePresentationTest {
    private fun wallet(id: String) = RoundtableSnapshot.Wallet("", RoundtableParticipantRole.FOUNDER,
        WalletTab.WALLET, 2, 3, 100000, 0, "address-$id",
        RoundtableWalletIdentity(id, "external", "internal", RoundtableFormationProof.Member("commitment")))
    private fun owner(
        events: MutableList<RoundtableAction>,
        capabilities: RoundtableHostCapabilities = RoundtableHostCapabilities(),
    ): RoundtablePresentation = RoundtablePresentation(events::add, capabilities).apply {
        receiveTable("a", wallet("wallet-a")); receiveTable("b", wallet("wallet-b")); selectTable("a")
    }
    private fun facts() = RoundtableInvitationFacts("review", "fingerprint", "regtest", 2, 2, 3,
        emptyList(), emptyList(), "founder", RoundtableInvitationLocalDecision.UNDECIDED,
        RoundtableInvitationReviewStatus.NO_REJECTION_OBSERVED)

    private fun pending(phase: RoundtableSetupPendingPhase = RoundtableSetupPendingPhase.CHECKING) =
        RoundtableSnapshot.SetupPending(RoundtableSetupContext("a", "fingerprint", "regtest",
            "Family fund", 2, 3, 2, RoundtableWalletType.SCRIPT_MULTISIG), phase)

    @Test fun openingRejectsCommandsAndOnlyPausedOpeningAllowsItsOwnRetry() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        for (waiting in listOf(true, false)) {
            state.receiveTable("a", RoundtableSnapshot.Opening(waiting, "Saved table", 2, 3))
            for (action in listOf(RoundtableAction.SyncWallet, RoundtableAction.RevealRecoveryWords,
                RoundtableAction.OpenMotion("payment"), RoundtableAction.ResumeTable,
                RoundtableAction.ApproveFormation("candidate"), RoundtableAction.SelectTab(WalletTab.TABLE))) {
                state.dispatch(action)
                state.dispatch(RoundtableAction.ForTable("a", action))
            }
            assertTrue(events.isEmpty())
            state.dispatch(RoundtableAction.ForTable("b", RoundtableAction.RetryOpenTable))
            assertTrue(events.isEmpty())
            state.dispatch(RoundtableAction.RetryOpenTable)
            assertEquals(if (waiting) emptyList() else listOf(RoundtableAction.ForTable("a", RoundtableAction.RetryOpenTable)), events)
            events.clear()
        }
        state.dispatch(RoundtableAction.ShowTables)
        assertTrue(state.workspace.showTables)
        state.selectTable("b")
        state.dispatch(RoundtableAction.ForTable("a", RoundtableAction.RetryOpenTable))
        assertTrue(events.isEmpty())
    }

    @Test fun pendingSetupRejectsMemberCommandsInEveryPhase() {
        val commands = listOf(RoundtableAction.RetryFormation, RoundtableAction.ApproveFormation("candidate"),
            RoundtableAction.RejectFormation, RoundtableAction.ConfigureWalletRelays(listOf("wss://relay.example")),
            RoundtableAction.SyncWallet, RoundtableAction.RetryWalletUpdates,
            RoundtableAction.ShareInvitation(3), RoundtableAction.OpenInvitationQr(3),
            RoundtableAction.SelectTab(WalletTab.TABLE), RoundtableAction.RevealRecoveryWords,
            RoundtableAction.ConfirmRecoveryWords, RoundtableAction.SaveRecoveryFile,
            RoundtableAction.CopyRecoveryDescriptor, RoundtableAction.OpenFormedWallet,
            RoundtableAction.ReexportRecoveryKit, RoundtableAction.RevealSettingsSeed,
            RoundtableAction.ConfirmSettingsSeedReveal, RoundtableAction.CloseSettingsSeed,
            RoundtableAction.CopyCoinEscapeDescriptor)
        for (phase in RoundtableSetupPendingPhase.entries) {
            val events = mutableListOf<RoundtableAction>(); val state = owner(events)
            state.receiveTable("a", pending(phase))
            for (command in commands) {
                state.dispatch(command)
                state.dispatch(RoundtableAction.ForTable("a", command))
            }
            assertTrue(events.isEmpty())
            assertEquals(pending(phase), state.snapshot)
            assertNull(state.invitationQrUiState)
        }
    }

    @Test fun pendingAcceptanceUsesAutomaticRecoveryInBothPhases() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        for (phase in RoundtableSetupPendingPhase.entries) {
            state.receiveTable("a", pending(phase))
            state.dispatch(RoundtableAction.RetryOpenTable)
            state.dispatch(RoundtableAction.ForTable("a", RoundtableAction.RetryOpenTable))
            state.dispatch(RoundtableAction.ForTable("b", RoundtableAction.RetryOpenTable))
            assertTrue(events.isEmpty())
            assertEquals(pending(phase), state.snapshot)
        }
    }

    @Test fun pendingSetupKeepsWorkspaceNavigationAvailable() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.receiveTable("a", pending())
        state.dispatch(RoundtableAction.BackToWelcome)
        assertTrue(state.workspace.showTables)
        assertFalse(state.showWelcome)
        assertTrue(events.isEmpty())

        state.dispatch(RoundtableAction.SelectTable("a"))
        assertEquals("a", state.workspace.selectedTableId)
        assertEquals(pending(), state.snapshot)
        assertFalse(state.workspace.showTables)
        assertEquals(listOf<RoundtableAction>(RoundtableAction.SelectTable("a")), events)
        events.clear()

        state.dispatch(RoundtableAction.JoinTable)
        assertTrue(state.showJoin)
        state.dispatch(RoundtableAction.StartTable)
        assertTrue(state.showCreate)
        assertFalse(state.showJoin)
        state.dispatch(RoundtableAction.OpenRestore)
        assertTrue(state.showRestore)
        assertFalse(state.showCreate)
        state.dispatch(RoundtableAction.ShowTables)
        assertTrue(state.workspace.showTables)
        assertFalse(state.showRestore)
        assertTrue(events.isEmpty())
    }

    @Test fun invitationReviewStillOutranksPendingTableUpdates() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.receiveTable("a", pending())
        state.dispatch(RoundtableAction.JoinTable)
        val review = RoundtableSnapshot.InvitationReview("", facts())
        state.setInvitation(review)
        state.receiveTable("a", pending(RoundtableSetupPendingPhase.NEEDS_RECHECK))
        assertEquals(review, state.snapshot)
        assertFalse(state.showJoin)
        state.dispatch(RoundtableAction.ForTable("a", RoundtableAction.RetryOpenTable))
        assertTrue(events.isEmpty())
        state.setInvitation(null)
        assertEquals(pending(RoundtableSetupPendingPhase.NEEDS_RECHECK), state.snapshot)
    }

    @Test fun openingActivityOpensTheDetailAndBackClearsIt() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        val tx = RoundtableWalletTransaction("a".repeat(64), 12_345, null, false, false, null)
        state.receiveTable("a", wallet("wallet-a").copy(transactions = listOf(tx)))
        state.dispatch(RoundtableAction.OpenActivity("wallet-a", tx.transactionId))
        assertEquals(RoundtableWalletPage.ACTIVITY, state.walletUiState.page)
        assertEquals(tx.transactionId, state.walletUiState.activityId)
        assertTrue(events.isEmpty())
        state.dispatch(RoundtableAction.BackToWallet("wallet-a"))
        assertEquals(RoundtableWalletPage.NONE, state.walletUiState.page)
        assertNull(state.walletUiState.activityId)
        state.dispatch(RoundtableAction.OpenActivity("wallet-a", "missing"))
        assertEquals(RoundtableWalletPage.NONE, state.walletUiState.page)
        state.dispatch(RoundtableAction.OpenWalletPage("wallet-a", RoundtableWalletPage.ACTIVITY))
        assertEquals(RoundtableWalletPage.NONE, state.walletUiState.page)
        assertNull(state.walletUiState.activityId)
    }

    @Test fun draftsBelongToTheirTableAndSurviveSelection() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        val exact = RoundtableSendDraft("bc1 draft", "00120", "3")
        state.dispatch(RoundtableAction.EditSendDraft("wallet-a", exact))
        state.dispatch(RoundtableAction.OpenWalletPage("wallet-a", RoundtableWalletPage.SEND))
        state.selectTable("b"); assertEquals("", state.walletUiState.sendDraft.recipient)
        state.selectTable("a"); assertEquals(exact, state.walletUiState.sendDraft)
        assertEquals(RoundtableWalletPage.SEND, state.walletUiState.page)
        assertTrue(events.isEmpty())
    }
    @Test fun staleTableAndWalletActionsNeverReachNativeOwner() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.selectTable("b")
        state.dispatch(RoundtableAction.ForTable("a", RoundtableAction.OpenMotion("motion-a")))
        state.dispatch(RoundtableAction.PreparePayment("address", 10, 1, "wallet-a"))
        assertTrue(events.isEmpty()); assertFalse(state.walletUiState.preparingPayment)
    }
    @Test fun pendingPreparationDoesNotReplayAndCompletionStaysWithOwner() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        val prepare = RoundtableAction.PreparePayment("address", 10, 1, "wallet-a")
        state.dispatch(prepare); state.dispatch(prepare)
        assertEquals<List<RoundtableAction>>(listOf(RoundtableAction.ForTable("a", prepare)), events)
        state.selectTable("b"); state.paymentPrepared("a", "motion-a")
        assertEquals(RoundtableWalletPage.NONE, state.walletUiState.page)
        state.selectTable("a")
        assertNull(state.walletUiState.reviewId)
        assertEquals("motion-a", state.walletUiState.recoveredPreparationId)
    }
    @Test fun closingReviewInvalidatesNativeAuthority() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.OpenMotion("motion-a"))
        events.clear()
        state.dispatch(RoundtableAction.BackToWallet("wallet-a"))
        assertEquals<List<RoundtableAction>>(listOf(RoundtableAction.ForTable("a", RoundtableAction.CloseMotion)), events)
        assertNull(state.walletUiState.reviewId)
    }

    @Test fun preparingThenApprovingLeavesTheNextSendEmpty() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        val draft = RoundtableSendDraft("address", "9000", "8")
        val prepare = RoundtableAction.PreparePayment("address", 9_000, 8, "wallet-a")
        state.dispatch(RoundtableAction.OpenWalletPage("wallet-a", RoundtableWalletPage.SEND))
        state.dispatch(RoundtableAction.EditSendDraft("wallet-a", draft))
        state.dispatch(prepare)
        state.effectFinished("a", prepare, null)
        state.paymentPrepared("a", "motion-a")
        assertEquals(RoundtableSendDraft(), state.walletUiState.sendDraft)
        val approve = RoundtableAction.ApproveAndSignMotion("motion-a")
        state.dispatch(approve)
        state.effectFinished("a", approve, null)
        state.dispatch(RoundtableAction.BackToWallet("wallet-a"))
        state.dispatch(RoundtableAction.OpenWalletPage("wallet-a", RoundtableWalletPage.SEND))
        assertEquals(RoundtableSendDraft(), state.walletUiState.sendDraft)
        assertEquals(RoundtableWalletPage.SEND, state.walletUiState.page)
        assertEquals(1, events.filterIsInstance<RoundtableAction.ForTable>().count { it.action is RoundtableAction.PreparePayment })
    }

    @Test fun prepareTapMustNameTheCurrentReplacementParent() {
        val events = mutableListOf<RoundtableAction>()
        val state = owner(events)
        val draft = RoundtableSendDraft("recipient", "9000", "1", "parent-a")
        val submit = RoundtableAction.PreparePayment("recipient", 9_000, 1, "wallet-a")
        for ((shown, current) in listOf(null to "parent-a", "parent-a" to null, "parent-a" to "parent-b")) {
            state.dispatch(RoundtableAction.EditSendDraft("wallet-a", draft.copy(recoveryParent = current)))
            state.dispatch(submit.copy(recoveryParent = shown))
            assertFalse(state.walletUiState.preparingPayment)
        }
        state.dispatch(submit.copy(recoveryParent = "parent-b"))
        assertTrue(state.walletUiState.preparingPayment)
        assertEquals(listOf(submit.copy(recoveryParent = "parent-b")),
            events.filterIsInstance<RoundtableAction.ForTable>().map { it.action }.filterIsInstance<RoundtableAction.PreparePayment>())
    }

    @Test fun preparationCompletionPreservesANewerDraftAndOtherTables() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        val original = RoundtableSendDraft("address", "9000", "1")
        val edited = original.copy(amount = "10000")
        state.dispatch(RoundtableAction.EditSendDraft("wallet-a", original))
        val prepare = RoundtableAction.PreparePayment("address", 9_000, 1, "wallet-a")
        state.dispatch(prepare)
        state.dispatch(RoundtableAction.EditSendDraft("wallet-a", edited))
        state.selectTable("b")
        state.dispatch(RoundtableAction.EditSendDraft("wallet-b", original))
        state.effectFinished("a", prepare, null)
        state.paymentPrepared("a", "motion-a")
        assertEquals(original, state.walletUiState.sendDraft)
        state.selectTable("a")
        assertEquals(edited, state.walletUiState.sendDraft)
    }

    @Test fun failedPreparationKeepsTheSubmittedDraft() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        val draft = RoundtableSendDraft("address", "9000", "8")
        state.dispatch(RoundtableAction.EditSendDraft("wallet-a", draft))
        val prepare = RoundtableAction.PreparePayment("address", 9_000, 8, "wallet-a")
        state.dispatch(prepare)
        state.effectFinished("a", prepare, "Preparation failed")
        assertEquals(draft, state.walletUiState.sendDraft)
        assertFalse(state.walletUiState.preparingPayment)
    }
    @Test fun aNewTableStartsOnTheLowestRuleEveryTypeOffers() {
        RoundtableWalletType.entries.forEach { type ->
            assertEquals(RoundtableQuorum.offered(type).first(), RoundtableQuorum.DEFAULT, "$type")
            assertEquals(RoundtableQuorum.DEFAULT, RoundtableQuorum.coerce(type, RoundtableQuorum.DEFAULT), "$type")
        }
        assertEquals(RoundtableQuorum.TWO_OF_TWO, RoundtableCreateForm().draft.quorum)
        assertEquals(RoundtableQuorum.TWO_OF_TWO, RoundtablePresentation({}).createForm.draft.quorum)
    }

    @Test fun aCreatedTableLeavesTheNextFormEmptyAndAFailureKeepsIt() {
        val state = RoundtablePresentation({})
        val chosen = RoundtableTableDraft("Family", RoundtableQuorum.THREE_OF_FIVE, "Alice")
        state.dispatch(RoundtableAction.EditCreateDraft(chosen))
        state.finishCreate("The table could not be created")
        assertEquals(chosen, state.createForm.draft)
        state.finishCreate(null)
        assertEquals(RoundtableCreateForm(), state.createForm)
    }

    @Test fun optionalSeatNameAllowsOneSubmission() {
        val events = mutableListOf<RoundtableAction>(); val state = RoundtablePresentation(events::add)
        state.dispatch(RoundtableAction.EditCreateDraft(RoundtableTableDraft("Family", RoundtableQuorum.TWO_OF_THREE)))
        state.dispatch(RoundtableAction.SubmitCreateTable)
        assertEquals<List<RoundtableAction>>(listOf(RoundtableAction.CreateTable(RoundtableTableDraft("Family", RoundtableQuorum.TWO_OF_THREE))), events)
        state.dispatch(RoundtableAction.SubmitCreateTable)
        assertEquals(1, events.size)
    }
    @Test fun liveSnapshotsPreserveSelectedTab() {
        val state = owner(mutableListOf())
        state.dispatch(RoundtableAction.SelectTab(WalletTab.TABLE))
        state.receiveTable("a", wallet("wallet-a"))
        assertEquals(WalletTab.TABLE, (state.snapshot as RoundtableSnapshot.Wallet).selectedTab)
    }
    @Test fun failedPageAndOverlapLoadsCanBeRetried() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.BrowseProposals)
        state.effectFinished("a", RoundtableAction.BrowseProposals, "Unavailable")
        assertFalse(state.walletUiState.loadingProposals)
        assertEquals("Unavailable", state.walletUiState.proposalPageError)
        state.dispatch(RoundtableAction.RefreshProposalPage)
        assertTrue(state.walletUiState.loadingProposals)
        val overlap = RoundtableAction.LoadProposalOverlaps("motion")
        state.dispatch(overlap); state.dispatch(overlap)
        state.effectFinished("a", overlap, "Unavailable")
        assertFalse(state.walletUiState.proposalOperations.getValue("motion").overlapsLoading)
        state.dispatch(overlap)
        assertTrue(state.walletUiState.proposalOperations.getValue("motion").overlapsLoading)
        assertEquals(4, events.size)
    }
    @Test fun hiddenProposalBrowserAndLocalActionsStayWithTheirTable() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.BrowseProposals)
        state.dispatch(RoundtableAction.ShowDismissedProposals)
        assertTrue(state.walletUiState.browseDismissedProposals)
        state.dispatch(RoundtableAction.HideProposal("motion-a"))
        state.dispatch(RoundtableAction.RestoreProposal("motion-a"))
        assertEquals(RoundtableAction.ForTable("a", RoundtableAction.HideProposal("motion-a")), events[2])
        assertEquals(RoundtableAction.ForTable("a", RoundtableAction.RestoreProposal("motion-a")), events[3])
        state.selectTable("b")
        assertFalse(state.walletUiState.browseDismissedProposals)
        state.selectTable("a")
        assertTrue(state.walletUiState.browseDismissedProposals)
        state.dispatch(RoundtableAction.ShowCurrentProposals)
        assertFalse(state.walletUiState.browseDismissedProposals)
    }
    @Test fun boundedProposalWindowsKeepCursorsAndIgnoreLateResultsFromAnotherFilter() {
        val state = owner(mutableListOf())
        val row = RoundtableMotionSummary("motion-a", RoundtableMotionDirection.PROPOSED_BY_ANOTHER_MEMBER,
            "address", 100, 1, RoundtableMotionStatus(RoundtableMotionPhase.WAITING_FOR_OTHERS,
                false, 1, 2, null, 0, null), true, false)
        val window = RoundtableProposalWindow(listOf(row), listOf("cursor-a"),
            "cursor-a", "cursor-a", hasPrevious = true, hasNext = true, revision = 5)
        state.dispatch(RoundtableAction.BrowseProposals)
        state.proposalWindow("a", window, showingDismissed = false)
        assertEquals(listOf(row), state.walletUiState.proposalRows)
        assertEquals(mapOf(row.id to "cursor-a"), state.walletUiState.proposalRowCursors)
        assertEquals("cursor-a", state.walletUiState.previousProposalCursor)
        assertEquals("cursor-a", state.walletUiState.nextProposalCursor)

        state.dispatch(RoundtableAction.ShowDismissedProposals)
        state.proposalWindow("a", window.copy(revision = 6), showingDismissed = false)
        assertTrue(state.walletUiState.proposalRows.isEmpty())
        assertTrue(state.walletUiState.loadingProposals)
        val hidden = window.copy(motions = listOf(row.copy(id = "hidden-a")), revision = 6,
            hasNext = false, hasPrevious = false)
        state.proposalWindow("a", hidden, showingDismissed = true)
        assertEquals("hidden-a", state.walletUiState.proposalRows.single().id)
        assertNull(state.walletUiState.previousProposalCursor)
        assertNull(state.walletUiState.nextProposalCursor)
        state.proposalWindow("a", window, showingDismissed = true)
        assertEquals("hidden-a", state.walletUiState.proposalRows.single().id)
        assertEquals(6L, state.walletUiState.proposalQueryRevision)

        state.selectTable("b")
        state.proposalWindow("a", hidden.copy(revision = 7), showingDismissed = true)
        assertTrue(state.walletUiState.proposalRows.isEmpty())
        state.selectTable("a")
        assertEquals(7L, state.walletUiState.proposalQueryRevision)
        assertFailsWith<IllegalStateException> {
            state.proposalWindow("a", hidden.copy(rowCursors = emptyList()), showingDismissed = true)
        }
        assertEquals(7L, state.walletUiState.proposalQueryRevision)
    }
    @Test fun lateReviewCompletionCannotFinishNewReview() {
        val state = owner(mutableListOf())
        state.dispatch(RoundtableAction.OpenMotion("old"))
        state.dispatch(RoundtableAction.OpenMotion("new"))
        state.effectFinished("a", RoundtableAction.OpenMotion("old"), null)
        assertEquals("new", state.walletUiState.reviewId)
        assertTrue(state.walletUiState.reviewLoading)
        state.effectFinished("a", RoundtableAction.OpenMotion("new"), null)
        assertFalse(state.walletUiState.reviewLoading)
    }
    @Test fun openingAReviewCoalescesClicksAndBlocksApprovalUntilTheReadCompletes() {
        val events = mutableListOf<RoundtableAction>()
        val state = owner(events)
        state.dispatch(RoundtableAction.OpenMotion("proposal"))
        val count = events.size
        repeat(10) { state.dispatch(RoundtableAction.OpenMotion("proposal")) }
        state.dispatch(RoundtableAction.ApproveAndSignMotion("proposal"))
        assertEquals(count, events.size)
        assertTrue(state.walletUiState.reviewLoading)
        assertNull(state.walletUiState.proposalOperations["proposal"])
        state.effectFinished("a", RoundtableAction.OpenMotion("proposal"), null)
        assertFalse(state.walletUiState.reviewLoading)
    }
    @Test fun anExactSentTransactionKeepsItsReviewUntilActivityArrives() {
        val state = owner(mutableListOf())
        state.dispatch(RoundtableAction.OpenMotion("settling"))
        val wallet = wallet("wallet-a").copy(sentAwaitingActivity = listOf("settling"))
        state.receiveTable("a", wallet)
        assertTrue(wallet.awaitingReviewActivity(state.walletUiState))
        assertFalse(wallet.awaitingReviewActivity(state.walletUiState.copy(reviewId = "another")))
        state.receiveTable("a", wallet.copy(transactions = listOf(
            RoundtableWalletTransaction("settling", -1100, 100, false, false, null, 0))))
        assertEquals(RoundtableWalletPage.ACTIVITY, state.walletUiState.page)
        assertEquals("settling", state.walletUiState.activityId)
    }

    @Test fun settledPaymentOpensActivityEvenWhenSnapshotArrivesBeforeOpenCompletion() {
        val state = owner(mutableListOf())
        state.dispatch(RoundtableAction.OpenMotion("settled"))
        val stale = RoundtableMotionSummary("settled", RoundtableMotionDirection.PROPOSED_BY_ANOTHER_MEMBER,
            "recipient", 1000, 100, RoundtableMotionStatus(RoundtableMotionPhase.WAITING_FOR_OTHERS,
                false, 1, 2, "settled", 0, null), true, true)
        state.receiveTable("a", wallet("wallet-a").copy(motions = listOf(stale),
            selectedMotion = RoundtableMotionDetail(stale, null), transactions = listOf(
                RoundtableWalletTransaction("settled", -1000, 100, false, false, null, 0))))
        state.effectFinished("a", RoundtableAction.OpenMotion("settled"), null)
        assertEquals(RoundtableWalletPage.ACTIVITY, state.walletUiState.page)
        assertEquals("settled", state.walletUiState.activityId)
        assertNull(state.walletUiState.reviewId)
        assertFalse(state.walletUiState.reviewLoading)
    }
    @Test fun restartingCanceledTablePreservesNamesAndQuorumWithoutCreatingCustody() {
        val events = mutableListOf<RoundtableAction>(); val state = RoundtablePresentation(events::add)
        val canceled = RoundtableCancellation("context", "regtest", 2, false, true,
            tableName = "Family", threshold = 3, participantCount = 5, initialMemberName = "Alice")
        state.publishRoot(RoundtableSnapshot.Canceled("", canceled, canStartNewTable = true))
        state.dispatch(RoundtableAction.StartNewTable("context"))
        assertEquals("Family", state.createForm.draft.name)
        assertEquals("Alice", state.createForm.draft.initialMemberName)
        assertEquals(3, state.createForm.draft.threshold)
        assertEquals(5, state.createForm.draft.members)
        assertTrue(state.showCreate)
        assertTrue(events.isEmpty())
    }
    /**
     * The join route is presentation-only: it opens a screen, closes the others, and calls nothing
     * native. `assertTrue(events.isEmpty())` is the half of this that matters — an action that
     * reached the engine would be a contract change, not a route.
     */
    @Test fun joiningOpensTheScreenAndSendsNothing() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.ShowTables)
        assertTrue(state.workspace.showTables)
        state.dispatch(RoundtableAction.JoinTable)
        assertTrue(state.showJoin)
        assertFalse(state.showCreate)
        assertFalse(state.showWelcome)
        assertFalse(state.workspace.showTables)
        assertTrue(events.isEmpty())
    }

    @Test fun backFromJoinLeavesTheScreenAndReturnsToTheCollection() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.JoinTable)
        state.dispatch(RoundtableAction.BackToWelcome)
        assertFalse(state.showJoin)
        assertTrue(state.workspace.showTables)
        assertTrue(events.isEmpty())
    }

    /** A read invitation outranks the route that went looking for one; it is never hidden behind it. */
    @Test fun anArrivingReviewClosesTheJoinScreen() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.JoinTable)
        assertTrue(state.showJoin)
        state.setInvitation(RoundtableSnapshot.InvitationReview("", facts()))
        assertFalse(state.showJoin)
        assertTrue(state.snapshot is RoundtableSnapshot.InvitationReview)
        assertTrue(events.isEmpty())
    }

    @Test fun invitationScannerIsCapabilityGatedAndBackClosesOnlyTheScanner() {
        val unsupportedEvents = mutableListOf<RoundtableAction>()
        val unsupported = owner(unsupportedEvents)
        unsupported.dispatch(RoundtableAction.JoinTable)
        unsupported.dispatch(RoundtableAction.OpenInvitationScanner)
        assertNull(unsupported.invitationScannerUiState)
        assertTrue(unsupportedEvents.isEmpty())

        val events = mutableListOf<RoundtableAction>()
        val state = owner(events, RoundtableHostCapabilities(canScanInvitationQr = true))
        state.dispatch(RoundtableAction.JoinTable)
        state.dispatch(RoundtableAction.OpenInvitationScanner)
        assertNotNull(state.invitationScannerUiState)
        assertEquals(listOf<RoundtableAction>(RoundtableAction.OpenInvitationScanner), events)
        state.dispatch(RoundtableAction.BackToWelcome)
        assertNull(state.invitationScannerUiState)
        assertTrue(state.showJoin)
        assertEquals(
            listOf<RoundtableAction>(RoundtableAction.OpenInvitationScanner, RoundtableAction.CloseInvitationScanner),
            events,
        )

        val canceledEvents = mutableListOf<RoundtableAction>()
        val canceled = RoundtablePresentation(
            canceledEvents::add,
            RoundtableHostCapabilities(canScanInvitationQr = true),
        )
        canceled.dispatch(RoundtableAction.JoinTable)
        canceled.publishRoot(
            RoundtableSnapshot.Canceled(
                "",
                RoundtableCancellation("context", "regtest", null, false, false),
                canStartNewTable = false,
            ),
        )
        canceled.dispatch(RoundtableAction.OpenInvitationScanner)
        assertNull(canceled.invitationScannerUiState)
        assertTrue(canceledEvents.isEmpty())
    }

    @Test fun joinScannerDistinguishesACanceledTableFromItsReopenedInvitation() {
        val events = mutableListOf<RoundtableAction>()
        val state = owner(events, RoundtableHostCapabilities(canScanInvitationQr = true))
        val canceled = RoundtableSnapshot.Canceled("", RoundtableCancellation("ctx", "regtest", null, false, false), canStartNewTable = false)
        state.receiveTable("a", canceled)
        state.dispatch(RoundtableAction.JoinTable)
        state.dispatch(RoundtableAction.OpenInvitationScanner)
        assertNotNull(state.invitationScannerUiState)
        state.setInvitation(canceled)
        assertTrue(state.workspace.hasInvitationDecision(state.snapshot))
        assertNull(state.invitationScannerUiState)
        state.setInvitation(null)
        assertFalse(state.workspace.hasInvitationDecision(state.snapshot))
    }

    @Test fun founderQrUsesOnlyShareableSeatsAndMarkingDoesNotCloseIt() {
        val events = mutableListOf<RoundtableAction>()
        val state = RoundtablePresentation(
            events::add,
            RoundtableHostCapabilities(canDisplayInvitationQr = true),
        )
        fun formation(status: InvitationSeatStatus) = RoundtableSnapshot.CreatorFormation(
            runtimeNotice = "",
            threshold = 2,
            participantCount = 3,
            admittedJoinCount = 0,
            seats = listOf(InvitationSeatSnapshot(2, InvitationSeatStatus.READY_TO_SHARE),
                InvitationSeatSnapshot(3, status)),
            progressMessage = "",
        )
        state.publishRoot(formation(InvitationSeatStatus.SHARE_SHEET_OPENED))
        state.dispatch(RoundtableAction.OpenInvitationQr(3))
        assertEquals(3, state.invitationQrUiState?.seatNumber)
        state.dispatch(RoundtableAction.MarkInvitationQrShared(3))
        assertTrue(state.invitationQrUiState?.locallyMarkedShared == true)
        state.replaceInvitationQrState(
            RoundtableInvitationQrUiState(
                seatNumber = 3,
                phase = RoundtableInvitationQrPhase.READY,
                frameCount = 1,
            ),
        )
        assertTrue(state.invitationQrUiState?.locallyMarkedShared == true)
        state.dispatch(RoundtableAction.BackToWelcome)
        assertNull(state.invitationQrUiState)
        assertEquals(
            listOf(
                RoundtableAction.OpenInvitationQr(3),
                RoundtableAction.MarkInvitationQrShared(3),
                RoundtableAction.CloseInvitationQr,
            ),
            events,
        )

        state.publishRoot(formation(InvitationSeatStatus.CLAIMED))
        state.dispatch(RoundtableAction.OpenInvitationQr(3))
        assertNull(state.invitationQrUiState)
        assertEquals(3, events.size)
    }

    @Test fun invitationSourceIsEphemeralKeyedByDigestAndDoesNotChangeFactsOrDraftKey() {
        val state = RoundtablePresentation({})
        val review = RoundtableSnapshot.InvitationReview("", facts().copy(attachmentDigest = "digest"))
        val draftKey = review.facts.draftKey
        state.setInvitation(review, RoundtableInvitationSource.QR)
        assertEquals(RoundtableInvitationSource.QR, state.invitationSource)
        assertEquals(draftKey, (state.snapshot as RoundtableSnapshot.InvitationReview).facts.draftKey)
        assertEquals(review.facts, (state.snapshot as RoundtableSnapshot.InvitationReview).facts)

        state.setInvitation(review.copy(runtimeNotice = "refresh"))
        assertEquals(RoundtableInvitationSource.QR, state.invitationSource)
        val sameAttachment = RoundtableSnapshot.InvitationReview(
            "",
            review.facts.copy(reviewId = "second", tableFingerprint = "different"),
        )
        assertNotEquals(draftKey, sameAttachment.facts.draftKey)
        state.setInvitation(sameAttachment)
        assertEquals(RoundtableInvitationSource.QR, state.invitationSource)
        state.setInvitation(
            RoundtableSnapshot.InvitationReview(
                "",
                sameAttachment.facts.copy(reviewId = "third", attachmentDigest = "different"),
            ),
        )
        assertEquals(RoundtableInvitationSource.UNKNOWN, state.invitationSource)
        state.setInvitation(null)
        assertEquals(RoundtableInvitationSource.UNKNOWN, state.invitationSource)
        state.setInvitation(review, RoundtableInvitationSource.FILE)
        assertEquals(RoundtableInvitationSource.FILE, state.invitationSource)
    }

    /** Starting a table from the join screen replaces it rather than stacking behind it. */
    @Test fun startingATableFromJoinReplacesTheJoinScreen() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.JoinTable)
        state.dispatch(RoundtableAction.StartTable)
        assertTrue(state.showCreate)
        assertFalse(state.showJoin)
        assertTrue(events.isEmpty())
    }

    @Test fun selectingMembersClosesReviewAndRetainsUnsubmittedDraft() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        val draft = RoundtableSendDraft("address", "1500", "2")
        state.dispatch(RoundtableAction.EditSendDraft("wallet-a", draft))
        state.dispatch(RoundtableAction.OpenMotion("motion"))
        events.clear()
        state.dispatch(RoundtableAction.SelectTab(WalletTab.TABLE))
        assertEquals(RoundtableWalletPage.NONE, state.walletUiState.page)
        assertEquals(draft, state.walletUiState.sendDraft)
        assertEquals(WalletTab.TABLE, (state.snapshot as RoundtableSnapshot.Wallet).selectedTab)
        assertEquals<List<RoundtableAction>>(listOf(RoundtableAction.ForTable("a", RoundtableAction.CloseMotion)), events)
    }

    @Test fun restoringOpensTheScreenAndSendsNothing() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.ShowTables)
        state.dispatch(RoundtableAction.OpenRestore)
        assertTrue(state.showRestore)
        assertFalse(state.showJoin)
        assertFalse(state.showCreate)
        assertFalse(state.showWelcome)
        assertFalse(state.workspace.showTables)
        assertTrue(events.isEmpty())
    }

    @Test fun backFromRestoreLeavesTheScreenAndReturnsToTheCollection() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.OpenRestore)
        state.dispatch(RoundtableAction.BackToWelcome)
        assertFalse(state.showRestore)
        assertTrue(state.workspace.showTables)
        assertTrue(events.isEmpty())
    }

    @Test fun startingATableFromRestoreReplacesTheRestoreScreen() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.OpenRestore)
        state.dispatch(RoundtableAction.StartTable)
        assertTrue(state.showCreate)
        assertFalse(state.showRestore)
        assertTrue(events.isEmpty())
    }

    @Test fun restoreDraftActionsNeverReachNativeOwner() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.EditRestoreWords("ridge gasp velvet"))
        state.dispatch(RoundtableAction.SubmitRestore)
        state.dispatch(RoundtableAction.CancelRestore)
        assertTrue(events.isEmpty())
    }

    @Test fun pickingARestoreFileIsAHostEffect() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.OpenRestore)
        state.dispatch(RoundtableAction.PickRestoreFile)
        assertEquals(listOf<RoundtableAction>(RoundtableAction.PickRestoreFile), events)
        assertTrue(state.showRestore)
    }

    @Test fun restoreDraftCountsTwelveWords() {
        val empty = RoundtableRestoreDraft()
        assertFalse(empty.canRestore)
        assertEquals(0, empty.wordCount)
        val words = RoundtableRestoreDraft(fileName = "table.table", words = "  one two  three four five six seven eight nine ten eleven twelve ")
        assertEquals(12, words.wordCount)
        assertTrue(words.canRestore)
        assertFalse(words.copy(saving = true).canRestore)
        assertFalse(RoundtableRestoreDraft(fileName = "table.table", words = "one two").canRestore)
        val device = RoundtableRestoreDraft(
            fileName = "table.table",
            words = (1..24).joinToString(" ") { "word$it" },
        )
        assertEquals(24, device.wordCount)
        assertTrue(device.canRestore)
    }

    @Test fun recoveryKitActionsNeverReachNativeOwner() {
        val events = mutableListOf<RoundtableAction>(); val state = owner(events)
        state.dispatch(RoundtableAction.RevealRecoveryWords)
        state.dispatch(RoundtableAction.ConfirmRecoveryWords)
        state.dispatch(RoundtableAction.SaveRecoveryFile)
        state.dispatch(RoundtableAction.CopyRecoveryDescriptor)
        state.dispatch(RoundtableAction.OpenFormedWallet)
        state.dispatch(RoundtableAction.ReexportRecoveryKit)
        state.dispatch(RoundtableAction.RevealSettingsSeed)
        state.dispatch(RoundtableAction.ConfirmSettingsSeedReveal)
        state.dispatch(RoundtableAction.CloseSettingsSeed)
        state.dispatch(RoundtableAction.CopyCoinEscapeDescriptor)
        assertTrue(events.isEmpty())
    }

}
