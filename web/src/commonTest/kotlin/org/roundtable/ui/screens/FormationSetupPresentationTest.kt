package org.roundtable.ui.screens

import kotlin.test.*
import org.roundtable.*

class FormationSetupPresentationTest {
    private val types = listOf(RoundtableWalletType.MUSIG2, RoundtableWalletType.SCRIPT_MULTISIG)
    private val joined = RoundtableFormationProgress(RoundtableFormationStage.WAITING_PARTICIPANTS,
        3, true, 0, true, false, 3, canReject = true)
    private val review = joined.copy(candidateId = "the-reviewed-candidate", canApprove = true)

    private fun pendingContext(type: RoundtableWalletType? = RoundtableWalletType.SCRIPT_MULTISIG) =
        RoundtableSetupContext("pending", "fingerprint", "regtest", "Family fund", 2, 3, 2, type)

    @Test fun pendingAcceptanceNeverCompletesMembershipOrOffersApproval() {
        for (phase in RoundtableSetupPendingPhase.entries) {
            val state = pendingSetupPresentation(phase)
            assertEquals(FormationSetupStep.MEMBERS, state.step)
            assertFalse(state.showApproval)
            assertFalse(state.ready)
            assertFalse(state.stopped)
            assertFalse(state.blocked)
            assertFalse(state.detail.contains("have joined"))
            assertFalse(state.detail.contains("approved"))
            for (type in RoundtableWalletType.entries) {
                val snapshot = RoundtableSnapshot.SetupPending(pendingContext(type), phase)
                assertFalse(snapshot.pendingWork.requiresExecution)
                assertNull(snapshot.frostRecoveryRequirement())
            }
        }
        val checking = pendingSetupPresentation(RoundtableSetupPendingPhase.CHECKING)
        assertEquals("Joining", checking.status)
        assertTrue(checking.working)
        assertFalse(checking.needsAction)
        val retry = pendingSetupPresentation(RoundtableSetupPendingPhase.NEEDS_RECHECK)
        assertEquals("Waiting for setup", retry.status)
        assertFalse(retry.working)
        assertFalse(retry.needsAction)
    }

    @Test fun pendingIdentityUsesOnlyAcceptedFacts() {
        for (type in RoundtableWalletType.entries) {
            assertEquals("Family fund", pendingSetupName(pendingContext(type)))
        }
        val unknown = pendingContext(null).copy(tableName = null, threshold = null, participantCount = null)
        assertEquals("Joining table", pendingSetupName(unknown))
        assertEquals("Joining table", pendingSetupName(unknown.copy(tableName = "  ")))
        for (phase in RoundtableSetupPendingPhase.entries) {
            val state = pendingSetupPresentation(phase)
            val text = listOf(state.title, state.detail, state.instruction, state.status).joinToString(" ")
            assertFalse(text.contains("Script"))
            assertFalse(text.contains("MuSig2"))
            assertFalse(text.contains("FROST"))
        }
    }

    @Test fun onlyFrostHasAKeyGenerationStage() {
        for (type in types) assertEquals(listOf(FormationSetupStep.MEMBERS, FormationSetupStep.REVIEW), formationSetupSteps(type))
        assertTrue(FormationSetupStep.KEY in formationSetupSteps(RoundtableWalletType.FROST))
    }

    @Test fun completeMembershipNeverAsksToWaitForMissingMembers() {
        for (type in types) {
            val preparing = formationSetupPresentation(type, joined)
            assertEquals(FormationSetupStep.REVIEW, preparing.step)
            assertTrue(preparing.detail.contains("public keys"))
            assertFalse(preparing.needsAction)
            assertFalse(preparing.showApproval)
            assertFalse(preparing.instruction.contains("invitation"))
            assertEquals(FormationSetupStep.REVIEW, formationSetupPresentation(type, joined.copy(claimedSeats = 2)).step)
        }
    }

    @Test fun invitationsAreForCreatorsOnlyAndLocalAcceptanceIsNotPeerReceipt() {
        for (type in types) {
            val p = joined.copy(claimedSeats = 2, completeRoster = false, localPublicationPending = true)
            assertTrue(formationSetupPresentation(type, p, creator = true).instruction.startsWith("Share the remaining invitations"))
            val invitee = formationSetupPresentation(type, p)
            assertFalse(invitee.needsAction)
            assertTrue(invitee.instruction.startsWith("Your place is saved"))
            assertFalse(invitee.instruction.contains("received"))
        }
    }

    @Test fun consentNeedsNativeAuthorityAndExactCandidateAndIsNotRepeated() {
        for (type in types) {
            assertTrue(formationSetupPresentation(type, review).showApproval)
            assertFalse(formationSetupPresentation(type, review.copy(candidateId = null)).showApproval)
            assertFalse(formationSetupPresentation(type, review.copy(canApprove = false)).showApproval)
            assertFalse(formationSetupPresentation(type, review.copy(ownApprovalSaved = true)).showApproval)
        }
    }

    @Test fun spendingThresholdCannotCompleteFormationAndSetupEndsAtReview() {
        for (type in types) {
            val approved = review.copy(ownApprovalSaved = true, canApprove = false, approvals = 2)
            val waiting = formationSetupPresentation(type, approved)
            assertEquals("Waiting for wallet approvals", waiting.title)
            assertTrue(waiting.instruction.contains("All 3 members must approve"))
            assertEquals(FormationSetupStep.REVIEW, waiting.step)
            assertEquals(FormationSetupStep.REVIEW, formationSetupPresentation(type, approved.copy(approvals = 3)).step)
            assertEquals(FormationSetupStep.REVIEW, formationSetupPresentation(type, approved.copy(stage = RoundtableFormationStage.CERTIFIED_HANDOFF)).step)
            val agreed = formationSetupPresentation(type, approved.copy(stage = RoundtableFormationStage.READY))
            assertEquals(FormationSetupStep.REVIEW, agreed.step)
            assertEquals("Finishing wallet setup", agreed.title)
            assertTrue(agreed.working)
            assertFalse(agreed.needsAction) // Nothing is asked of the person before the wallet opens.
        }
    }

    @Test fun stopOrIncompatibilityOverridesApproval() {
        for (type in types) {
            for (stage in listOf(RoundtableFormationStage.CANCELED, RoundtableFormationStage.STOPPED)) {
                val stopped = formationSetupPresentation(type, review.copy(stage = stage))
                assertTrue(stopped.stopped)
                assertFalse(stopped.showApproval)
            }
            for (reason in RoundtableFormationIncompatibility.entries) {
                val blocked = formationSetupPresentation(type, review.copy(incompatibility = reason))
                assertTrue(blocked.blocked)
                assertTrue(blocked.needsAction)
                assertFalse(blocked.showApproval)
            }
        }
    }

    @Test fun sidebarKeepsFormingBeforeAndAfterLocalApproval() {
        for (type in types) {
            val joining = RoundtableSnapshot.Joining("", "", walletType = type, progress = review)
            val row = tableRowFacts(RoundtableTableSummary("a", joining))
            assertEquals("Forming", row.status)
            assertTrue(row.forming)
            assertEquals(0, row.attention)
            val waiting = tableRowFacts(RoundtableTableSummary("a", joining.copy(progress = review.copy(ownApprovalSaved = true, approvals = 2))))
            assertEquals("Forming", waiting.status)
            assertTrue(waiting.forming)
            assertEquals(0, waiting.attention)
        }
    }
}
