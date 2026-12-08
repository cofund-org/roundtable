package org.roundtable.ui.screens

import kotlin.test.*
import org.roundtable.*

class FrostSetupPresentationTest {
    private val frost = RoundtableFrostFormationProgress(RoundtableFrostFormationStage.KEY_CONTRIBUTIONS,
        true, 1, null, false, null, RoundtableFrostBackupState.REQUIRED, false)
    private val joined = RoundtableFormationProgress(RoundtableFormationStage.WAITING_PARTICIPANTS,
        2, false, null, true, false, 2, canReject = true, frost = frost)
    private val review = joined.copy(approvals = 0, canApprove = true, candidateId = "exact-candidate",
        frost = frost.copy(stage = RoundtableFrostFormationStage.REVIEW_WALLET, recoveryVerified = true))

    @Test fun screenshotStatesUseFrostEvidenceInsteadOfLegacyJoiningStage() {
        val founder = frostSetupPresentation(joined, creator = true)
        val joiner = frostSetupPresentation(joined.copy(frost = frost.copy(setupAgreed = false,
            stage = RoundtableFrostFormationStage.AGREEING_SETUP)))
        assertEquals(FormationSetupStep.KEY, founder.step)
        assertEquals(founder.step, joiner.step)
        assertEquals(founder.title, joiner.title)
        assertTrue(joiner.detail.contains("Checking the members and signing rule"))
        assertFalse(joiner.instruction.contains("invitation"))
        assertFalse(founder.needsAction)
        assertFalse(founder.showApproval)
        assertTrue(founder.instruction.startsWith("Keep RoundTable open"))
    }

    @Test fun missingFrostEvidenceOrFullContributionCountsCannotInventApproval() {
        assertFalse(frostSetupPresentation(joined.copy(frost = null, canApprove = true, candidateId = "c")).showApproval)
        assertEquals(FormationSetupStep.KEY, frostSetupPresentation(joined.copy(frost = frost.copy(keyContributions = 2, keyConfirmations = 2))).step)
        assertFalse(frostSetupPresentation(review.copy(candidateId = null)).showApproval)
        assertFalse(frostSetupPresentation(review.copy(canApprove = false)).showApproval)
        assertTrue(frostSetupPresentation(review).showApproval)
    }

    @Test fun ownApprovalIsNeverOfferedAgainWhileWaitingForOthers() {
        val state = frostSetupPresentation(review.copy(ownApprovalSaved = true, approvals = 1))
        assertFalse(state.showApproval)
        assertFalse(state.needsAction)
        assertEquals("Waiting for wallet approvals", state.title)
        assertTrue(state.detail.contains("1 of 2"))
    }

    @Test fun approvalCountsDoNotSkipAgreementOrTheDeviceCheck() {
        val all = review.copy(ownApprovalSaved = true, approvals = 2,
            frost = review.frost!!.copy(recoveryAcknowledgments = 1))
        assertEquals(FormationSetupStep.REVIEW, frostSetupPresentation(all).step)
        val recovery = all.copy(frost = all.frost!!.copy(recoveryAcknowledgments = 2))
        // Setup ends at Review. The device checks its recovery information without asking for anything.
        val checking = frostSetupPresentation(recovery)
        assertEquals(FormationSetupStep.REVIEW, checking.step)
        assertEquals("Finishing wallet setup", checking.title)
        assertTrue(checking.working)
        assertFalse(checking.needsAction)
        val failed = frostSetupPresentation(recovery.copy(frost = recovery.frost!!.copy(backupState = RoundtableFrostBackupState.FAILED)))
        assertTrue(failed.needsAction)
        assertFalse(failed.working)
        val opening = frostSetupPresentation(recovery.copy(frost = recovery.frost!!.copy(backupState = RoundtableFrostBackupState.VERIFIED, activated = true)))
        assertEquals("Opening your wallet.", opening.instruction)
        assertFalse(opening.needsAction)
    }

    @Test fun stopOverridesAnyPendingConsentAndPreservesRecoveryDuty() {
        val state = frostSetupPresentation(review.copy(frost = review.frost!!.copy(
            stage = RoundtableFrostFormationStage.STOPPED, retirementBlocked = true)))
        assertTrue(state.stopped)
        assertFalse(state.showApproval)
        assertTrue(state.instruction.contains("Keep this installation"))
        assertTrue(frostSetupPresentation(review.copy(stage = RoundtableFormationStage.CANCELED)).stopped)
    }

    @Test fun activeKeyCreationWithRecoveryDutyNeverClaimsSetupStopped() {
        for (stage in listOf(RoundtableFrostFormationStage.KEY_CONFIRMATIONS, RoundtableFrostFormationStage.VERIFYING_RECOVERY)) {
            val p = joined.copy(frost = frost.copy(stage = stage, retirementBlocked = true))
            val state = frostSetupPresentation(p)
            assertFalse(state.stopped, "Recovery retention is normal during $stage")
            assertTrue(state.working)
            assertFalse(state.showApproval)
            assertFalse(p.message().contains("stopped", ignoreCase = true))
            val snapshot = RoundtableSnapshot.Joining("", p.message(), progress = p, walletType = RoundtableWalletType.FROST)
            assertEquals("Forming", tableRowFacts(RoundtableTableSummary("a", snapshot)).status)
        }
    }

    @Test fun onlyCreatorGetsInvitationInstructions() {
        val p = joined.copy(claimedSeats = 1)
        assertTrue(frostSetupPresentation(p, creator = true).instruction.contains("Share the remaining invitations"))
        assertFalse(frostSetupPresentation(p).needsAction)
        assertFalse(frostSetupPresentation(p).instruction.contains("Share the remaining invitations"))
    }

    @Test fun memberNamesDoNotReplaceIdentityWithAnUnexplainedKey() {
        val member = RoundtableMemberSeat(1, sealPublic = "a".repeat(64), claimed = true)
        assertEquals("Member 1 · Started the table", formationMemberName(member, 1, 2))
        assertEquals("You", formationMemberName(member, 1, 1))
        assertEquals("Jon · You", formationMemberName(member.copy(name = "Jon"), 1, 1))
        assertEquals("You", formationMemberName(member.copy(name = "Jon", nameConflict = true), 1, 1))
    }

    @Test fun sidebarKeepsFormationDistinctFromWalletAttention() {
        val snapshot = RoundtableSnapshot.Joining("", "", progress = joined, walletType = RoundtableWalletType.FROST)
        assertEquals("Forming", tableRowFacts(RoundtableTableSummary("a", snapshot)).status)
        val facts = tableRowFacts(RoundtableTableSummary("a", snapshot.copy(progress = review)))
        assertEquals("Forming", facts.status)
        assertTrue(facts.forming)
        assertEquals(0, facts.attention)
    }
}
