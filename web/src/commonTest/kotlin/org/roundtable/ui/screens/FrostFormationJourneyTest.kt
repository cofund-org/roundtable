package org.roundtable.ui.screens

import kotlin.test.*
import org.roundtable.*

class FrostFormationJourneyTest {
    private fun progress() = RoundtableFormationProgress(
        RoundtableFormationStage.WAITING_APPROVALS, claimedSeats = 3, completeRoster = true,
        approvals = 0, ownJoinSaved = true, ownApprovalSaved = false, participantCount = 3,
    )
    private fun frost() = RoundtableFrostFormationProgress(
        RoundtableFrostFormationStage.KEY_CONTRIBUTIONS, true, 2, null, false, null,
        RoundtableFrostBackupState.REQUIRED, false,
    )

    @Test fun frostOffersOnlyQualifiedQuorumsAndRequiresHostCapability() {
        assertEquals(listOf(RoundtableQuorum.TWO_OF_TWO, RoundtableQuorum.TWO_OF_THREE, RoundtableQuorum.THREE_OF_FIVE), RoundtableQuorum.offered(RoundtableWalletType.FROST))
        assertEquals(RoundtableQuorum.TWO_OF_TWO, RoundtableQuorum.coerce(RoundtableWalletType.FROST, RoundtableQuorum.TWO_OF_TWO))
        assertFalse(RoundtableHostCapabilities().canCreateFrost)
    }

    @Test fun frostKeepsDefaultAndExplicitTwoMemberChoiceWhenSwitchingTypes() {
        val default = RoundtableTableDraft("Ice").withWalletType(RoundtableWalletType.FROST)
        assertEquals(RoundtableQuorum.DEFAULT, default.quorum)
        val twoOfThree = RoundtableTableDraft("Ice", RoundtableQuorum.TWO_OF_THREE).withWalletType(RoundtableWalletType.FROST)
        assertEquals(RoundtableQuorum.TWO_OF_THREE, twoOfThree.quorum)
        val two = RoundtableTableDraft("Ice", RoundtableQuorum.TWO_OF_TWO, "Marta")
            .withWalletType(RoundtableWalletType.FROST)
        assertEquals(RoundtableQuorum.TWO_OF_TWO, two.quorum)
        assertEquals("Marta", two.initialMemberName)
        assertEquals(RoundtableQuorum.TWO_OF_TWO, two.withWalletType(RoundtableWalletType.MUSIG2).quorum)
        assertEquals(RoundtableQuorum.TWO_OF_TWO, two.withWalletType(RoundtableWalletType.SCRIPT_MULTISIG).quorum)
    }

    @Test fun twoOfTwoCopyRequiresBothMembersAndReadbackStillGatesActivation() {
        assertEquals("Both members must sign every payment together", frostSigningRule(2, 2))
        assertEquals("The proposer signs first. Each payment needs one other member from its signing group.", frostSigningRule(2, 3))
        assertEquals("The proposer signs first. Each payment needs 2 other members from its signing group.", frostSigningRule(3, 5))
        val ready = progress().copy(participantCount = 2, claimedSeats = 2, approvals = 2,
            frost = frost().copy(stage = RoundtableFrostFormationStage.RECOVERY_REQUIRED,
                keyContributions = 2, keyConfirmations = 2, recoveryVerified = true, recoveryAcknowledgments = 2))
        val joining = RoundtableSnapshot.Joining("", "", progress = ready,
            tableName = "Ice", threshold = 2, walletType = RoundtableWalletType.FROST)
        assertNotNull(joining.frostRecoveryRequirement())
        assertNull(joining.copy(progress = ready.copy(approvals = 1)).frostRecoveryRequirement())
        assertNull(joining.copy(progress = ready.copy(frost = ready.frost!!.copy(recoveryAcknowledgments = 1))).frostRecoveryRequirement())
        val steps = formationJourney(RoundtableWalletType.FROST, ready)
        assertEquals(FormationStepState.COMPLETE, steps.first { it.id == "approve" }.state)
        assertEquals(FormationStepState.CURRENT, steps.first { it.id == "kit" }.state)
        assertEquals(FormationStepState.UPCOMING, steps.first { it.id == "ready" }.state)
        val kit = RoundtableRecoveryKit(tableName = "Ice", fileName = "ice.table", threshold = 2, participantCount = 2,
            wordsConfirmed = true, fileSaved = true, walletType = RoundtableWalletType.FROST)
        assertTrue(kit.formedLine.contains("Both members must sign"))
        assertFalse(kit.canOpenWallet)
        assertTrue(kit.copy(frostBackupState = RoundtableFrostBackupState.VERIFIED, frostActivated = true).canOpenWallet)
        assertFalse(kit.copy(fileSaved = false, frostBackupState = RoundtableFrostBackupState.VERIFIED, frostActivated = true).canOpenWallet)
    }

    @Test fun genericApprovalStageDoesNotInventFrostKeyOrSetup() {
        val steps = formationJourney(RoundtableWalletType.FROST, progress())
        assertEquals(FormationStepState.COMPLETE, steps.first { it.id == "join" }.state)
        assertEquals(FormationStepState.CURRENT, steps.first { it.id == "setup" }.state)
        assertEquals(FormationStepState.UPCOMING, steps.first { it.id == "key" }.state)
        assertEquals(FormationStepState.UPCOMING, steps.first { it.id == "approve" }.state)
    }

    @Test fun allContributionsStillNeedTheRecoveryCertificate() {
        val p = progress().copy(frost = frost().copy(keyContributions = 3, keyConfirmations = 3))
        val steps = formationJourney(RoundtableWalletType.FROST, p)
        assertEquals(FormationStepState.CURRENT, steps.first { it.id == "key" }.state)
        assertEquals(FormationStepState.UPCOMING, steps.first { it.id == "approve" }.state)
    }

    @Test fun backupFailureKeepsVerifiedKeyAndAgreement() {
        val p = progress().copy(approvals = 3, ownApprovalSaved = true, frost = frost().copy(
            recoveryVerified = true, recoveryAcknowledgments = 3, backupState = RoundtableFrostBackupState.FAILED))
        val steps = formationJourney(RoundtableWalletType.FROST, p)
        assertEquals(FormationStepState.COMPLETE, steps.first { it.id == "key" }.state)
        assertEquals(FormationStepState.COMPLETE, steps.first { it.id == "finish" }.state)
        assertEquals(FormationStepState.CURRENT, steps.first { it.id == "kit" }.state)
        assertEquals(FormationStepState.UPCOMING, steps.first { it.id == "ready" }.state)
    }

    @Test fun savedFileAndConfirmedWordsCannotBypassReadback() {
        val kit = RoundtableRecoveryKit(tableName = "Ice", fileName = "ice.table", threshold = 2,
            participantCount = 3,  wordsConfirmed = true, fileSaved = true,
            walletType = RoundtableWalletType.FROST)
        assertFalse(kit.canOpenWallet)
        assertFalse(kit.copy(frostBackupState = RoundtableFrostBackupState.VERIFYING).canOpenWallet)
        assertFalse(kit.copy(frostBackupState = RoundtableFrostBackupState.FAILED).canOpenWallet)
        assertFalse(kit.copy(frostBackupState = RoundtableFrostBackupState.VERIFIED).canOpenWallet)
        assertTrue(kit.copy(frostBackupState = RoundtableFrostBackupState.VERIFIED, frostActivated = true).canOpenWallet)
        assertTrue(kit.copy(walletType = RoundtableWalletType.SCRIPT_MULTISIG, fileSaved = false).canOpenWallet)
    }

    @Test fun recoveryKitCanOpenBeforeWalletSnapshotOnlyAfterCompleteAgreement() {
        val ready = progress().copy(approvals = 3, frost = frost().copy(
            stage = RoundtableFrostFormationStage.RECOVERY_REQUIRED,
            recoveryVerified = true, recoveryAcknowledgments = 3,
        ))
        val joining = RoundtableSnapshot.Joining("", "", progress = ready,
            tableName = "Ice", threshold = 2, walletType = RoundtableWalletType.FROST)
        assertNotNull(joining.frostRecoveryRequirement())
        assertNull(joining.copy(walletType = RoundtableWalletType.MUSIG2).frostRecoveryRequirement())
        assertNull(joining.copy(progress = ready.copy(approvals = 2)).frostRecoveryRequirement())
        assertNull(joining.copy(progress = ready.copy(frost = ready.frost!!.copy(recoveryAcknowledgments = null))).frostRecoveryRequirement())
        assertNull(joining.copy(progress = ready.copy(frost = ready.frost!!.copy(recoveryVerified = false))).frostRecoveryRequirement())
        assertNull(joining.copy(progress = ready.copy(frost = ready.frost!!.copy(stage = RoundtableFrostFormationStage.KEY_CONFIRMATIONS))).frostRecoveryRequirement())
    }

    @Test fun scriptAndMusigShareFormationWithoutNonceOrDkgStep() {
        val script = formationJourney(RoundtableWalletType.SCRIPT_MULTISIG, progress())
        val musig = formationJourney(RoundtableWalletType.MUSIG2, progress())
        assertEquals(script, musig)
        assertEquals(listOf("join", "setup", "approve", "finish", "kit", "ready"), script.map { it.id })
        assertEquals(FormationStepState.CURRENT, script.first { it.id == "setup" }.state)
    }

    @Test fun stoppedSetupWithRecoveryDutyDoesNotClaimGlobalFailure() {
        val f = frost().copy(stage = RoundtableFrostFormationStage.STOPPED, retirementBlocked = true)
        assertEquals("Setup stopped; retaining recovery data", f.message())
        assertFalse(f.copy(retirementBlocked = false).message().contains("never"))
    }
}
