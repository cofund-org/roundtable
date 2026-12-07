package org.roundtable.ui.screens

import kotlin.test.*
import org.roundtable.*

class FormationStateClassificationTest {
    private fun progress(type: RoundtableWalletType) = RoundtableFormationProgress(
        RoundtableFormationStage.WAITING_PARTICIPANTS, 2, false, null, true, false, 2,
        frost = if (type == RoundtableWalletType.FROST) RoundtableFrostFormationProgress(
            RoundtableFrostFormationStage.KEY_CONFIRMATIONS, true, 2, 1, false, 0,
            RoundtableFrostBackupState.REQUIRED, false, retirementBlocked = true,
        ) else null,
    )

    @Test fun deliveryExpiryAndPendingPublicationAreNotFormationFailureForAnyWallet() {
        for (type in RoundtableWalletType.entries) {
            val p = progress(type).copy(localPublicationPending = true,
                delivery = RoundtableDeliveryProgress(RoundtableDeliveryPhase.STOPPED, 0, 2))
            val state = formationSetupPresentation(type, p)
            assertFalse(p.setupStopped, type.name)
            assertFalse(state.stopped)
            assertFalse(state.blocked)
            assertFalse(state.ready)
            assertFalse(state.showApproval)
            assertTrue(state.working)
            assertFalse(p.message().contains("stopped", ignoreCase = true))
            assertFalse(formationJourney(type, p).any { it.state == FormationStepState.STOPPED })
        }
    }

    @Test fun explicitTerminalStagesOverridePositiveCountsAndConsentForEveryWallet() {
        for (type in RoundtableWalletType.entries) {
            for (stage in listOf(RoundtableFormationStage.STOPPED, RoundtableFormationStage.CANCELED)) {
                val initial = progress(type)
                val p = initial.copy(stage = stage, approvals = 2, completeRoster = true,
                    candidateId = "candidate", canApprove = true,
                    frost = initial.frost?.copy(stage = RoundtableFrostFormationStage.READY,
                        recoveryVerified = true, recoveryAcknowledgments = 2,
                        backupState = RoundtableFrostBackupState.VERIFIED, activated = true))
                val state = formationSetupPresentation(type, p)
                assertTrue(p.setupStopped)
                assertTrue(state.stopped)
                assertFalse(state.showApproval)
                assertFalse(state.ready)
                assertFalse(state.working)
                assertFalse(p.message().contains("ready", ignoreCase = true))
                val screen = RoundtableSnapshot.Joining("", "", progress = p, walletType = type, threshold = 2)
                assertNull(screen.frostRecoveryRequirement())
            }
        }
    }

    @Test fun frostStopIsAuthoritativeEvenBeforeTheGenericStageCatchesUp() {
        val initial = progress(RoundtableWalletType.FROST)
        val stopped = initial.copy(frost = initial.frost!!.copy(stage = RoundtableFrostFormationStage.STOPPED))
        assertTrue(stopped.setupStopped)
        assertTrue(stopped.retainingRecoveryAfterStop)
        assertTrue(frostSetupPresentation(stopped).stopped)
        assertEquals("Setup stopped; retaining recovery data", stopped.message())
        assertTrue(formationJourney(RoundtableWalletType.FROST, stopped).any { it.state == FormationStepState.STOPPED })
    }

    @Test fun recoveryDutyCannotReplaceKeyVerificationOrFinalConsent() {
        val initial = progress(RoundtableWalletType.FROST)
        for (retained in listOf(false, true)) {
            val p = initial.copy(canApprove = true, candidateId = "candidate",
                frost = initial.frost!!.copy(keyConfirmations = 2, retirementBlocked = retained))
            assertFalse(frostSetupPresentation(p).showApproval)
            assertFalse(frostSetupPresentation(p).ready)
            assertFalse(p.retainingRecoveryAfterStop)
        }
    }

    @Test fun realCandidateIncompatibilityRemainsVisibleForScriptAndMusig() {
        for (type in listOf(RoundtableWalletType.SCRIPT_MULTISIG, RoundtableWalletType.MUSIG2)) {
            for (reason in RoundtableFormationIncompatibility.entries) {
                val p = progress(type).copy(incompatibility = reason, canApprove = true, candidateId = "candidate")
                val state = formationSetupPresentation(type, p)
                assertTrue(state.blocked)
                assertTrue(state.needsAction)
                assertFalse(state.showApproval)
                assertFalse(state.working)
            }
        }
    }
}
