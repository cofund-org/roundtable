package org.roundtable.ui.screens

import kotlin.test.*
import org.roundtable.*

class RecoverySetupPresentationTest {
    private val kit = RoundtableRecoveryKit(tableName = "Test", fileName = "test.table", threshold = 2,
        participantCount = 3,  words = List(11) { "abandon" } + "about", walletType = RoundtableWalletType.FROST)

    @Test fun fileCompletionDoesNotStandInForPhraseConfirmation() {
        val fileOnly = kit.copy(fileSaved = true, frostBackupState = RoundtableFrostBackupState.VERIFIED, frostActivated = true)
        assertFalse(fileOnly.keyBackupDone)
        assertFalse(fileOnly.canOpenWallet)
        assertFalse(recoverySetupPresentation(fileOnly).ready)
        assertTrue(recoverySetupPresentation(fileOnly).instruction.contains("writing down"))
    }
    @Test fun recoveryRemainsTheFinalStageWhileItsOwnWorkProgresses() {
        for (k in listOf(kit, kit.copy(wordsConfirmed = true), kit.copy(saving = true), kit.copy(words = emptyList()))) {
            assertEquals(FormationSetupStep.RECOVERY, recoverySetupPresentation(k).step)
            assertFalse(recoverySetupPresentation(k).ready)
        }
    }
    @Test fun frostRequiresBothVerifiedFileAndActivationBeforeReady() {
        val confirmed = kit.copy(wordsConfirmed = true, fileSaved = true)
        assertFalse(recoverySetupPresentation(confirmed).ready)
        assertFalse(recoverySetupPresentation(confirmed.copy(frostActivated = true)).ready)
        val verified = confirmed.copy(frostBackupState = RoundtableFrostBackupState.VERIFIED)
        assertFalse(verified.canOpenWallet)
        assertTrue(recoverySetupPresentation(verified).working)
        assertTrue(recoverySetupPresentation(verified.copy(frostActivated = true)).ready)
    }
    @Test fun busyAndFailedFileStatesAreTruthfulAndRetryable() {
        val confirmed = kit.copy(wordsConfirmed = true)
        assertTrue(recoverySetupPresentation(confirmed.copy(saving = true)).working)
        val verifying = recoverySetupPresentation(confirmed.copy(saving = true, frostBackupState = RoundtableFrostBackupState.VERIFYING))
        assertEquals("Checking your saved file", verifying.title)
        assertFalse(verifying.needsAction)
        val failed = recoverySetupPresentation(confirmed.copy(frostBackupState = RoundtableFrostBackupState.FAILED))
        assertTrue(failed.needsAction)
        assertFalse(failed.ready)
        assertFalse(failed.stopped)
    }
    @Test fun optionalFileDoesNotBecomeANewGateForScriptOrMusig() {
        for (type in listOf(RoundtableWalletType.SCRIPT_MULTISIG, RoundtableWalletType.MUSIG2)) {
            val confirmed = kit.copy(walletType = type, wordsConfirmed = true)
            assertTrue(confirmed.canOpenWallet)
            assertFalse(recoverySetupPresentation(confirmed).ready) // Don't claim the optional file was saved.
            assertTrue(recoverySetupPresentation(confirmed.copy(fileSaved = true)).ready)
        }
    }

}
