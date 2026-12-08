package org.roundtable.ui.screens

import kotlin.test.*
import org.roundtable.*

class RecoverySetupPresentationTest {
    private val kit = RoundtableRecoveryKit(tableName = "Test", fileName = "test.table", threshold = 2,
        participantCount = 3, walletType = RoundtableWalletType.FROST)

    @Test fun scriptAndMusigNeverWaitForABackup() {
        for (type in listOf(RoundtableWalletType.SCRIPT_MULTISIG, RoundtableWalletType.MUSIG2)) {
            val plain = kit.copy(walletType = type)
            assertTrue(plain.canOpenWallet)
            assertFalse(plain.copy(saving = true).canOpenWallet)
        }
    }
    @Test fun frostWaitsOnlyForItsOwnCheckAndActivation() {
        assertFalse(kit.canOpenWallet)
        assertFalse(kit.copy(frostActivated = true).canOpenWallet)
        val verified = kit.copy(frostBackupState = RoundtableFrostBackupState.VERIFIED)
        assertFalse(verified.canOpenWallet)
        // Neither a confirmed phrase nor a saved file is part of the gate any more.
        assertTrue(verified.copy(frostActivated = true).canOpenWallet)
        assertFalse(kit.copy(wordsConfirmed = true, fileSaved = true).canOpenWallet)
    }
    @Test fun finishingSetupNeverAsksThePersonToBackUp() {
        for (k in listOf(kit, kit.copy(saving = true), kit.copy(frostBackupState = RoundtableFrostBackupState.VERIFYING),
            kit.copy(frostBackupState = RoundtableFrostBackupState.VERIFIED),
            kit.copy(frostBackupState = RoundtableFrostBackupState.VERIFIED, frostActivated = true))) {
            val state = recoverySetupPresentation(k)
            assertEquals(FormationSetupStep.REVIEW, state.step)
            assertEquals("Finishing wallet setup", state.title)
            assertTrue(state.working)
            assertFalse(state.needsAction)
            val text = listOf(state.title, state.detail, state.instruction, state.status).joinToString(" ").lowercase()
            for (word in listOf("phrase", "save", "file", "write", "backup", "back up")) assertFalse(word in text, "\"$word\" in: $text")
        }
    }
    @Test fun aFailedCheckIsTruthfulAndRetryable() {
        val failed = recoverySetupPresentation(kit.copy(frostBackupState = RoundtableFrostBackupState.FAILED))
        assertEquals("Wallet setup could not finish", failed.title)
        assertTrue(failed.needsAction)
        assertFalse(failed.working)
        assertFalse(failed.ready)
        assertFalse(failed.stopped)
        // While a retry runs, the screen is busy again and offers nothing to press.
        assertFalse(recoverySetupPresentation(kit.copy(saving = true, frostBackupState = RoundtableFrostBackupState.FAILED)).needsAction)
    }
}
