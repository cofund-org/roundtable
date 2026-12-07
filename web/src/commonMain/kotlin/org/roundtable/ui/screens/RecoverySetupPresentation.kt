package org.roundtable.ui.screens

import org.roundtable.*

internal val RoundtableRecoveryKit.keyBackupDone: Boolean get() = wordsConfirmed
internal val RoundtableRecoveryKit.fileBackupDone: Boolean get() = fileSaved &&
    (walletType != RoundtableWalletType.FROST || frostBackupState == RoundtableFrostBackupState.VERIFIED)
internal val RoundtableRecoveryKit.backupBusy: Boolean get() = saving ||
    (walletType == RoundtableWalletType.FROST && frostBackupState in setOf(RoundtableFrostBackupState.EXPORTING, RoundtableFrostBackupState.VERIFYING))

/** Backup progress is local. Never replace the host's canOpenWallet gate with display completion. */
internal fun recoverySetupPresentation(kit: RoundtableRecoveryKit): FormationSetupPresentation {
    val step = FormationSetupStep.RECOVERY
    if (kit.backupBusy) {
        val verifying = kit.walletType == RoundtableWalletType.FROST && kit.frostBackupState == RoundtableFrostBackupState.VERIFYING
        return FormationSetupPresentation(step, if (verifying) "Checking your saved file" else "Saving your table file",
            if (verifying) "RoundTable is checking that the saved copy can restore your table setup."
            else "Choose where to keep the file. RoundTable will check the saved copy automatically.",
            "Keep RoundTable open until this finishes.", "Saving recovery kit", working = true)
    }
    if (!kit.keyBackupDone) {
        if (kit.words.size != 12) return FormationSetupPresentation(step, "Preparing your recovery kit",
            "Loading the recovery information saved on this device.", "No action needed while RoundTable checks.",
            "Preparing recovery kit", working = true)
        return FormationSetupPresentation(step, "Save your recovery kit",
            "Everyone approved the wallet. Back up your recovery phrase and table file so you can restore your part of it.",
            "Start by writing down your recovery phrase.", "Recovery kit needed", needsAction = true)
    }
    if (!kit.fileBackupDone) {
        val failed = kit.walletType == RoundtableWalletType.FROST && kit.frostBackupState == RoundtableFrostBackupState.FAILED
        return FormationSetupPresentation(step, if (failed) "Try saving the file again" else "Save your table file",
            if (failed) "The file wasn’t saved and verified. Your wallet setup is kept, so you can try again."
            else "Your phrase is backed up. The table file holds the other information needed to restore this table.",
            if (kit.walletType == RoundtableWalletType.FROST) "Both backups are needed. RoundTable checks the saved file."
            else "Save the file now, or save it later from the wallet’s Members page.",
            "Recovery file needed", needsAction = true)
    }
    if (!kit.canOpenWallet) return FormationSetupPresentation(step, "Finishing wallet setup",
        "Your backups are ready. RoundTable is finishing setup on this device.", "No action needed while this finishes.",
        "Finishing setup", working = true)
    return FormationSetupPresentation(step, "Your wallet is ready",
        "Your recovery kit is complete. Keep your key backup and table file somewhere safe.",
        "You can now open your shared wallet.", "Wallet ready", ready = true)
}
