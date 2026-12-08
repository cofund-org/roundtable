package org.roundtable.ui.screens

import org.roundtable.*

internal val RoundtableRecoveryKit.backupBusy: Boolean get() = saving ||
    (walletType == RoundtableWalletType.FROST && frostBackupState in setOf(RoundtableFrostBackupState.EXPORTING, RoundtableFrostBackupState.VERIFYING))

/**
 * What the screen says while a FROST setup finishes on this device. Nobody is asked to back up
 * here: the device checks its own copy of the recovery information, then the wallet opens.
 * Display only. The host's canOpenWallet decides when the wallet opens.
 */
internal fun recoverySetupPresentation(kit: RoundtableRecoveryKit): FormationSetupPresentation {
    val step = FormationSetupStep.REVIEW
    if (!kit.backupBusy && kit.walletType == RoundtableWalletType.FROST && kit.frostBackupState == RoundtableFrostBackupState.FAILED)
        return FormationSetupPresentation(step, "Wallet setup could not finish",
            "This device could not check its recovery information. Your wallet setup is kept.",
            "Try again.", "Setup needs attention", needsAction = true)
    if (!kit.canOpenWallet) return FormationSetupPresentation(step, "Finishing wallet setup",
        "Everyone approved the wallet. This device is checking its recovery information.",
        "Keep RoundTable open.", "Finishing setup", working = true)
    return FormationSetupPresentation(step, "Finishing wallet setup",
        "Setup is verified on this device.", "Opening your wallet.", "Finishing setup", working = true)
}
