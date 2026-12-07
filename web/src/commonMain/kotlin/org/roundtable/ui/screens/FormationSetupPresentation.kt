package org.roundtable.ui.screens

import org.roundtable.*

/** Human stages group protocol rounds; only native evidence advances them. */
enum class FormationSetupStep(val label: String) {
    MEMBERS("Members"), KEY("Create wallet"), REVIEW("Review"), RECOVERY("Recovery"),
}

data class FormationSetupPresentation(
    val step: FormationSetupStep,
    val title: String,
    val detail: String,
    val instruction: String,
    val status: String,
    val needsAction: Boolean = false,
    val stopped: Boolean = false,
    val blocked: Boolean = false,
    val ready: Boolean = false,
    val showApproval: Boolean = false,
    val working: Boolean = false,
)

/** An accepted invitation supplies identity, never evidence that members joined or approved. */
internal fun pendingSetupPresentation(phase: RoundtableSetupPendingPhase): FormationSetupPresentation =
    if (phase == RoundtableSetupPendingPhase.NEEDS_RECHECK)
        FormationSetupPresentation(FormationSetupStep.MEMBERS, "Your seat is saved. Waiting for setup updates.",
            "", "", "Waiting for setup")
    else FormationSetupPresentation(FormationSetupStep.MEMBERS, "Setting up your seat…",
        "", "", "Joining", working = true)

internal fun pendingSetupName(context: RoundtableSetupContext): String =
    context.tableName?.takeIf { it.isNotBlank() } ?: "Joining table"

/** A generic WAITING_PARTICIPANTS stage can include DKG. Never let it override FROST facts. */
fun frostSetupPresentation(p: RoundtableFormationProgress?, creator: Boolean = false): FormationSetupPresentation {
    val f = p?.frost
    val n = p?.participantCount ?: 0
    val joined = p != null && n > 0 && p.claimedSeats >= n
    val keyReady = f?.recoveryVerified == true
    val approved = n > 0 && p?.approvals == n
    val agreed = approved && keyReady && f.recoveryAcknowledgments == n
    val step = when {
        !joined -> FormationSetupStep.MEMBERS
        !keyReady -> FormationSetupStep.KEY
        !agreed -> FormationSetupStep.REVIEW
        else -> FormationSetupStep.RECOVERY
    }
    val keepOpen = if (n == 2) "Keep RoundTable open on both devices." else "Keep RoundTable open on all $n members’ devices."
    if (p?.setupStopped == true) {
        return FormationSetupPresentation(step, "Setup has stopped", "This device is no longer advancing wallet setup.",
            if (p.retainingRecoveryAfterStop) "Keep this installation. It still needs to preserve and share recovery information from contributions already sent."
            else "Return to your tables to see the saved setup and available next steps.", "Setup stopped", stopped = true)
    }
    if (p == null || n <= 0) return FormationSetupPresentation(FormationSetupStep.MEMBERS,
        "Checking saved setup", "Loading the membership and setup progress saved on this device.",
        "No action needed while RoundTable checks.", "Checking setup", working = true)
    if (!joined) return FormationSetupPresentation(step, "Waiting for members to join",
        "${p.claimedSeats.coerceIn(0, n)} of $n members have joined.",
        if (creator) "Share the remaining invitations."
        else if (!p.ownJoinSaved) "Keep RoundTable open while your place is saved."
        else "Your place is saved.",
        "${p.claimedSeats.coerceIn(0, n)} of $n joined", needsAction = creator)
    if (!keyReady) {
        val checking = f?.stage == RoundtableFrostFormationStage.VERIFYING_RECOVERY
        return FormationSetupPresentation(FormationSetupStep.KEY,
            if (checking) "Checking the shared wallet" else "Creating your shared wallet",
            when {
                f?.setupAgreed != true -> "Checking the members and signing rule."
                checking -> "Verifying the shared key and recovery information."
                else -> "Your devices are creating the shared key."
            }, "$keepOpen", "Creating wallet", working = true)
    }
    if (agreed) {
        val ready = f.backupState == RoundtableFrostBackupState.VERIFIED && f.activated
        return FormationSetupPresentation(FormationSetupStep.RECOVERY,
            if (ready) "Your wallet is ready" else "Save your recovery kit",
            if (ready) "Setup and your recovery file have been verified on this device."
            else "Everyone approved the wallet. Your phrase and the table recovery file are both needed to restore your share.",
            when (f.backupState) {
                RoundtableFrostBackupState.EXPORTING -> "Saving your recovery file."
                RoundtableFrostBackupState.VERIFYING -> "Checking the file you saved."
                RoundtableFrostBackupState.FAILED -> "Save the recovery file again. RoundTable will check the saved copy automatically."
                RoundtableFrostBackupState.VERIFIED -> if (ready) "You can now open the wallet." else "Finishing setup on this device."
                else -> "Next, save your recovery file. RoundTable will check the saved copy automatically."
            }, if (ready) "Wallet ready" else "Recovery kit needed",
            needsAction = f.backupState in setOf(RoundtableFrostBackupState.REQUIRED, RoundtableFrostBackupState.FAILED), ready = ready,
            working = !ready && f.backupState in setOf(RoundtableFrostBackupState.EXPORTING, RoundtableFrostBackupState.VERIFYING, RoundtableFrostBackupState.VERIFIED))
    }
    val mayApprove = p.canApprove && p.candidateId != null && !p.ownApprovalSaved
    if (mayApprove) return FormationSetupPresentation(FormationSetupStep.REVIEW, "Review your shared wallet",
        "The shared key is ready. Check the members and signing rule below before you approve.",
        "Every member must approve this setup. You’ll save your recovery kit afterward.",
        "Your approval needed", needsAction = true, showApproval = true)
    if (p.ownApprovalSaved && !approved) return FormationSetupPresentation(FormationSetupStep.REVIEW,
        "Waiting for wallet approvals", "Your approval is saved. ${p.approvals?.let { "$it of $n approvals have been received on this device." } ?: "Checking the other members’ approvals."}",
        "No further approval needed from you. Ask the other members to review the wallet in RoundTable.", "Waiting for approvals")
    return FormationSetupPresentation(FormationSetupStep.REVIEW,
        if (approved) "Finishing the shared setup" else "Preparing the wallet for review",
        if (approved) "All $n approvals have arrived. Your devices are exchanging the last setup confirmations."
        else "The shared key is verified. Your device is preparing the wallet details for review.",
        "$keepOpen", if (approved) "Finishing setup" else "Preparing review", working = true)
}

/** Friendly labels are display-only; full authenticated keys remain available in details. */
internal fun formationMemberName(member: RoundtableMemberSeat?, seat: Int, localSeat: Int?): String {
    val name = member?.name?.takeIf { it.isNotBlank() && !member.nameConflict }
    return when {
        seat == localSeat -> name?.let { "$it · You" } ?: "You"
        name != null -> name
        seat == 1 -> "Member 1 · Started the table"
        else -> "Member $seat"
    }
}

/** MuSig2 aggregates public keys; P2WSH assembles a script. Neither runs FROST's DKG. */
internal fun formationSetupSteps(type: RoundtableWalletType?): List<FormationSetupStep> =
    if (type == RoundtableWalletType.FROST) FormationSetupStep.entries
    else listOf(FormationSetupStep.MEMBERS, FormationSetupStep.REVIEW, FormationSetupStep.RECOVERY)

internal fun formationProtocolLabel(type: RoundtableWalletType): String = when (type) {
    RoundtableWalletType.MUSIG2 -> "Taproot · MuSig2"
    RoundtableWalletType.SCRIPT_MULTISIG -> "Script multisig · P2WSH"
    RoundtableWalletType.FROST -> "Taproot · FROST"
}

/** Counts alone never authorize consent or establish completion. Those are native decisions. */
internal fun formationSetupPresentation(
    type: RoundtableWalletType,
    p: RoundtableFormationProgress?,
    creator: Boolean = false,
): FormationSetupPresentation {
    if (type == RoundtableWalletType.FROST) return frostSetupPresentation(p, creator)
    val n = p?.participantCount ?: 0
    val joined = p != null && n > 0 && (p.claimedSeats >= n || p.completeRoster)
    val step = if (joined) FormationSetupStep.REVIEW else FormationSetupStep.MEMBERS
    if (p?.setupStopped == true)
        return FormationSetupPresentation(step, "Setup has stopped", "This device is no longer advancing wallet setup.",
            "Return to your tables to see the saved setup and available next steps.", "Setup stopped", stopped = true)
    if (p == null || n <= 0) return FormationSetupPresentation(FormationSetupStep.MEMBERS,
        "Checking saved setup", "Loading the membership and setup progress saved on this device.",
        "No action needed while RoundTable checks.", "Checking setup", working = true)
    val incompatibility = p.incompatibility
    if (incompatibility != null) return FormationSetupPresentation(FormationSetupStep.REVIEW,
        "This device can’t use this setup", when (incompatibility) {
            RoundtableFormationIncompatibility.POLICY_CHOICE -> "The wallet type or signing rule does not match the setup accepted by this device."
            RoundtableFormationIncompatibility.OWN_KEY_MISMATCH -> "The proposed wallet does not contain the key saved for your seat."
            RoundtableFormationIncompatibility.CHAIN -> "The proposed wallet uses a different network."
            RoundtableFormationIncompatibility.UNSUPPORTED_POLICY -> "This device does not support the proposed wallet configuration."
            RoundtableFormationIncompatibility.SCRIPT_MISMATCH -> "The wallet script does not match the agreed configuration."
        }, "Check the setup details with the other members.",
        "Setup needs attention", needsAction = true, blocked = true)
    if (p.stage == RoundtableFormationStage.READY) return FormationSetupPresentation(FormationSetupStep.RECOVERY,
        "Your wallet setup is agreed", "Every member approved this wallet. Next, protect your key and save the table’s recovery information.",
        "RoundTable will guide you through your recovery kit before you open the wallet.", "Recovery kit next")
    if (p.stage == RoundtableFormationStage.CERTIFIED_HANDOFF) return FormationSetupPresentation(FormationSetupStep.REVIEW,
        "Finishing wallet setup", "The wallet agreement is verified.",
        "Keep RoundTable open.", "Finishing setup", working = true)
    if (!joined) return FormationSetupPresentation(FormationSetupStep.MEMBERS, "Waiting for members to join",
        "${p.claimedSeats.coerceIn(0, n)} of $n members have joined.",
        if (creator) "Share the remaining invitations."
        else if (!p.ownJoinSaved) "Keep RoundTable open while your place is saved."
        else "Your place is saved.",
        "${p.claimedSeats.coerceIn(0, n)} of $n joined", needsAction = creator)
    if (p.canApprove && p.candidateId != null && !p.ownApprovalSaved)
        return FormationSetupPresentation(FormationSetupStep.REVIEW, "Review your shared wallet",
            "All $n members have joined. Check the members and signing rule below before you approve.",
            "Every member must approve this setup. You’ll save your recovery kit afterward.",
            "Your approval needed", needsAction = true, showApproval = true)
    if (p.ownApprovalSaved && p.approvals != n) return FormationSetupPresentation(FormationSetupStep.REVIEW,
        "Waiting for wallet approvals",
        "Your approval is saved. ${p.approvals?.let { "$it of $n approvals have been received on this device." } ?: "Checking the other members’ approvals."}",
        if (type == RoundtableWalletType.MUSIG2) "All $n members must approve the initial setup. No further approval needed from you."
        else "All $n members must approve the initial setup, even when fewer can sign payments. No further approval needed from you.",
        "Waiting for approvals")
    if (p.approvals == n) return FormationSetupPresentation(FormationSetupStep.REVIEW,
        "Finishing wallet setup", "All $n approvals have arrived. RoundTable is verifying and sharing the final wallet agreement.",
        "Keep RoundTable open.", "Finishing setup", working = true)
    return FormationSetupPresentation(FormationSetupStep.REVIEW, "Preparing your wallet for review",
        if (type == RoundtableWalletType.MUSIG2)
            "Combining the members’ public keys."
        else "Checking the members’ public keys and signing rule.",
        "Keep RoundTable open.", "Preparing review", working = true)
}
