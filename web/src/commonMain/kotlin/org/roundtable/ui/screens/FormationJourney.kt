/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hairlineColor
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.theme.frostAccent
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.forSymbols
import org.roundtable.ui.theme.roundtableColors

enum class FormationStepState { COMPLETE, CURRENT, UPCOMING, STOPPED }
data class FormationJourneyStep(val id: String, val title: String, val detail: String, val state: FormationStepState)

/** Build the journey from verified facts. A later-looking screen or a local send is not proof. */
fun formationJourney(type: RoundtableWalletType, progress: RoundtableFormationProgress?): List<FormationJourneyStep> {
    val p = progress
    val n = p?.participantCount ?: 0
    val joined = n > 0 && p != null && p.claimedSeats >= n
    val stopped = p?.setupStopped == true
    val descriptions = mutableListOf<Triple<String, String, String>>()
    val done = mutableListOf<Boolean>()
    fun step(id: String, title: String, detail: String, complete: Boolean) {
        descriptions += Triple(id, title, detail); done += complete
    }
    step("join", "Members join", if (p == null) "Checking saved membership information." else
        "${p.claimedSeats} of $n members joined." + if (p.ownJoinSaved && p.localPublicationPending) " Your acceptance is saved · waiting to send." else "", joined)
    if (type == RoundtableWalletType.FROST) {
        val f = p?.frost
        step("setup", "Agree on the setup", if (f?.setupAgreed == true) "Everyone agreed on the same members and signing rule." else "Checking that everyone has the same members and signing rule.", f?.setupAgreed == true)
        val contributions = f?.keyContributions?.let { "$it of $n encrypted contributions received. " }.orEmpty()
        val confirmations = f?.keyConfirmations?.let { "$it of $n key confirmations received. " }.orEmpty()
        step("key", "Create the shared wallet key", if (f?.recoveryVerified == true) "Shared key and recovery certificate verified." else when (f?.stage) {
            RoundtableFrostFormationStage.KEY_CONFIRMATIONS -> confirmations + "Confirming the same shared result."
            RoundtableFrostFormationStage.VERIFYING_RECOVERY -> "Verifying the key-generation certificate and saving common recovery information."
            else -> contributions + "Members’ devices create the wallet key together."
        }, f?.recoveryVerified == true)
    } else {
        val admitted = p != null && (p.canApprove || p.ownApprovalSaved ||
            p.stage in setOf(RoundtableFormationStage.CERTIFIED_HANDOFF, RoundtableFormationStage.READY))
        step("setup", "Prepare wallet setup", "Preparing the wallet details for everyone to review.", admitted)
    }
    val approved = n > 0 && (p?.approvals == n ||
        (type != RoundtableWalletType.FROST && p?.stage in setOf(RoundtableFormationStage.CERTIFIED_HANDOFF, RoundtableFormationStage.READY)))
    step("approve", "Everyone approves the wallet", when {
        p?.ownApprovalSaved == true && p.localPublicationPending -> "Your approval is saved on this device · waiting to send."
        p?.ownApprovalSaved == true -> "Your approval is saved · ${p.approvals?.let { "$it of $n approved" } ?: "checking other approvals"}."
        p?.canApprove == true -> "Your action needed · review the resulting wallet before approving."
        else -> "All members review and approve the resulting wallet."
    }, approved)
    if (type == RoundtableWalletType.FROST) {
        val f = p?.frost
        val agreed = approved && n > 0 && f?.recoveryAcknowledgments == n && f.recoveryVerified
        step("finish", "Finish the agreement", f?.recoveryAcknowledgments?.let {
            "$it of $n recovery confirmations verified. These confirm saved recovery information on members’ devices."
        } ?: "Collecting final approvals and recovery confirmations.", agreed)
        step("kit", "Save your recovery kit", when (f?.backupState) {
            RoundtableFrostBackupState.EXPORTING -> "Saving the common table recovery file."
            RoundtableFrostBackupState.VERIFYING -> "Reading back and verifying your saved file."
            RoundtableFrostBackupState.VERIFIED -> "Saved recovery file verified. Keep it with your recovery phrase."
            RoundtableFrostBackupState.FAILED -> "The recovery file could not be verified. Save and verify it again."
            else -> "Keep your phrase and the table’s recovery file. Your phrase alone is not enough; another member’s file also works."
        }, f?.backupState == RoundtableFrostBackupState.VERIFIED)
        step("ready", "Wallet ready", "This device can open the wallet after its own verified backup and activation.", f?.activated == true)
    } else {
        step("finish", "Finish setup", "Finishing the approved wallet on this device.", p?.stage == RoundtableFormationStage.READY)
        step("kit", "Review your recovery kit", "Confirm your phrase backup. Saving the public recovery file is optional.", false)
        step("ready", "Wallet ready", "Open the wallet once your local recovery prompts are satisfied.", false)
    }
    val firstPending = done.indexOfFirst { !it }
    return descriptions.mapIndexed { index, (id, title, detail) -> FormationJourneyStep(id, title, detail, when {
        done[index] -> FormationStepState.COMPLETE
        index == firstPending && stopped -> FormationStepState.STOPPED
        index == firstPending -> FormationStepState.CURRENT
        else -> FormationStepState.UPCOMING
    }) }
}

@Composable
internal fun FormationJourney(type: RoundtableWalletType, progress: RoundtableFormationProgress?, onAction: (RoundtableAction) -> Unit) {
    val colors = roundtableColors
    Column(Modifier.fillMaxWidth().padding(top = 20.dp).testTag("formation_journey")) {
        Text(when (type) {
            RoundtableWalletType.SCRIPT_MULTISIG -> "SCRIPT MULTISIG"
            RoundtableWalletType.MUSIG2 -> "TAPROOT · MUSIG2"
            RoundtableWalletType.FROST -> "TAPROOT · FROST"
        }, style = RoundtableType.kicker10, color = if (type == RoundtableWalletType.FROST) colors.frostAccent else colors.ink(55))
        if (progress?.retainingRecoveryAfterStop == true) Text(
            "Keep this installation while it preserves recovery information. Stopping setup does not erase contributions already sent.",
            style = RoundtableType.bodySub13, color = colors.ink(65), modifier = Modifier.padding(top = 12.dp).testTag("frost_retaining_recovery"))
        formationJourney(type, progress).forEachIndexed { index, step ->
            val current = step.state == FormationStepState.CURRENT
            val color = when (step.state) {
                FormationStepState.COMPLETE -> colors.good
                FormationStepState.CURRENT -> if (type == RoundtableWalletType.FROST) colors.frostAccent else colors.accent
                FormationStepState.STOPPED -> colors.dead
                FormationStepState.UPCOMING -> colors.ink(32)
            }
            Row(Modifier.fillMaxWidth().hairline(hairlineColor(), top = false, bottom = true)
                .padding(vertical = 14.dp).testTag("formation_step_${step.id}")
                .semantics { stateDescription = step.state.name.lowercase() }, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Text(when (step.state) { FormationStepState.COMPLETE -> "✓"; FormationStepState.STOPPED -> "×"; else -> "${index + 1}" },
                    // JetBrains Mono has no ✓, so the tick is set in Inter; numbers and × stay mono.
                    style = if (step.state == FormationStepState.COMPLETE) RoundtableType.monoValue14.forSymbols() else RoundtableType.monoValue14,
                    color = color, modifier = Modifier.width(20.dp))
                Column(Modifier.weight(1f)) {
                    Text(step.title, style = RoundtableType.textPill16, color = if (step.state == FormationStepState.UPCOMING) colors.ink(45) else colors.ink)
                    if (step.state != FormationStepState.UPCOMING) {
                        Spacer(Modifier.height(5.dp))
                        Text(step.detail, style = RoundtableType.bodySub13, color = colors.ink(55))
                    }
                    if (step.id == "approve" && (current || progress?.canApprove == true)) FormationConsent(progress, onAction)
                }
            }
        }
        val frost = progress?.frost
        if (type == RoundtableWalletType.FROST && (frost?.setupFingerprint != null || frost?.parametersFingerprint != null)) {
            var showSetup by remember(frost?.setupFingerprint, frost?.parametersFingerprint) { mutableStateOf(false) }
            Spacer(Modifier.height(12.dp))
            SecondaryPill(if (showSetup) "Hide setup comparison" else "Compare setup", { showSetup = !showSetup }, testTag = "frost_compare_setup")
            if (showSetup) {
                Text("Compare these values with the other members to check that you have the same setup. They do not identify a payment address.",
                    style = RoundtableType.footnote12, color = colors.ink(65), modifier = Modifier.padding(vertical = 10.dp))
                frost?.setupFingerprint?.let { value ->
                    Text("Members and signing rule", style = RoundtableType.bodySub13, color = colors.ink)
                    SelectionContainer { Text(value, style = RoundtableType.monoValue14, color = colors.ink, modifier = Modifier.fillMaxWidth().testTag("frost_setup_fingerprint")) }
                }
                frost?.parametersFingerprint?.let { value ->
                    Spacer(Modifier.height(10.dp))
                    Text("Key-generation parameters", style = RoundtableType.bodySub13, color = colors.ink)
                    SelectionContainer { Text(value, style = RoundtableType.monoValue14, color = colors.ink, modifier = Modifier.fillMaxWidth().testTag("frost_parameters_fingerprint")) }
                }
            }
        }
    }
}
