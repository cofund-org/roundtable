/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** The core chooses a single compatible all-input group. No union across sessions. */
internal fun RoundtableTallyStatus.displayedSession(): RoundtableTallySession? =
    sessions.singleOrNull { it.manifest == displayManifest }
internal fun RoundtableTallyStatus.displayedGroup(): RoundtableTallyGroup? =
    displayedSession()?.groups?.singleOrNull { it.members == displayGroup }
internal fun RoundtableMotionStatus.displayedSignatureCount(): Int = tally?.signatures ?: signaturesCollected
internal fun RoundtableMotionStatus.displayedThreshold(): Int = tally?.threshold ?: signaturesRequired

internal fun RoundtableMotionSummary.checkingDraft(): Boolean = isPrivateDraft && status.tally?.let {
    it.work == RoundtableTallyWorkState.UNBOUND && !it.approved && !it.approvalAvailable &&
        (it.draft == null || it.draft == RoundtableTallyReadiness.CHECKING)
} == true

internal const val LOADING_PROPOSAL = "Loading proposal…"
internal const val WAITING_FOR_YOU = "Waiting for you"

/** A newly opened wallet can publish a pending projection before reading the signing group. */
private fun RoundtableMotionStatus.checkingSignatureCount(): Boolean = tally?.let {
    it.signatures == 0 && !it.completionKnown && it.work != RoundtableTallyWorkState.UNBOUND &&
        (it.work == RoundtableTallyWorkState.VERIFYING || it.work == RoundtableTallyWorkState.UNKNOWN || it.projectionPending)
} == true

internal fun RoundtableMotionStatus.cardSignatureLabel(): String? = when {
    checkingSignatureCount() -> null
    // An unsent payment has no count: nobody has been asked. Its kicker says it is unsent.
    tally?.let { !it.completionKnown && !it.approved && it.work == RoundtableTallyWorkState.UNBOUND } == true -> null
    else -> "${displayedSignatureCount()}/${displayedThreshold()} signed"
}
internal fun RoundtableTallyStatus.needsAttention(): Boolean =
    !completionKnown && work in setOf(RoundtableTallyWorkState.BLOCKED, RoundtableTallyWorkState.UNKNOWN)

/** Explain a chain-only pause only when every unknown member has that exact
 * reason. Mixed evidence gaps and known negative facts keep their own messages. */
private fun RoundtableTallyAuthor.waitsForChain(): Boolean =
    unknown && !unavailable && reasons.isNotEmpty() && reasons.all { it == RoundtableTallyReason.CHAIN_UNAVAILABLE }
private fun RoundtableTallyStatus.waitsOnlyForChain(): Boolean {
    if (work != RoundtableTallyWorkState.UNKNOWN) return false
    val session = displayedSession() ?: return false
    val group = displayedGroup() ?: return false
    if (group.blocked != 0u || group.unknown == 0u) return false
    return (1..32).filter { group.unknown and (1u shl (it - 1)) != 0u }.all { seat ->
        group.members and (1u shl (seat - 1)) != 0u &&
            session.authors.singleOrNull { it.seatNumber == seat }?.waitsForChain() == true
    }
}

internal fun tallyDraftExplanation(readiness: RoundtableTallyReadiness?, who: String = "another member"): String = when (readiness) {
    RoundtableTallyReadiness.READY -> "Nothing has been sent yet. Approving sends this payment to the table for the others to approve."
    RoundtableTallyReadiness.CHECKING -> "Reading the other members’ signing data. Nothing has been sent and your approval has not been saved."
    // The other member's device publishes signing data for this member's payments only while
    // it runs. Nothing this device does can ask for more.
    RoundtableTallyReadiness.INSUFFICIENT_SUPPLY -> "This device has no signing data from $who for this payment. RoundTable is checking the table relays. Your approval has not been saved."
    RoundtableTallyReadiness.CHAIN_UNAVAILABLE -> "Waiting for current blockchain information before you can approve."
    RoundtableTallyReadiness.STORAGE_UNAVAILABLE, RoundtableTallyReadiness.CAPACITY_UNAVAILABLE -> "This device cannot safely save the signing work yet. Keep its wallet data intact."
    RoundtableTallyReadiness.RECOVERY_REQUIRED -> "This device’s signing history needs attention. Keep its wallet data intact; checking saved messages does not repair that history."
    RoundtableTallyReadiness.POLICY_CHANGING -> "Waiting for the signing-data update to finish before you can approve."
    // Another member's records are missing, contradict each other, or could not be read just
    // now. The app keeps reading them; the person's own way out is to remove the draft.
    RoundtableTallyReadiness.EVIDENCE_UNAVAILABLE -> "This device is missing part of the signing records of $who and keeps asking the relays for them. Nothing has been sent and your approval has not been saved. If this does not clear, discard it and send again."
    else -> "The app cannot verify the signing data yet. Your approval has not been saved."
}

/** Bitcoin outcomes/closure still win. Missing chain information never erases a signed payment. */
internal fun tallyProgressCopy(motion: RoundtableMotionSummary, approvalSaved: Boolean = false, outcomeUncertain: Boolean = false,
    members: TableMembers = TableMembers(), open: Boolean = true): PaymentProgressCopy? {
    val t = motion.status.tally ?: return null
    if (motion.status.phase in setOf(RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED,
            RoundtableMotionPhase.CANNOT_COMPLETE, RoundtableMotionPhase.STOPPED_HERE, RoundtableMotionPhase.DECLINED_HERE)) return null
    val approved = t.approved || approvalSaved
    if (t.completionKnown) return PaymentProgressCopy("Payment fully signed",
        "Waiting for current blockchain information.".takeIf { motion.status.phase == RoundtableMotionPhase.UNKNOWN })
    if (outcomeUncertain) return PaymentProgressCopy(if (approved) "Approved · Checking earlier operation" else "Checking earlier operation",
        "The earlier operation may have been saved. Check its result before taking another action.")
    if (!approved && !t.approvalAvailable && t.work == RoundtableTallyWorkState.PENDING) {
        val groups = t.sessions.flatMap { it.groups }
        val seat = members.mySeat
        if (seat != null && seat in 1..32 && groups.isNotEmpty() && groups.none { (it.members and (1u shl (seat - 1))) != 0u }) {
            val missing = t.seatsStillToSign()
            if (missing.isNotEmpty()) {
                val signers = members.names(missing)
                return PaymentProgressCopy("Waiting for $signers",
                    "This signing group needs $signers. Your seat is outside this group.")
            }
        }
    }
    // An approval on offer stays on offer while its chain reading is renewed. Say what the
    // person can do, not that a reading is being taken.
    if (t.projectionPending && t.approvalAvailable && !approved) return if (t.work == RoundtableTallyWorkState.UNBOUND)
        PaymentProgressCopy("Ready for you to approve", tallyDraftExplanation(RoundtableTallyReadiness.READY))
    else PaymentProgressCopy(WAITING_FOR_YOU)
    // An unsent payment's signing data is read only while its page is open. Its card in the
    // list says what is true there: it has not been sent.
    // Short of signing data, the members this payment waits for are the ones the table waits for.
    val who = members.names(t.draftWaitingSeats.ifEmpty {
        if (t.draft == RoundtableTallyReadiness.INSUFFICIENT_SUPPLY) members.waiting else emptyList() })
    if (!approved && t.work == RoundtableTallyWorkState.UNBOUND && !open && t.draft != RoundtableTallyReadiness.READY) return PaymentProgressCopy(when (t.draft) {
        RoundtableTallyReadiness.INSUFFICIENT_SUPPLY -> "Waiting for signing data from $who."
        RoundtableTallyReadiness.EVIDENCE_UNAVAILABLE -> "Waiting for records from $who"
        else -> "Not sent yet"
    })
    // A draft keeps the words of its last reading while the next one is taken, as an offer
    // does above. Only "ready" is withheld between readings: it would promise an Approve that
    // is not on offer.
    if (!approved && t.work == RoundtableTallyWorkState.UNBOUND && t.draft == RoundtableTallyReadiness.READY && !t.approvalAvailable)
        return PaymentProgressCopy("Checking payment status", "Signing data is ready. Waiting for the wallet’s approval checks.")
    val draftBetweenReadings = t.projectionPending && t.draft != null && t.draft != RoundtableTallyReadiness.READY
    if ((!t.projectionPending || draftBetweenReadings) && !approved && t.work == RoundtableTallyWorkState.UNBOUND) return PaymentProgressCopy(when (t.draft) {
        RoundtableTallyReadiness.READY -> "Ready for you to approve"
        RoundtableTallyReadiness.CHECKING -> "Preparing…"
        RoundtableTallyReadiness.INSUFFICIENT_SUPPLY -> "Waiting for signing data from $who."
        RoundtableTallyReadiness.CHAIN_UNAVAILABLE -> "Waiting for the network"
        RoundtableTallyReadiness.EVIDENCE_UNAVAILABLE -> "Waiting for records from $who"
        else -> "This device cannot prepare it yet"
    }, tallyDraftExplanation(t.draft, who))
    if (t.work == RoundtableTallyWorkState.VERIFYING) {
        if (t.loadingAtStartup) return PaymentProgressCopy(LOADING_PROPOSAL)
        if (!approved) return PaymentProgressCopy(if (t.approvalAvailable) WAITING_FOR_YOU else "Review payment")
    }
    if (t.waitsOnlyForChain()) return PaymentProgressCopy(
        if (approved) "Approved · Waiting for chain information" else "Waiting for chain information",
        "The app needs current blockchain information before new signing can proceed. Saved signatures still count.")
    if (t.needsAttention()) return PaymentProgressCopy(
        if (t.work == RoundtableTallyWorkState.UNKNOWN) "Signing evidence unavailable" else "This attempt needs attention",
        if (t.work == RoundtableTallyWorkState.UNKNOWN)
            "The app cannot verify a usable signing route. Saved signatures still count; missing evidence does not mean old signing data is unused."
        else "A required member’s signing data can no longer be used for new work in this attempt. An earlier saved signature may still let the payment finish.")
    // A sample that is not current says nothing new once this device has approved: what it
    // shows is what the last reading found, and the readings are renewed every few seconds.
    // Saying "updating" for each made the card change its words every few seconds.
    if (t.projectionPending && !approved) return PaymentProgressCopy("Checking payment status",
        "The saved payment status is updating. New approval is unavailable until the check finishes.")
    if (motion.status.phase == RoundtableMotionPhase.UNKNOWN) return PaymentProgressCopy(
        if (approved) "Approved · Waiting for chain information" else "Waiting for chain information")
    if (t.work == RoundtableTallyWorkState.CONTRIBUTIONS_COMPLETE) return PaymentProgressCopy("Verifying the signed payment")
    if (t.signatureSaved && !t.signatureAccepted) return PaymentProgressCopy(
        if (t.signatureQueued) "Signature saved · Sharing" else "Signature saved on this device")
    if (approved && !t.signatureSaved) return PaymentProgressCopy("Approval saved · signature pending",
        "Your approval is saved. RoundTable will finish signing and share your signature automatically.")
    if (!approved) return PaymentProgressCopy(if (t.approvalAvailable) WAITING_FOR_YOU else "Review payment")
    // What this device holds is each member's signature or its absence. It does not know why
    // one is absent, so it says who the payment waits for and nothing about them.
    // With no table in hand (another table's attention card) there is nobody to name.
    val waiting = if (members.seats.isEmpty()) emptyList() else t.seatsStillToSign().filter { it != members.mySeat }
    val liveGroups = t.sessions.flatMap { it.groups }.filter { it.blocked == 0u }
    val remaining = liveGroups.minOfOrNull { (it.members and it.verified.inv()).countOneBits() } ?: 0
    return PaymentProgressCopy(when {
        waiting.isNotEmpty() -> "Waiting for a signature from ${members.names(waiting)}"
        liveGroups.size > 1 && remaining == 1 -> "Waiting for one more signature"
        liveGroups.size > 1 && remaining > 1 -> "Waiting for $remaining more signatures"
        else -> "Waiting for signatures"
    })
}

internal enum class SigningWarningTone { CAUTION, BLOCKED }

internal data class SigningProposalStatus(
    val label: String,
    val message: String? = null,
    val warning: SigningWarningTone? = null,
)

/** Relay acknowledgment and verified signing progress are independent observations. */
internal fun proposalSigningStatus(
    motion: RoundtableMotionSummary,
    delivery: RoundtablePaymentDelivery? = motion.localDelivery,
): SigningProposalStatus? {
    val status = motion.status
    val tally = status.tally ?: return null
    if (!motion.paymentDetailsAvailable || motion.unresolvedCommand || motion.needsResume ||
        status.phase in setOf(RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED,
            RoundtableMotionPhase.CANNOT_COMPLETE, RoundtableMotionPhase.STOPPED_HERE, RoundtableMotionPhase.DECLINED_HERE) ||
        delivery?.kind == RoundtablePaymentDeliveryKind.DECLINE) return null
    if (tally.completionKnown) return SigningProposalStatus("Payment fully signed",
        "Waiting for a blockchain update.".takeIf { status.phase == RoundtableMotionPhase.UNKNOWN })
    if (!tally.approved || tally.work == RoundtableTallyWorkState.UNBOUND) return null

    return when {
        tally.waitsOnlyForChain() || status.phase == RoundtableMotionPhase.UNKNOWN && !tally.needsAttention() ->
            SigningProposalStatus("Waiting for the network", "RoundTable needs current blockchain data to continue.")
        tally.work == RoundtableTallyWorkState.BLOCKED -> SigningProposalStatus(
            "Signing blocked", "A required signer can’t add a new signature. Keep this wallet’s data intact.",
            SigningWarningTone.BLOCKED)
        tally.work == RoundtableTallyWorkState.CONTRIBUTIONS_COMPLETE ->
            SigningProposalStatus("Verifying the signed payment")
        delivery?.phase == RoundtablePaymentDeliveryPhase.SHARING -> if (delivery.workActive)
            SigningProposalStatus("Signature saved here", "Waiting for relay acknowledgment.")
        else SigningProposalStatus("Signature delivery paused", "Your signature is saved on this device.",
            SigningWarningTone.CAUTION)
        tally.needsAttention() -> SigningProposalStatus(
            "Signing status unverified", "RoundTable hasn’t verified that signing can continue. Saved signatures still count.",
            SigningWarningTone.CAUTION)
        delivery?.phase == RoundtablePaymentDeliveryPhase.SHARED && delivery.minimumAcknowledgedRelays > 0 ->
            SigningProposalStatus("Signature shared", "Relays acknowledged your signature.")
        tally.signatureSaved && !tally.signatureAccepted -> SigningProposalStatus("Signature saved here",
            "Waiting for relay acknowledgment.".takeIf { tally.signatureQueued })
        tally.work == RoundtableTallyWorkState.VERIFYING -> SigningProposalStatus("Checking signatures")
        !tally.signatureSaved -> SigningProposalStatus("Approval saved")
        else -> SigningProposalStatus("Waiting for signatures")
    }
}

internal fun tallyKicker(motion: RoundtableMotionSummary): MotionKicker? {
    val t = motion.status.tally ?: return null
    if (tallyProgressCopy(motion) == null) return null
    return when {
        t.completionKnown -> MotionKicker("FULLY SIGNED", KickerTone.GOOD)
        t.projectionPending && t.approvalAvailable && !t.approved ->
            if (t.work == RoundtableTallyWorkState.UNBOUND) MotionKicker("UNSENT", KickerTone.MUTED) else MotionKicker("PROPOSAL", KickerTone.ACCENT)
        t.work == RoundtableTallyWorkState.VERIFYING -> MotionKicker(if (t.approved) "APPROVED" else "PROPOSAL", KickerTone.MUTED)
        t.waitsOnlyForChain() -> MotionKicker("CHECKING CHAIN", KickerTone.MUTED)
        t.needsAttention() -> MotionKicker("NEEDS ATTENTION", KickerTone.ACCENT)
        !t.approved && t.work == RoundtableTallyWorkState.UNBOUND -> MotionKicker("UNSENT", KickerTone.MUTED)
        t.projectionPending && !t.approved -> MotionKicker("UPDATING PAYMENT", KickerTone.MUTED)
        t.signatureSaved -> MotionKicker("COLLECTING SIGNATURES", KickerTone.ACCENT)
        t.approved -> MotionKicker("APPROVED", KickerTone.ACCENT)
        else -> MotionKicker("PROPOSAL", KickerTone.ACCENT)
    }
}

internal fun tallyRepairLabel(repair: RoundtableTallyRepairStatus): String? = when (repair.state) {
    RoundtableTallyRepairState.NOT_REQUESTED, RoundtableTallyRepairState.QUEUED,
    RoundtableTallyRepairState.READING, RoundtableTallyRepairState.FINISHED -> null
    RoundtableTallyRepairState.INCOMPLETE, RoundtableTallyRepairState.UNKNOWN ->
        "The check could not finish. Saved signatures are preserved."
}

internal fun RoundtableMotionStatus.hasPaymentChainOutcome(): Boolean =
    phase == RoundtableMotionPhase.BROADCAST || phase == RoundtableMotionPhase.CONFIRMED ||
        (phase == RoundtableMotionPhase.CANNOT_COMPLETE && failure == RoundtableMotionFailure.INPUT_ALREADY_SPENT)

@Composable
internal fun TallyProgress(detail: RoundtableMotionDetail, approvalSaved: Boolean, outcomeUncertain: Boolean) {
    val t = detail.summary.status.tally ?: return
    val colors = roundtableColors
    val members = LocalTableMembers.current
    val progress = tallyProgressCopy(detail.summary, approvalSaved, outcomeUncertain, members)
        ?: paymentProgressOverride(detail.summary, t.approved || approvalSaved) ?: return
    // The summary already shows the normal payment state and verified signature count.
    val showLabel = progress.label != motionStatusLabel(detail.summary, members)
    if (progress.label == LOADING_PROPOSAL || (!showLabel && progress.explanation == null && !t.needsAttention())) return
    Column(Modifier.fillMaxWidth().padding(vertical = 16.dp).testTag("tally_progress"),
        verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (showLabel) Text(progress.label, style = RoundtableType.bodySub13, color = colors.ink,
            modifier = Modifier.testTag("review_status").semantics { liveRegion = LiveRegionMode.Polite })
        progress.explanation?.let { Text(it, style = RoundtableType.footnote12, color = colors.textInk(75)) }
        if (detail.summary.status.hasPaymentChainOutcome()) return@Column
        if ((t.approved || approvalSaved) && !progress.label.startsWith("Approved") && !progress.label.startsWith("Approval saved"))
            Text("Your approval is saved.", style = RoundtableType.footnote12, color = colors.textInk(75))
        if (t.signatureSaved && !t.signatureAccepted && t.needsAttention())
            Text("Your signature is saved on this device. Sharing may still be pending.", style = RoundtableType.footnote12, color = colors.textInk(75))
    }
}

@Composable
internal fun TallyRepairActions(
    snapshot: RoundtableSnapshot.Wallet,
    detail: RoundtableMotionDetail,
    pending: Boolean,
    onAction: (RoundtableAction) -> Unit,
    modifier: Modifier = Modifier,
) {
    val t = detail.summary.status.tally ?: return
    if (detail.summary.status.hasPaymentChainOutcome()) return
    val message = tallyRepairLabel(t.repair)
    val replacement = detail.replacementAction(snapshot)
    val delivery = detail.summary.localDelivery ?: detail.delivery
    val showRecoveryNote = t.needsAttention() &&
        (delivery?.phase != RoundtablePaymentDeliveryPhase.SHARING || message != null || replacement != null)
    if (message == null && replacement == null && !showRecoveryNote) return
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        message?.let {
            Text(it, style = RoundtableType.footnote12, color = roundtableColors.textInk(75),
                modifier = Modifier.testTag("tally_repair_outcome").semantics { liveRegion = LiveRegionMode.Polite })
        }
        replacement?.let { action ->
            val checking = t.repair.state == RoundtableTallyRepairState.QUEUED || t.repair.state == RoundtableTallyRepairState.READING
            SecondaryPill("Review replacement", { onAction(action) },
                enabled = !pending && !checking, modifier = Modifier.heightIn(min = 48.dp),
                testTag = "tally_review_replacement")
        }
        if (showRecoveryNote) Text(
            "Keep this wallet’s data intact.",
            style = RoundtableType.footnote12, color = roundtableColors.textInk(75))
    }
}
