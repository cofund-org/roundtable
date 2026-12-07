/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import org.roundtable.formatSats

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.roundtable.*
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.StatusDot
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.format.abbreviateTxid
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

fun memberProposalDecisionLabel(member: RoundtableProposalMemberDecision): String {
    val signature = when (member.contribution) {
        RoundtableOwnContribution.NONE -> if (member.preparationReceived) "Signing data received" else null
        RoundtableOwnContribution.PARTIAL -> "Partially signed"
        RoundtableOwnContribution.COMPLETE -> "Signed"
        RoundtableOwnContribution.UNKNOWN -> "Signature status unknown"
    }
    return listOfNotNull(signature, "Declined".takeIf { member.declined }).joinToString(" · ").ifEmpty { "Pending" }
}

/** All table types render the same native transport facts. */
@Composable
fun ProposalDeliveryNotice(delivery: RoundtablePaymentDelivery?, shownStatus: String? = null) {
    val message = delivery?.noticeText()?.takeUnless { it == shownStatus } ?: return
    val colors = roundtableColors
    Row(
        Modifier.fillMaxWidth().padding(top = 10.dp)
            .background(colors.surf2, RoundedCornerShape(12.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp)
            .testTag(if (delivery.phase == RoundtablePaymentDeliveryPhase.SHARING)
                "proposal_delivery_pending" else "proposal_delivery_progress"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        StatusDot(color = colors.accent, size = 6)
        Spacer(Modifier.width(8.dp))
        Text(message, style = RoundtableType.footnote12.copy(lineHeight = 17.sp), color = colors.textInk(55))
    }
}

/**
 * Design 1249-1255 / 3052-3056: one ruled row per seat — the name, the native decision in mono,
 * and the design's ✓ / ✕ / · mark, all three in the decision's own colour (✗ for ✕, which no
 * bundled font has; see [ProposalDecisionRow]).
 */
@Composable
fun ProposalMemberDecisions(snapshot: RoundtableSnapshot.Wallet, detail: RoundtableMotionDetail) {
    val colors = roundtableColors
    detail.members.forEach { member ->
        val signed = member.contribution == RoundtableOwnContribution.COMPLETE
        ProposalDecisionRow(
            name = snapshot.memberSeats.firstOrNull { it.seatNumber == member.seatNumber }
                ?.labelFor(snapshot.mySeatNumber) ?: "Seat ${member.seatNumber}",
            status = memberProposalDecisionLabel(member),
            statusColor = when {
                member.declined -> colors.dead
                signed -> colors.good
                member.contribution == RoundtableOwnContribution.UNKNOWN -> colors.textInk(75)
                else -> colors.textInk(32)
            },
            mark = when {
                member.declined -> "✗"
                signed -> "✓"
                else -> "·"
            },
            testTag = "proposal_member_${member.seatNumber}",
            stackStatusOnPhone = member.contribution == RoundtableOwnContribution.UNKNOWN,
        )
    }
}

/**
 * The COMPETING PAYMENTS section (design 1259-1278 / 3057-3076): an accent kicker carrying the
 * native overlap count, a row per overlapping payment, and the design's explanation of what an
 * overlap does and does not decide. The acknowledgement checkbox below it is ours — native gates
 * signing on an overlap fingerprint, which the design's two-step "Sign anyway" does not carry.
 */
@Composable
fun ProposalOverlapSection(
    snapshot: RoundtableSnapshot.Wallet,
    detail: RoundtableMotionDetail,
    operation: RoundtableProposalOperation,
    acknowledged: Boolean,
    onAcknowledge: (Boolean) -> Unit,
    onAction: (RoundtableAction) -> Unit,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val currentQuery = operation.takeIf { it.overlapAuthority == detail.authorityFingerprint }
    val rows = currentQuery?.overlaps ?: detail.overlaps
    Column(Modifier.fillMaxWidth().padding(top = if (wide) 32.dp else 26.dp).testTag("proposal_overlap_warning")) {
        // The same amount to the same address, already proposed by someone else: the person's
        // goal is one approval away, on the other payment.
        val same = rows.firstOrNull { detail.summary.isPrivateDraft && !it.isPrivateDraft && it.paymentDetailsAvailable &&
            it.amountSats == detail.summary.amountSats && it.recipientAddress == detail.summary.recipientAddress }
        same?.let { twin ->
            val by = snapshot.memberSeats.firstOrNull { it.seatNumber == twin.proposerSeat }?.label ?: "Another member"
            Column(Modifier.fillMaxWidth().padding(bottom = if (wide) 28.dp else 22.dp).testTag("proposal_same_payment")) {
                Text("$by has already proposed this payment", style = RoundtableType.bodySub13, color = colors.ink)
                Text("The same amount to the same address. You can approve theirs and discard this one.",
                    style = RoundtableType.footnote12.copy(lineHeight = 18.sp), color = colors.textInk(75), modifier = Modifier.padding(top = 4.dp))
                Text("Review theirs", style = RoundtableType.pill13, color = colors.ink,
                    modifier = Modifier.rtClickable({ onAction(RoundtableAction.OpenMotion(twin.id)) },
                        testTag = "proposal_review_same_payment").padding(vertical = 12.dp))
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Kicker("COMPETING PAYMENTS", tone = KickerTone.ACCENT)
            Text("${detail.overlapCount}", style = RoundtableType.topQuorum11, color = colors.accent)
        }
        rows.forEach { overlap ->
            val proposer = snapshot.memberSeats.firstOrNull { it.seatNumber == overlap.proposerSeat }?.label
            HairlineRow(verticalPadding = 12, verticalAlignment = Alignment.Top) {
                Column(Modifier.weight(1f)) {
                    Text(if (overlap.paymentDetailsAvailable) "${formatSats(overlap.amountSats)} sats" else "Details unavailable",
                        style = (if (wide) RoundtableType.textPill15 else RoundtableType.textPill).copy(lineHeight = if (wide) 18.sp else 17.sp),
                        color = colors.ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Spacer(Modifier.height(5.dp))
                    Text("${proposer?.let { "by $it · " }.orEmpty()}${abbreviateTxid(overlap.id)}",
                        style = RoundtableType.monoStatus11, color = colors.textInk(32),
                        maxLines = 1, overflow = TextOverflow.MiddleEllipsis)
                }
                Spacer(Modifier.width(12.dp))
                if (overlap.status.signedByThisDevice) Text("You signed",
                    style = RoundtableType.sideHint10.copy(lineHeight = 12.sp), color = colors.good, softWrap = false)
            }
        }
        currentQuery?.overlapError?.let { Text(it, style = RoundtableType.footnote12, color = colors.dead) }
        if (operation.overlapsLoading) Text("Loading overlapping proposals…", style = RoundtableType.footnote12,
            color = colors.textInk(45), modifier = Modifier.padding(top = 10.dp))
        else if ((currentQuery?.overlaps == null && detail.overlapCount > detail.overlaps.size) || currentQuery?.overlapCursor != null) {
            Text("Show more", style = RoundtableType.pill12, color = colors.accent,
                modifier = Modifier.rtClickable({ onAction(RoundtableAction.LoadProposalOverlaps(detail.summary.id)) },
                    testTag = "proposal_more_overlaps").padding(vertical = 12.dp))
        }
        // Design 5360, verbatim: it names what an overlap decides, and what it does not.
        Text("These name the same coins. Whichever payment reaches the network first spends them; the others become " +
            "unusable. Signing this one does not cancel them and does not decide which wins.",
            style = if (wide) RoundtableType.bodySub13.copy(lineHeight = 20.sp) else RoundtableType.footnote12.copy(lineHeight = 19.sp),
            color = colors.textInk(55), modifier = Modifier.padding(top = 12.dp))
        Row(Modifier.fillMaxWidth().padding(top = 12.dp)
            .testTag("proposal_overlap_acknowledgement")
            .toggleable(value = acknowledged, enabled = !operation.pending, role = Role.Checkbox, onValueChange = onAcknowledge)
            .heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
            Checkbox(acknowledged, onCheckedChange = null, enabled = !operation.pending,
                modifier = Modifier.padding(horizontal = 12.dp))
            Text("I understand that earlier approvals remain valid", style = RoundtableType.footnote12,
                color = colors.textInk(65), modifier = Modifier.weight(1f))
        }
    }
}

/**
 * Everything below the signature rows: the resume explanation, this device's own unresolved
 * results, the [beforeActions] slot the design fills with DETAILS between COMPETING PAYMENTS and
 * the buttons (1280-1295), and the action bar — Decline beside Accept as the design pairs them
 * (1326-1333).
 *
 * [acknowledged] is the overlap checkbox's state and carries no default: it both enables the
 * primary button and tells native the reader consented to the overlaps, so a caller that forgot
 * it must not get the permissive answer.
 */
@Composable
fun ProposalReviewLifecycle(snapshot: RoundtableSnapshot.Wallet, detail: RoundtableMotionDetail,
    operation: RoundtableProposalOperation, onAction: (RoundtableAction) -> Unit,
    acknowledged: Boolean, stackActions: Boolean, signingStatusShown: Boolean = false) {
    val colors = roundtableColors
    val id = detail.summary.id

    val status = detail.summary.status
    val chainOutcome = status.hasPaymentChainOutcome()

    val currentOperation = (operation.takeIf { it.overlapAuthority == detail.authorityFingerprint }
        ?: operation.copy(overlaps = null, overlapCursor = null)).let { it.copy(pending = it.pending || it.completionUncertain) }
    val gateCleared = !detail.reviewChanged && (detail.overlapCount == 0 || (acknowledged && detail.overlapFingerprint != null))
    val tally = status.tally
    val approvalSaved = approvalSavedForReview(id, currentOperation) || tally?.approved == true
    // An approval the engine has on offer stays pressable while the payment's chain reading is
    // renewed (projectionPending): the approval takes a reading of its own and repeats every
    // check, and a refusal there starts nothing. Gating the tap on the displayed reading left a
    // button that came and went every few seconds.
    val canApprove = !chainOutcome && detail.review != null && detail.summary.canApproveAndSign &&
        (tally == null || (detail.authorityFingerprint != null && tally.approvalAvailable && !approvalSaved))
    val unreadyDraft = !chainOutcome && tally != null && !approvalSaved && !tally.signatureSaved && !tally.completionKnown &&
        tally.work == RoundtableTallyWorkState.UNBOUND && !canApprove
    // Resume restores delivery using existing consent/public results. A blocked
    // signing route does not revoke this separate, exact native permission.
    // Keep the current permitted action in place while its projection refreshes.
    // Pending data disables execution; it must not make the review jump around.
    val resumeOffered = !chainOutcome && !canApprove && detail.canResume && detail.authorityFingerprint != null
    val resumeRefreshing = tally?.projectionPending == true
    val hasSigningProgress = status.tally != null || status.frost != null || status.musig2 != null
    val approvalObserved = status.signedByThisDevice || status.frost?.approved == true || status.musig2?.approved == true
    // Declining an unpublished draft is local; published proposals use the shared decline.
    val declineAction = when {
        detail.canDecline && detail.authorityFingerprint != null -> RoundtableAction.DeclineMotion(id, requireNotNull(detail.authorityFingerprint))
        detail.summary.isPrivateDraft && detail.canDiscard -> RoundtableAction.DiscardPreparation(id, detail.incarnation)
        else -> null
    }
    // Once Decline has been offered for this payment it keeps its place, greyed while the offer is
    // briefly withdrawn (a save or a re-read in progress). It used to disappear, and Approve
    // stretched across the row and back. Only an offer made now can be pressed.
    var declineSeen by remember(id) { mutableStateOf<RoundtableAction?>(null) }
    if (declineAction != null) declineSeen = declineAction
    val declineSlot = if (approvalSaved || approvalObserved || chainOutcome) null else declineAction ?: declineSeen
    Column(Modifier.fillMaxWidth()) {
        if (currentOperation.completionUncertain) return@Column
        if (!chainOutcome && (detail.summary.needsResume || detail.canResume)) Text(
            "These funds are available again. Sending is paused until you resume this payment. Existing signatures are kept.",
            style = RoundtableType.bodySub13, color = colors.accent, modifier = Modifier.padding(vertical = 16.dp).testTag("proposal_resume_explanation"))
        if (detail.reviewChanged) {
            Text("Proposal context changed. Go back and reopen this proposal before continuing.", style = RoundtableType.bodySub13,
                color = colors.accent, modifier = Modifier.padding(vertical = 14.dp).testTag("proposal_review_changed"))
        }
        currentOperation.error?.takeUnless { currentOperation.unsavedDecisionMessage(id) != null }?.let {
            Text(it, style = RoundtableType.bodySub13, color = colors.dead, modifier = Modifier.padding(vertical = 14.dp).testTag("proposal_operation_error"))
            if (tally == null && currentOperation.commandReceipt == null) Text("Go back and reopen this proposal to try again.", style = RoundtableType.footnote12,
                color = colors.textInk(55))
        }
        currentOperation.receipt?.takeIf { !hasSigningProgress && !approvalObserved }?.let { receipt ->
            Text(if (receipt.refreshPending) "Your approval is saved. The review is updating." else "Your approval is saved.",
                style = RoundtableType.bodySub13, color = colors.good, modifier = Modifier.padding(vertical = 14.dp).testTag("proposal_operation_saved"))
        }
        val commandReceipt = currentOperation.commandReceipt
        if (currentOperation.receipt == null && commandReceipt?.status == org.roundtable.RoundtableCommandStatus.COMPLETED &&
            !(commandReceipt.approval != null && (hasSigningProgress || approvalObserved)))
            Text(if (commandReceipt.refreshPending) "The operation is saved. This page is updating." else "The operation is saved.",
                style = RoundtableType.bodySub13, color = colors.good, modifier = Modifier.padding(vertical = 14.dp).testTag("proposal_command_saved"))
        Spacer(Modifier.height(10.dp))
        // One arrangement whether or not approval is on offer yet, so the buttons do not move
        // under a finger when the payment becomes ready or stops being so.
        // While the signing data is being checked, the button says so itself (below).
        val checkingDraft = unreadyDraft &&
            (tally.draft == RoundtableTallyReadiness.CHECKING || tally.draft == RoundtableTallyReadiness.READY || tally.draft == null)
        if (unreadyDraft && !checkingDraft) Text(
            // Keep a short reason beside the disabled action; the full
            // readiness explanation is already shown in TallyProgress.
            if (tally.draft != RoundtableTallyReadiness.READY)
                tallyProgressCopy(detail.summary, members = LocalTableMembers.current)?.label ?: tallyDraftExplanation(tally.draft)
            else tallyDraftExplanation(tally.draft), style = RoundtableType.footnote12, color = colors.textInk(75),
            modifier = Modifier.padding(bottom = 12.dp).testTag("tally_approval_unavailable"))
        val finalApproval = canApprove && !approvalSaved && !status.signedByThisDevice &&
            status.signaturesRequired > 0 && status.displayedSignatureCount() == status.signaturesRequired - 1
        if (canApprove || resumeOffered || unreadyDraft) {
            // Removing your own unsent payment is not a decline: nobody was asked anything.
            val declineLabel = if (currentOperation.pending && currentOperation.declining) "Checking decline…" else if (currentOperation.pending) "Please wait…" else if (declineSlot is RoundtableAction.DiscardPreparation) "Discard" else "Decline"
            val approvalLabel = if (checkingDraft) "Preparing…" else if (unreadyDraft) "Approve" else if (canApprove) {
                if (currentOperation.pending) "Checking result…" else if (finalApproval) "Approve and send" else "Approve"
            } else if (currentOperation.pending) "Resuming…" else if (resumeRefreshing) "Checking payment…" else "Resume payment"
            val measurer = rememberTextMeasurer()
            val pairedWidth = with(LocalDensity.current) {
                val widestApproval = if ((canApprove || unreadyDraft)) "Approve and send" else approvalLabel
                maxOf(measurer.measure(widestApproval, RoundtableType.pill16, softWrap = false).size.width,
                    measurer.measure(declineLabel, RoundtableType.pill16, softWrap = false).size.width,
                    measurer.measure(approvalLabel, RoundtableType.pill16, softWrap = false).size.width).toDp() * 2 + 58.dp
            }
            val declineButton: @Composable (Modifier, Dp?) -> Unit = { modifier, pillPadding ->
                if (declineSlot != null) SecondaryPill(
                    label = declineLabel,
                    onClick = { declineAction?.let(onAction) },
                    modifier = modifier, enabled = declineAction != null && !currentOperation.pending && !(resumeOffered && resumeRefreshing),
                    labelStyle = RoundtableType.pill16,
                    horizontalPadding = pillPadding, testTag = "proposal_decline")
            }
            val primaryButton: @Composable (Modifier, Dp?) -> Unit = { modifier, pillPadding ->
                if (unreadyDraft) PrimaryPill(
                    label = approvalLabel, onClick = {}, modifier = modifier, enabled = false,
                    labelStyle = RoundtableType.pill16,
                    horizontalPadding = pillPadding, testTag = "motion_approve_and_sign")
                else if (canApprove) PrimaryPill(
                    label = approvalLabel,
                    onClick = { onAction(RoundtableAction.ApproveAndSignMotion(id, detail.overlapFingerprint.takeIf { acknowledged }, detail.authorityFingerprint)) },
                    modifier = modifier,
                    enabled = !currentOperation.pending && gateCleared,
                    labelStyle = RoundtableType.pill16,
                    horizontalPadding = pillPadding, testTag = "motion_approve_and_sign")
                else PrimaryPill(
                    label = approvalLabel,
                    onClick = { onAction(RoundtableAction.ResumeMotion(id, detail.overlapFingerprint.takeIf { acknowledged }, requireNotNull(detail.authorityFingerprint))) },
                    modifier = modifier, enabled = !currentOperation.pending && gateCleared && !resumeRefreshing,
                    labelStyle = RoundtableType.pill16,
                    horizontalPadding = pillPadding, testTag = "proposal_resume")
            }
            // Two labels, two 12 dp gutters per pill, and a 10 dp gap. Keep the
            // normal paired design when it fits; otherwise give each label a
            // full-width control without reducing the user's text size.
            val paired = declineSlot != null
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                if (stackActions || paired && maxWidth < pairedWidth) {
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        primaryButton(Modifier.fillMaxWidth(), null)
                        declineButton(Modifier.fillMaxWidth(), null)
                    }
                } else {
                    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        val cell = Modifier.weight(1f).fillMaxHeight()
                        primaryButton(cell, 12.dp.takeIf { paired })
                        declineButton(cell, 12.dp)
                    }
                }
            }
        } else {
            val label = motionStatusPillLabel(detail.summary, LocalTableMembers.current)
            if (!signingStatusShown && label != LOADING_PROPOSAL && label != motionStatusLabel(detail.summary, LocalTableMembers.current)) Text(label, style = RoundtableType.bodySub13, color = colors.textInk(45))
            if (declineSlot != null) {
                Spacer(Modifier.height(14.dp))
                SecondaryPill(if (currentOperation.pending) "Saving…" else if (declineSlot is RoundtableAction.DiscardPreparation) "Discard" else "Decline", {
                    declineAction?.let(onAction)
                }, enabled = declineAction != null && !currentOperation.pending, testTag = "proposal_decline")
            }
        }
        if (!signingStatusShown && tally != null && !approvalSaved) {
            TallyRepairActions(snapshot, detail, currentOperation.pending, onAction,
                modifier = Modifier.padding(top = 16.dp))
        }

        if (declineSlot is RoundtableAction.DiscardPreparation) Text(
            "Discarding removes this unsent payment from this device. It has not been sent to the table.",
            style = RoundtableType.footnote12.copy(lineHeight = 18.sp), color = colors.textInk(45),
            modifier = Modifier.padding(top = 10.dp))
        // Native permissions and current device work still determine whether Decline is offered.

    }
}
