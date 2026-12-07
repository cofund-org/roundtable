/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import org.roundtable.formatSats
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

import org.roundtable.RoundtableOwnContribution
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableBroadcastAttempt
import org.roundtable.RoundtableBroadcastRejectReason
import org.roundtable.RoundtableBroadcastResult

import org.roundtable.RoundtableMotionDetail
import org.roundtable.RoundtableMotionDirection
import org.roundtable.RoundtableMotionFailure
import org.roundtable.RoundtableMotionPhase
import org.roundtable.RoundtableMotionStatus
import org.roundtable.RoundtableMotionSummary
import org.roundtable.RoundtableProposalClosureReason
import org.roundtable.RoundtableWalletType
import org.roundtable.RoundtableSnapshot
import org.roundtable.noticeText

import org.roundtable.ui.components.ReviewFactRow
import org.roundtable.ui.components.FactRow
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.hairline
import org.roundtable.ui.format.receiveAddressAnnotated
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.OverCard
import org.roundtable.ui.mark.Mark
import org.roundtable.ui.mark.MarkConfigs
import org.roundtable.ui.mark.MarkSeatLabel
import org.roundtable.ui.mark.RoundtableMarkGenerator
import org.roundtable.ui.mark.rememberMarkFrame
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.forSymbols
import org.roundtable.ui.theme.roundtableColors

internal fun broadcastAttemptLabel(attempt: RoundtableBroadcastAttempt): String {
    val latest = when (attempt.result) {
        RoundtableBroadcastResult.PENDING -> "Result not recorded yet; this attempt may have reached a node"
        RoundtableBroadcastResult.UNKNOWN -> "No definite answer; this attempt may have reached a node"
        RoundtableBroadcastResult.ACCEPTED -> "The Bitcoin node accepted this attempt"
        RoundtableBroadcastResult.REJECTED -> when (attempt.reason) {
            RoundtableBroadcastRejectReason.NON_FINAL -> "The Bitcoin node refused this attempt as non-final; it can be retried"
            RoundtableBroadcastRejectReason.FEE_POLICY -> "The Bitcoin node refused this attempt under its fee policy"
            RoundtableBroadcastRejectReason.INPUTS_UNAVAILABLE -> "The Bitcoin node reported unavailable inputs for this attempt"
            RoundtableBroadcastRejectReason.OTHER, null -> "The Bitcoin node refused this attempt"
        }
    }
    return if (attempt.result == RoundtableBroadcastResult.REJECTED && attempt.priorPossiblySent)
        "$latest. An earlier attempt may have reached a node"
    else latest
}

private fun localPaymentStatus(motion: RoundtableMotionSummary): String? {
    if (motion.status.hasPaymentChainOutcome()) return null
    if (motion.unresolvedCommand) return "Checking saved decision"
    val delivery = motion.localDelivery
    if (delivery?.phase == org.roundtable.RoundtablePaymentDeliveryPhase.SHARING) return delivery.noticeText()
    if (motion.status.phase == RoundtableMotionPhase.WAITING_FOR_OTHERS &&
        motion.status.signedByThisDevice && motion.status.tally == null && motion.status.frost == null &&
        motion.status.musig2 == null && !motion.status.thresholdMet() && delivery == null)
        return "Signed on this device · awaiting updates"
    return null
}

/** Native phase labels shared by compact proposal cards and exact Review facts. */
fun motionStatusLabel(motion: RoundtableMotionSummary, members: TableMembers = TableMembers(), open: Boolean = true): String {
    localPaymentStatus(motion)?.let { return it }
    val status = motion.status
    val confirmations = if (status.confirmations == 1) "1 confirmation" else "${status.confirmations} confirmations"
    tallyProgressCopy(motion, members = members, open = open)?.let { return it.label }
    if (status.phase !in setOf(RoundtableMotionPhase.UNKNOWN, RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED, RoundtableMotionPhase.CANNOT_COMPLETE,
            RoundtableMotionPhase.STOPPED_HERE, RoundtableMotionPhase.DECLINED_HERE)) {
        status.frost?.let { return frostStatusLabel(it) }
        status.musig2?.let { return musig2StatusLabel(it.state) }
    }
    return when (status.phase) {
        RoundtableMotionPhase.UNKNOWN -> "Waiting for chain information"
        RoundtableMotionPhase.REVIEW_REQUIRED -> "Review required"
        RoundtableMotionPhase.APPROVED -> "Approved"
        RoundtableMotionPhase.SIGNING -> "Signing"
        // MuSig2 and FROST payments returned their own stage above, so signatures are the only count here.
        RoundtableMotionPhase.WAITING_FOR_OTHERS ->
            "Waiting for signatures · ${status.signaturesCollected} of ${status.signaturesRequired}"
        RoundtableMotionPhase.FINALIZING -> "Finalizing"
        RoundtableMotionPhase.BROADCAST -> "Broadcast · $confirmations"
        RoundtableMotionPhase.CONFIRMED -> if (status.confirmations >= 6) "Confirmed" else "Confirmed · $confirmations"
        RoundtableMotionPhase.CANNOT_COMPLETE -> when (status.failure) {
            RoundtableMotionFailure.COMPETING_MOTION -> "Cannot complete · this proposal is unavailable"
            RoundtableMotionFailure.INPUT_ALREADY_SPENT -> "Cannot complete · an input was already spent"
            RoundtableMotionFailure.INVALID_MOTION -> "Cannot complete · payment validation failed"
            RoundtableMotionFailure.SIGNING_NEEDS_RECONCILIATION ->
                "Cannot complete · signing state needs reconciliation"
            null -> "Cannot complete"
        }
        RoundtableMotionPhase.DECLINED_HERE -> "You declined this proposal"
        RoundtableMotionPhase.STOPPED_HERE -> "Stopped on this device · the others can still finish it"
    }
}

/** The kicker a payment carries (design `apprKicker`), with its tone. */
data class MotionKicker(val text: String, val tone: KickerTone)

/** True once the collected signatures reach the threshold (`enough` in the design). */
fun RoundtableMotionStatus.thresholdMet(): Boolean =
    displayedThreshold() > 0 && displayedSignatureCount() >= displayedThreshold()

/**
 * Design `apprKicker` (5437), extended for the phases the protocol has and the design's prototype
 * lacks: `PROPOSAL` (nobody at this device has signed), `COLLECTING SIGNATURES` (you signed,
 * waiting), `THRESHOLD MET` (good), `BROADCAST` / `CONFIRMED` (good), `CANNOT COMPLETE` (dead),
 * `DETAILS UNAVAILABLE` (muted) when the payment facts are not authenticated.
 */
fun motionKicker(motion: RoundtableMotionSummary): MotionKicker {
    val status = motion.status
    if (!motion.paymentDetailsAvailable) return MotionKicker("DETAILS UNAVAILABLE", KickerTone.MUTED)
    tallyKicker(motion)?.let { return it }
    if (status.phase !in setOf(RoundtableMotionPhase.UNKNOWN, RoundtableMotionPhase.CONFIRMED, RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CANNOT_COMPLETE,
            RoundtableMotionPhase.STOPPED_HERE, RoundtableMotionPhase.DECLINED_HERE)) {
        status.musig2?.let { m ->
            return when (m.state) {
                "complete" -> MotionKicker("FULLY SIGNED", KickerTone.GOOD)
                "preparing", "waiting_for_nonces" -> MotionKicker("PREPARING SIGNING DATA", KickerTone.ACCENT)
                "waiting_for_signatures" -> MotionKicker("COLLECTING SIGNATURES", KickerTone.ACCENT)
                "needs_chain_refresh" -> MotionKicker("CHECKING INPUTS", KickerTone.MUTED)
                "paused" -> MotionKicker("PAUSED", KickerTone.MUTED)
                "closed" -> MotionKicker("PROPOSAL CLOSED", KickerTone.MUTED)
                "needs_approval" -> MotionKicker("PROPOSAL", KickerTone.ACCENT)
                else -> MotionKicker("NEEDS ATTENTION", KickerTone.ACCENT)
            }
        }
    }
    return when (status.phase) {
        RoundtableMotionPhase.CANNOT_COMPLETE -> MotionKicker("CANNOT COMPLETE", KickerTone.DEAD)
        RoundtableMotionPhase.DECLINED_HERE -> MotionKicker("YOU DECLINED", KickerTone.MUTED)
        RoundtableMotionPhase.STOPPED_HERE -> MotionKicker("STOPPED HERE", KickerTone.MUTED)
        RoundtableMotionPhase.CONFIRMED -> MotionKicker("CONFIRMED", KickerTone.GOOD)
        RoundtableMotionPhase.BROADCAST -> MotionKicker("BROADCAST", KickerTone.GOOD)
        RoundtableMotionPhase.FINALIZING -> MotionKicker("THRESHOLD MET", KickerTone.GOOD)
        RoundtableMotionPhase.APPROVED,
        RoundtableMotionPhase.SIGNING,
        RoundtableMotionPhase.WAITING_FOR_OTHERS,
        -> when {
            status.thresholdMet() -> MotionKicker("THRESHOLD MET", KickerTone.GOOD)
            status.signedByThisDevice -> MotionKicker("COLLECTING SIGNATURES", KickerTone.ACCENT)
            else -> MotionKicker("PROPOSAL", KickerTone.ACCENT)
        }
        RoundtableMotionPhase.REVIEW_REQUIRED -> when {
            status.signedByThisDevice -> MotionKicker("COLLECTING SIGNATURES", KickerTone.ACCENT)
            motion.direction == RoundtableMotionDirection.PROPOSED_BY_YOU ->
                MotionKicker("YOUR PROPOSAL", KickerTone.ACCENT)
            else -> MotionKicker("PROPOSAL", KickerTone.ACCENT)
        }
        RoundtableMotionPhase.UNKNOWN -> MotionKicker("PENDING", KickerTone.MUTED)
    }
}

/**
 * Count-based signature flags for the mark: seat 1 is this device (`signedByThisDevice`), then
 * k further dots are lit, where k is the remaining count. The snapshot carries counts, not a
 * roster, so the other seats are unnumbered ("Member") and the rows below aggregate them.
 */
fun signedSeats(status: RoundtableMotionStatus, participantCount: Int): List<Boolean> {
    val n = participantCount.coerceAtLeast(1)
    val others = (status.signaturesCollected - (if (status.signedByThisDevice) 1 else 0)).coerceIn(0, n - 1)
    return List(n) { index -> if (index == 0) status.signedByThisDevice else index <= others }
}

/**
 * Design `sigProgress` (4394): `▮▯  1 of 2`. No bundled font has ▮ or ▯, so the bars are a drawn
 * [SignatureMeter] of [signatureMeterBars] and this is the count after them.
 */
fun signatureProgressText(status: RoundtableMotionStatus): String {
    val collected = status.displayedSignatureCount().coerceAtLeast(0)
    val required = status.displayedThreshold().coerceAtLeast(0)
    return "$collected of $required"
}

/**
 * The meter's filled and outlined bars: one per signature collected, up to the number required,
 * then one per signature still needed.
 */
fun signatureMeterBars(status: RoundtableMotionStatus): Pair<Int, Int> {
    val collected = status.displayedSignatureCount().coerceAtLeast(0)
    val required = status.displayedThreshold().coerceAtLeast(0)
    return minOf(collected, required) to (required - collected).coerceAtLeast(0)
}

/** The design's `stream(f, i, n)`: a sliding 14-character window of the event source. */
fun signatureStreamWindow(frame: Int, index: Int, width: Int = 14): String {
    val src = RoundtableMarkGenerator.EV_SRC
    val span = (src.length - width).coerceAtLeast(1)
    val offset = ((frame / 2 + index * 37) % span + span) % span
    return src.substring(offset, minOf(src.length, offset + width))
}

/** Mark label: seat 1 is this device; every other seat is an unnumbered member. */
fun seatName(index: Int): String = if (index == 0) "You" else "Member"

/** The dim (untagged, non-clickable) status pill label when nothing can be signed here. */
fun motionStatusPillLabel(motion: RoundtableMotionSummary, members: TableMembers = TableMembers()): String {
    localPaymentStatus(motion)?.let { return it }
    val status = motion.status
    if (!motion.paymentDetailsAvailable) return "Details unavailable"
    tallyProgressCopy(motion, members = members)?.let { return it.label }
    if (status.phase !in setOf(RoundtableMotionPhase.UNKNOWN, RoundtableMotionPhase.CONFIRMED, RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CANNOT_COMPLETE,
            RoundtableMotionPhase.STOPPED_HERE, RoundtableMotionPhase.DECLINED_HERE)) {
        status.musig2?.let { return musig2StatusLabel(it.state) }
    }
    return when (status.phase) {
        RoundtableMotionPhase.CONFIRMED -> "Confirmed"
        RoundtableMotionPhase.BROADCAST -> "Confirming…"
        RoundtableMotionPhase.FINALIZING -> "Finalizing…"
        RoundtableMotionPhase.CANNOT_COMPLETE -> "Cannot complete"
        RoundtableMotionPhase.DECLINED_HERE -> "You declined"
        RoundtableMotionPhase.STOPPED_HERE -> "Stopped on this device"
        RoundtableMotionPhase.UNKNOWN -> "Waiting for chain information"
        RoundtableMotionPhase.APPROVED,
        RoundtableMotionPhase.SIGNING,
        RoundtableMotionPhase.WAITING_FOR_OTHERS,
        RoundtableMotionPhase.REVIEW_REQUIRED,
        -> when {
            status.thresholdMet() -> "Threshold met · finishing…"
            status.signedByThisDevice -> "Waiting for the table…"
            // Staged automatically; no signing authority is held here (nothing is being prepared).
            else -> "No signing authority for this payment"
        }
    }
}

/** Payment facts, any warnings that affect the decision, and actions inside the expanded proposal. */
@Composable
internal fun PaymentDetailCard(
    snapshot: RoundtableSnapshot.Wallet,
    detail: RoundtableMotionDetail,
    onAction: (RoundtableAction) -> Unit,
    operation: org.roundtable.RoundtableProposalOperation = org.roundtable.RoundtableProposalOperation(),
    related: org.roundtable.RoundtableReplacementReview? = null,
    signingStatus: SigningProposalStatus? = null,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val motion = detail.summary
    val status = motion.status
    val shownDeliveryStatus = localPaymentStatus(motion)
    val detailsAvailable = motion.paymentDetailsAvailable && detail.review != null
    val approvalSaved = approvalSavedForReview(motion.id, operation)
    val dead = status.phase == RoundtableMotionPhase.CANNOT_COMPLETE || status.phase == RoundtableMotionPhase.STOPPED_HERE
    val authored = motion.direction == RoundtableMotionDirection.PROPOSED_BY_YOU
    // Design 8b `review`: your own proposal before its first signature — nothing has been sent
    // to anyone yet, so there is no signature ring to show, only what signing will do.
    val firstSignature = authored && !status.hasPaymentChainOutcome() && !status.signedByThisDevice &&
        (motion.canApproveAndSign || status.tally?.work == org.roundtable.RoundtableTallyWorkState.UNBOUND) &&
        status.displayedSignatureCount() == 0 && !dead
    val groupMark = status.tally?.takeIf {
        (snapshot.walletType == RoundtableWalletType.MUSIG2 || snapshot.walletType == RoundtableWalletType.FROST) &&
            !firstSignature && !operation.completionUncertain
    }?.displayedMarkSeats(snapshot.participantCount, fullRoster = snapshot.walletType == RoundtableWalletType.FROST).orEmpty()
    val approvedTally = status.tally?.let { it.approved || approvalSaved } == true
    val showSeatProgress = !operation.completionUncertain && !firstSignature &&
        snapshot.walletType == RoundtableWalletType.SCRIPT_MULTISIG &&
        status.tally == null && status.frost == null && status.musig2 == null

    // The overlap section hides while this table's Ledger job owns the payment, exactly as the
    // action bar does; both read the same device review rather than two different guesses.

    var overlapAcknowledged by remember(motion.id, detail.authorityFingerprint, detail.overlapFingerprint) { mutableStateOf(false) }
    // A saved signature does not acknowledge a later Resume review's overlaps.
    val showOverlaps = !status.hasPaymentChainOutcome() && detail.overlapCount > 0 &&
        (detail.canResume || (!status.signedByThisDevice))

    Column(modifier = Modifier.fillMaxWidth().testTag("motion_review")) {
        val linked = related?.let { motion.id == it.original || motion.id == it.edited } == true
        val spent = status.phase == RoundtableMotionPhase.CANNOT_COMPLETE &&
            status.failure == RoundtableMotionFailure.INPUT_ALREADY_SPENT
        val title = when {
            linked && spent -> "Input spent"
            linked && (dead || status.phase == RoundtableMotionPhase.CONFIRMED ||
                status.phase == RoundtableMotionPhase.BROADCAST || status.phase == RoundtableMotionPhase.DECLINED_HERE) -> "Payment details"
            related?.edited == motion.id -> "Review edit"
            else -> null
        }
        if (title != null) Text(title, style = RoundtableType.displayTitle(RoundtableType.rowName15), color = colors.ink,
            modifier = Modifier.testTag("motion_review_title"))
        related?.let { pair ->
            val link = when (motion.id) {
                pair.edited -> "View original payment" to pair.original
                pair.original -> "View replacement payment" to pair.edited
                else -> null
            }
            if (link != null) {
                val explanation = when {
                    spent -> if (motion.id == pair.edited) "This edit cannot confirm while the input is spent." else "The original cannot confirm while the input is spent."
                    status.phase == RoundtableMotionPhase.CONFIRMED -> if (motion.id == pair.edited)
                        "The edit confirmed using the same coins as the original." else "The original confirmed using the same coins as the edit."
                    else -> "The original and the edit spend the same coins. Only one can confirm."
                }
                Text(explanation, style = RoundtableType.footnote12, color = colors.textInk(75),
                    modifier = Modifier.testTag("tally_related_status"))
                org.roundtable.ui.components.SecondaryPill(link.first,
                    { onAction(RoundtableAction.OpenMotion(link.second)) }, testTag = "tally_related_payment")
                Spacer(Modifier.height(10.dp))
            }
        }
        if (detail.dismissed) {
            Text(if (detail.dismissedNewActivity) "Hidden on this device · new payment activity"
                else "Hidden on this device. Payment and Bitcoin updates continue.",
                style = RoundtableType.bodySub13, color = colors.textInk(55),
                modifier = Modifier.testTag("proposal_hidden_detail"))
        }
        if (detail.closureReason == RoundtableProposalClosureReason.STOPPED_HERE) {
            Spacer(Modifier.height(8.dp))
            Text("You stopped working on this payment on this device. Nothing was sent to the others, and your " +
                "approval stands. If they finish it, it still arrives here.",
                style = RoundtableType.bodySub13, color = colors.textInk(55), modifier = Modifier.testTag("proposal_stopped_here"))
        }
        val scriptSigners: @Composable () -> Unit = {
            if (showSeatProgress) {
                val seats = snapshot.participantCount.coerceAtLeast(1)
                val sigDone = status.thresholdMet()
                val othersSigned = (status.signaturesCollected - (if (status.signedByThisDevice) 1 else 0)).coerceAtLeast(0)
                if (detail.members.size == seats && detail.members.none { it.contribution == RoundtableOwnContribution.UNKNOWN }) {
                    val signed = detail.members.map { it.contribution == RoundtableOwnContribution.COMPLETE }
                    Mark(
                        frame = rememberMarkFrame(running = !dead),
                        config = MarkConfigs.Approve,
                        walletType = snapshot.walletType,
                        modifier = Modifier.height(MarkConfigs.Approve.boxHeight),
                        seatN = seats,
                        signed = signed,
                        sigDone = sigDone,
                        labels = detail.members.mapIndexed { index, member ->
                            val label = snapshot.memberSeats.firstOrNull { it.seatNumber == member.seatNumber }
                                ?.labelFor(snapshot.mySeatNumber) ?: "Seat ${member.seatNumber}"
                            MarkSeatLabel(label, signed[index])
                        },
                        dead = dead,
                        abandonedLabel = "CANNOT COMPLETE",
                        contentDescription = "${status.signaturesCollected} of ${status.signaturesRequired} signatures",
                    )
                }

                // Two rows only when native names no roster: this device, and every other member in
                // aggregate. Which seat signed is not projected, so no row attributes a signature to
                // a numbered seat.
                if (detail.members.isEmpty()) {
                    ProposalDecisionRow(
                        name = "You",
                        status = if (status.signedByThisDevice) "signature received" else when {
                            dead -> ""
                            sigDone -> "not needed"
                            else -> "Pending"
                        },
                        statusColor = if (status.signedByThisDevice) colors.good else colors.ink(22),
                        mark = if (status.signedByThisDevice) "✓" else "·",
                    )
                    ProposalDecisionRow(
                        name = if (seats > 2) "Other members" else "The other member",
                        status = when {
                            othersSigned == 1 -> "1 signature received"
                            othersSigned > 1 -> "$othersSigned signatures received"
                            dead -> ""
                            sigDone -> "not needed"
                            else -> "Pending"
                        },
                        statusColor = if (othersSigned > 0) colors.good else colors.ink(22),
                        mark = if (othersSigned > 0) "✓" else "·",
                    )
                } else {
                    ProposalMemberDecisions(snapshot, detail)
                }
            }
        }
        val decision: @Composable (Boolean) -> Unit = { stackActions ->
            if (showOverlaps) ProposalOverlapSection(
                snapshot = snapshot,
                detail = detail,
                operation = operation.takeIf { it.overlapAuthority == detail.authorityFingerprint }
                    ?: operation.copy(overlaps = null, overlapCursor = null),
                acknowledged = overlapAcknowledged,
                onAcknowledge = { overlapAcknowledged = it },
                onAction = onAction,
            )

            if (detail.comments.isNotEmpty()) {
                Spacer(Modifier.height(22.dp))
                Column(modifier = Modifier.fillMaxWidth().testTag("proposal_member_notes")) {
                    Text("Notes from members", style = RoundtableType.rowName15, color = colors.ink)
                    detail.comments.forEach { note ->
                        Spacer(Modifier.height(10.dp))
                        val author = snapshot.memberSeats.firstOrNull { it.seatNumber == note.seat }
                            ?.labelFor(snapshot.mySeatNumber) ?: "Member ${note.seat}"
                        Text(author, style = RoundtableType.bodySub13.copy(fontWeight = FontWeight.W600),
                            color = colors.ink)
                        Text(note.text, style = RoundtableType.bodySub13, color = colors.textInk(75),
                            modifier = Modifier.testTag("proposal_member_note_${note.seat}"))
                    }
                }
            }

            // Missing verified facts stay beside the decision, outside the optional disclosures.
            if (!detailsAvailable) {
                Spacer(Modifier.height(16.dp))
                OverCard(
                    kicker = "UNAVAILABLE",
                    title = "Payment details unavailable",
                    body = "Waiting for verified payment details before signing.",
                )
            }
            ProposalReviewLifecycle(snapshot, detail, operation, onAction,
                acknowledged = overlapAcknowledged, stackActions = stackActions, signingStatusShown = signingStatus != null)
        }
        val technical: @Composable () -> Unit = {
            InlineReviewDisclosure("Technical details", "proposal_technical_disclosure") {
                detail.lastBroadcastAttempt?.let { attempt ->
                    FactRow(key = "Last node attempt", value = broadcastAttemptLabel(attempt),
                        stacked = true, testTag = "review_broadcast_attempt")
                }
                // The legacy Motion id is distinct from a Bitcoin transaction id.
                FactRow(key = if (status.transactionId != null) "Transaction" else "Payment ID",
                    value = status.transactionId ?: motion.id, stacked = true, testTag = "review_transaction_id")
            }
        }
        val payment: @Composable (Boolean) -> Unit = { stackActions ->
            val proposer = motion.proposerSeat?.let { seat ->
                snapshot.memberSeats.firstOrNull { it.seatNumber == seat }?.labelFor(snapshot.mySeatNumber)
                    ?: "Seat $seat"
            }
            val proposerLabel = if (authored) "You" else proposer ?: "Another member"
            Text("Proposed by $proposerLabel", style = RoundtableType.bodySub13, color = colors.textInk(65),
                modifier = Modifier.padding(top = 12.dp).testTag("review_proposer"))
            ProposalPaymentFacts(motion, showAmount = motion.isSelfTransfer)
            decision(stackActions)
        }
        val hasSigners = showSeatProgress || groupMark.isNotEmpty()
        val signers: @Composable () -> Unit = {
            if (groupMark.isNotEmpty()) DisplayedSigningGroupMark(groupMark, snapshot, dead)
            scriptSigners()
        }
        val protocolProgress: @Composable () -> Unit = {
            // Relay reads and peer contributions can arrive while the signer is aiming at Approve.
            // Keep that live progress below the decision row, including after consent is saved.
            val tally = status.tally
            if (tally == null) {
                if (!operation.completionUncertain) {
                    status.musig2?.let { Musig2Progress(detail, approvalSaved) }
                    status.frost?.let { FrostProgress(detail, approvalSaved) }
                }
                ProposalDeliveryNotice(detail.delivery, shownDeliveryStatus)
            } else if (signingStatus == null) {
                if (!operation.completionUncertain && shownDeliveryStatus == null) TallyProgress(detail, approvalSaved, false)
                if (!status.hasPaymentChainOutcome()) ProposalDeliveryNotice(detail.delivery, shownDeliveryStatus)
                if (approvedTally && !operation.completionUncertain) {
                    TallyRepairActions(snapshot, detail, operation.pending, onAction)
                }
            } else if (signingStatus.warning == null) {
                tallyRepairLabel(tally.repair)?.let { outcome ->
                    Text(outcome, style = RoundtableType.footnote12, color = colors.textInk(75),
                        modifier = Modifier.testTag("tally_repair_outcome"))
                }
            }
        }
        val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val twoColumns = wide && maxWidth >= 590.dp * fontScale && hasSigners
            if (twoColumns) {
                Row(Modifier.fillMaxWidth().testTag("proposal_review_columns"),
                    horizontalArrangement = Arrangement.spacedBy(28.dp)) {
                    Column(Modifier.weight(1.65f)) {
                        payment(false)
                        Spacer(Modifier.height(12.dp))
                        technical()
                        protocolProgress()
                    }
                    Column(Modifier.weight(1f).padding(top = 16.dp)) {
                        Kicker("Signers", size = 10)
                        signers()
                    }
                }
            } else Column(Modifier.fillMaxWidth().testTag("inline_payment_review")) {
                payment(!wide)
                Spacer(Modifier.height(12.dp))
                if (hasSigners) InlineReviewDisclosure("Signers", "proposal_mark_disclosure") { signers() }
                technical()
                protocolProgress()
            }
        }
    }
}

@Composable
internal fun ProposalPaymentFacts(motion: RoundtableMotionSummary, showAmount: Boolean) {
    if (!motion.paymentDetailsAvailable) return
    val colors = roundtableColors
    if (showAmount) ReviewFactRow(if (motion.isSelfTransfer) "Transfer to your own wallet" else "Amount",
        motion.destinationSats?.let { "${formatSats(it)} sats" } ?: "Amount unavailable", colors.ink, colors.textInk(65), "review_amount")
    if (!motion.isSelfTransfer || motion.destinationSats != null) Column(Modifier.fillMaxWidth().testTag("review_recipient")
        .hairline(colors.ink(18), top = false, bottom = true).padding(vertical = 10.dp)) {
        Text("Recipient", style = RoundtableType.body14, color = colors.textInk(65))
        Spacer(Modifier.height(4.dp))
        Text(receiveAddressAnnotated(motion.recipientAddress, colors.ink, colors.textInk(75)),
            style = RoundtableType.monoAddress14, color = colors.ink)
    }
    ReviewFactRow("Network fee", "${formatSats(motion.feeSats)} sats", colors.ink, colors.textInk(65), "review_fee")
    val paymentAmount = motion.destinationSats
    if (paymentAmount != null && paymentAmount > 0 && motion.feeSats > paymentAmount) {
        Text("The network fee exceeds the amount you are sending.",
            style = RoundtableType.bodySub13, color = colors.alarm,
            modifier = Modifier.padding(vertical = 8.dp).testTag("review_high_fee"))
    }
    ReviewFactRow("Total debit", "${formatSats(motion.amountSats + motion.feeSats)} sats", colors.ink, colors.textInk(65), "review_total", last = true)
}

/**
 * One decision row (design 1249-1255): the name at 500 15, the native status in mono 12 and the
 * design's ✓ / ✕ / · mark in a 10 dp column, the status and the mark sharing one colour. The
 * bundled fonts have no ✕, so a decline is marked ✗, the same upright cross in Inter; JetBrains
 * Mono has neither ✓ nor ✗, so those two are set in Inter, centred on the column.
 */
@Composable
fun ProposalDecisionRow(
    name: String,
    status: String,
    statusColor: Color,
    mark: String,
    testTag: String? = null,
    stackStatusOnPhone: Boolean = false,
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val statusStyle: TextStyle = RoundtableType.monoEvent12.copy(fontWeight = FontWeight.W400)
    HairlineRow(verticalPadding = 0, minHeight = if (wide) 50 else 46, testTag = testTag) {
        if (stackStatusOnPhone && !wide) {
            Column(Modifier.weight(1f).padding(vertical = 6.dp)) {
                Text(name, style = RoundtableType.rowLabel, color = roundtableColors.ink)
                Text(status, style = statusStyle, color = statusColor)
            }
        } else {
            Text(
                text = name,
                style = if (wide) RoundtableType.rowName16.copy(fontWeight = FontWeight.W500) else RoundtableType.rowLabel,
                color = roundtableColors.ink,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(if (wide) 14.dp else 12.dp))
            Text(text = status, style = statusStyle, color = statusColor, maxLines = 1)
        }
        Spacer(Modifier.width(if (wide) 14.dp else 12.dp))
        Box(modifier = Modifier.width(10.dp), contentAlignment = Alignment.Center) {
            val markStyle = RoundtableType.monoValue13.copy(fontWeight = FontWeight.W600)
            Text(
                text = mark,
                style = if (mark == "·") markStyle else markStyle.forSymbols(),
                color = statusColor,
                softWrap = false,
                modifier = Modifier.wrapContentWidth(unbounded = true),
            )
        }
    }
}
