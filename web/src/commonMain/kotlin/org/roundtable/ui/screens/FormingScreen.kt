/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.InvitationSeatSnapshot
import org.roundtable.InvitationSeatStatus
import org.roundtable.RoundtableAction
import org.roundtable.message
import org.roundtable.RoundtableWalletType
import org.roundtable.ui.theme.frostAccent
import org.roundtable.RoundtableFormationProgress
import org.roundtable.RoundtableFormationStage
import org.roundtable.RoundtableHostCapabilities
import org.roundtable.RoundtableSnapshot
import org.roundtable.ui.components.BusyDot
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.HeaderTitleBlock
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.ScreenHeader
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.SmallPill
import org.roundtable.ui.components.SmallPillVariant
import org.roundtable.ui.components.TransportDirection
import org.roundtable.ui.components.TransportLog
import org.roundtable.ui.components.TransportRow
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hairlineColor
import org.roundtable.ui.mark.MarkSeatLabel
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.shell.SplitStage
import org.roundtable.ui.shell.StageGutter
import org.roundtable.ui.shell.StageVerticalPadding
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** Current formation uses [FormationSetupScreen]; old snapshots without progress retain the legacy layout. */
fun LazyListScope.formingScreen(
    snapshot: RoundtableSnapshot.CreatorFormation,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    capabilities: RoundtableHostCapabilities = RoundtableHostCapabilities(),
) {
    item(key = "forming_body") {
        if (snapshot.progress != null || snapshot.walletType == RoundtableWalletType.FROST) {
            FormationSetupScreen(snapshot, network, onAction, capabilities)
        } else FormingBody(snapshot = snapshot, network = network, onAction = onAction, capabilities = capabilities)
    }
}

/**
 * The wide frame's forming stage, rendered by the router OUTSIDE its list (the design pins this
 * screen: `position:absolute; inset:0; overflow:hidden`, only the left column scrolls). As an item
 * of the router's `LazyColumn` the stage could be scrolled by the list's own bottom padding and
 * notices spacer, which dragged the "pinned" mark column off the frame centre; given the exact
 * viewport height here, the mark centres at 50% / 50% of the frame as the design has it.
 *
 * The stage's scrolling left column carries [contentTestTag]: the router hands it `wallet_content`
 * so that tag still names the ONE scroll container the tests drive (SYNTHESIS §3) on this path —
 * a `performScrollToNode` against it scrolls what actually scrolls, rather than throwing on a
 * plain `Column` that merely wraps the stage.
 */
@Composable
fun WideFormingStage(
    snapshot: RoundtableSnapshot.CreatorFormation,
    onAction: (RoundtableAction) -> Unit,
    modifier: Modifier = Modifier,
    contentTestTag: String? = null,
    capabilities: RoundtableHostCapabilities = RoundtableHostCapabilities(),
) {
    WideFormingBody(
        snapshot = snapshot,
        onAction = onAction,
        modifier = modifier,
        contentTestTag = contentTestTag,
        capabilities = capabilities,
    )
}

/**
 * The mark of a formation screen — the seat count, which seats are lit and their labels — as both
 * layouts draw it. [seated] and [contentDescription] are what the phone path always announced.
 */
@Immutable
data class FormationMarkSpec(
    val seatN: Int,
    val seating: List<Boolean>,
    val labels: List<MarkSeatLabel>,
) {
    val seated: Int get() = seating.count { it }
    val contentDescription: String get() = "$seated of $seatN seats taken"
}

/** Native member labels remain visible without using protocol text as decoration. */
@Composable
internal fun FormationMembers(spec: FormationMarkSpec) {
    val colors = roundtableColors
    Column(Modifier.fillMaxWidth().padding(vertical = 16.dp).testTag("formation_members")) {
        Kicker(text = "Members")
        spec.labels.forEach { member ->
            Text(member.text, style = RoundtableType.body15, color = colors.ink,
                modifier = Modifier.padding(top = 12.dp))
        }
    }
}

/**
 * The seats this screen renders: `snapshot.seats` reconciled against the authoritative join count.
 *
 * The two native signals have one source but are not interchangeable. A seat reads `CLAIMED` when
 * its slot left `formation.shareableSeats` (V3RoundtableRepository.kt), and `shareable_seats()`
 * returns the empty list wholesale when the founder's delivery state is unsupported, certified or
 * stopped — so "not shareable" is not by itself evidence that anyone joined. `claimedSeats` is
 * `joined_seat_count()`, the locally verified joins including the founder's own seat, and it is
 * what every sentence on this screen counts.
 *
 * Any seat reading `CLAIMED` beyond `claimedSeats - 1` (the founder's seat is not in this list)
 * has no verified join behind it, so it is reported as `CLAIM_STATUS_UNKNOWN` — the status the
 * contract already carries for exactly this ("a seat was taken · claim unknown"): it neither
 * lights the mark, nor says "joined", nor emits an arrival in the transport log. On the ordinary
 * path the two agree seat for seat and this changes nothing.
 */
fun formingSeats(snapshot: RoundtableSnapshot.CreatorFormation): List<FormationSeatRow> {
    // The legacy protocol carries no count to reconcile against, so it keeps its seats verbatim.
    var verified = snapshot.progress?.let { (it.claimedSeats - 1).coerceAtLeast(0) } ?: Int.MAX_VALUE
    return snapshot.seats.map { seat ->
        // Shareability follows the ORIGINAL status: a seat that left `shareableSeats` is not
        // shareable whatever this screen ends up calling it, so a reconciled row never offers a
        // share the repository would refuse.
        val shareable = seat.status != InvitationSeatStatus.CLAIMED &&
            seat.status != InvitationSeatStatus.NO_LONGER_AVAILABLE
        val claimed = seat.status == InvitationSeatStatus.CLAIMED
        val backed = claimed && verified > 0
        if (backed) verified -= 1
        val status = if (claimed && !backed) InvitationSeatStatus.CLAIM_STATUS_UNKNOWN else seat.status
        FormationSeatRow(seat = seat.copy(status = status), shareable = shareable)
    }
}

/**
 * One reconciled invitation row: the seat as this screen states it ([FormationSeatRow.seat]) and
 * whether its invitation can still be handed over ([shareable], read from the seat's ORIGINAL
 * status, since only `shareableSeats` decides that).
 */
@Immutable
data class FormationSeatRow(
    val seat: InvitationSeatSnapshot,
    val shareable: Boolean,
)

/** QR is a second handoff for exactly the seats the existing file action may still export. */
fun FormationSeatRow.canShowInvitationQr(capabilities: RoundtableHostCapabilities): Boolean =
    shareable && capabilities.canDisplayInvitationQr

/**
 * The founder's mark: seat 1 (this device) is always lit, every other seat once its invitation is
 * a verified join ([formingSeats]); labels "You" / "Participant N".
 */
fun formingMarkSpec(snapshot: RoundtableSnapshot.CreatorFormation): FormationMarkSpec {
    val n = snapshot.participantCount.coerceAtLeast(1)
    val seats = formingSeats(snapshot)
    val seating = List(n) { index ->
        index == 0 || seats.firstOrNull { it.seat.seatNumber == index + 1 }?.seat?.status == InvitationSeatStatus.CLAIMED
    }
    val labels = List(n) { index ->
        val member = snapshot.memberSeats.firstOrNull { it.seatNumber == index + 1 }
        MarkSeatLabel(text = member?.labelFor(snapshot.mySeatNumber) ?:
            if (index == 0) "You" else "Participant ${index + 1}", lit = seating[index])
    }
    return FormationMarkSpec(seatN = n, seating = seating, labels = labels)
}

/**
 * The wide frame's TRANSPORT header count (`wireCount`): "no events yet", "1 event", "N events".
 */
fun formingWireCount(rowCount: Int): String = when (rowCount) {
    0 -> "no events yet"
    1 -> "1 event"
    else -> "$rowCount events"
}

/**
 * The wide frame's head line under the title (`setupHeadLine`): the design's
 * "{seated} of {n} seats filled · any {m} can spend" while seats are still filling; the stage
 * sentences the phone shows once every seat is taken (confirmations, hand-off), which the design's
 * forming screen never reaches; the legacy protocol's `progressMessage` verbatim.
 *
 * The seat count comes from `progress.claimedSeats` — the same authoritative native count the
 * phone's [formingStageLine] uses (it already includes the founder's own seat), never from the
 * mark's lit-seat count. The mark legitimately lights seats by invitation status because it must
 * know WHICH seat; a sentence must not, or the two layouts would state different facts about one
 * snapshot. Only the wording differs between layouts.
 */
fun formingHeadLine(snapshot: RoundtableSnapshot.CreatorFormation): String {
    val progress = snapshot.progress ?: return snapshot.progressMessage
    progress.frost?.let { return it.message() }
    val n = snapshot.participantCount.coerceAtLeast(1)
    return when (progress.stage) {
        RoundtableFormationStage.WAITING_PARTICIPANTS ->
            "${progress.claimedSeats.coerceIn(1, n)} of $n seats filled · any ${snapshot.threshold} can spend"
        else -> formingStageLine(snapshot)
    }
}

/** The design's `max-width: 520px` on the wide invitation rows and TRANSPORT block. */
private val WideBlockMaxWidth: Dp = 520.dp

@Composable
private fun FormingBody(
    snapshot: RoundtableSnapshot.CreatorFormation,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    capabilities: RoundtableHostCapabilities,
) {
    val colors = roundtableColors
    val progress = snapshot.progress
    val execution = snapshot.pendingWork.execution
    val n = snapshot.participantCount.coerceAtLeast(1)
    val busy = progress?.localPublicationPending == true && execution?.serviceEligible == true

    val mark = formingMarkSpec(snapshot)
    val rows = formingTransportRows(snapshot)
    val seats = formingSeats(snapshot)

    Column(Modifier.fillMaxWidth()) {
        ScreenHeader(
            onBack = { onAction(RoundtableAction.BackToWelcome) },
            backTestTag = "back_to_welcome",
            backContentDescription = "Back to welcome screen",
            netLabel = network,
        )
        Column(Modifier.fillMaxWidth().testTag("formation_progress")) {
            HeaderTitleBlock(
                kicker = formationKicker(progress),
                kickerTone = formationKickerTone(progress),
                title = snapshot.tableName,
                heading = true,
                accentLine = "${snapshot.threshold}-of-$n",
                accentColor = colors.frostAccent.takeIf { snapshot.walletType == RoundtableWalletType.FROST },
                kickerTrailing = if (busy) {
                    { FormingBusyDot() }
                } else {
                    null
                },
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = formingStageLine(snapshot),
                style = RoundtableType.bodySub13,
                color = colors.ink(55),
                modifier = Modifier
                    .testTag("formation_stage")
                    .semantics { stateDescription = formationStageDescription(progress) },
            )
            FormationJourney(snapshot.walletType, progress, onAction)
            Spacer(Modifier.height(2.dp))
            FormationMembers(mark)
            Spacer(Modifier.height(4.dp))
            Kicker(text = "Invitations")
            seats.forEach { row ->
                InvitationRow(
                    seat = row.seat,
                    shareable = row.shareable,
                    onShare = { onAction(RoundtableAction.ShareInvitation(row.seat.seatNumber)) },
                    onQr = if (row.canShowInvitationQr(capabilities)) {
                        { onAction(RoundtableAction.OpenInvitationQr(row.seat.seatNumber)) }
                    } else null,
                )
            }
            Spacer(Modifier.height(12.dp))
            Text(
                text = BEARER_NOTE,
                style = RoundtableType.footnote12,
                color = colors.ink(32),
            )
            Spacer(Modifier.height(30.dp))
            Kicker(text = "Transport")
            TransportLog(rows = rows)
            Spacer(Modifier.height(10.dp))
            Text(
                text = when {
                    rows.isEmpty() && capabilities.canDisplayInvitationQr ->
                        "Seats taken and wallet confirmations arrive here from the relays. Invitations are bearer handoffs you make by file or QR code — sharing one sends nothing to the relays."
                    rows.isEmpty() ->
                        "Seats taken and wallet confirmations arrive here from the relays. Invitations are files you hand over yourself — sharing one sends nothing."
                    progress?.stage == RoundtableFormationStage.CERTIFIED_HANDOFF ->
                        "Everyone confirmed the same wallet. Finishing delivery before opening it."
                    else -> "Every seat that lands arrives here as an event. Once the last one does, the wallet confirmations follow."
                },
                style = RoundtableType.footnote12,
                color = colors.ink(45),
            )
            Spacer(Modifier.height(24.dp))
        }
    }
}

/**
 * The wide frame: [SplitStage] — the scrolling left column (`44 60 56 76`) and the pinned member
 * column. The stage row is the `formation_progress` node; it is given the viewport's exact height
 * by [WideFormingStage], so nothing outside it scrolls.
 */
@Composable
private fun WideFormingBody(
    snapshot: RoundtableSnapshot.CreatorFormation,
    onAction: (RoundtableAction) -> Unit,
    modifier: Modifier = Modifier,
    contentTestTag: String? = null,
    capabilities: RoundtableHostCapabilities,
) {
    val colors = roundtableColors
    val progress = snapshot.progress
    val execution = snapshot.pendingWork.execution
    val n = snapshot.participantCount.coerceAtLeast(1)
    val busy = progress?.localPublicationPending == true && execution?.serviceEligible == true

    val mark = formingMarkSpec(snapshot)
    val rows = formingTransportRows(snapshot)
    val seats = formingSeats(snapshot)

    SplitStage(
        modifier = modifier.testTag("formation_progress"),
        leftModifier = if (contentTestTag != null) Modifier.testTag(contentTestTag) else Modifier,
        leftPadding = PaddingValues(
            start = StageGutter,
            top = 44.dp,
            end = 60.dp,
            bottom = StageVerticalPadding,
        ),
        left = {
            BackLink(
                onClick = { onAction(RoundtableAction.BackToWelcome) },
                testTag = "back_to_welcome",
                contentDescription = "Back to welcome screen",
            )
            Spacer(Modifier.height(34.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Kicker(text = formationKicker(progress), tone = formationKickerTone(progress))
                if (busy) {
                    Spacer(Modifier.width(8.dp))
                    FormingBusyDot()
                }
            }
            Spacer(Modifier.height(14.dp))
            ScreenTitle(
                text = snapshot.tableName,
                heading = true,
                style = RoundtableType.title40,
            )
            Spacer(Modifier.height(12.dp))
            Text(
                text = formingHeadLine(snapshot),
                style = RoundtableType.body16,
                color = colors.ink(45),
                modifier = Modifier
                    .testTag("formation_stage")
                    .semantics { stateDescription = formationStageDescription(progress) },
            )
            FormationJourney(snapshot.walletType, progress, onAction)
            Column(
                Modifier
                    .fillMaxWidth()
                    .widthIn(max = WideBlockMaxWidth),
            ) {
                Spacer(Modifier.height(38.dp))
                seats.forEach { row ->
                    InvitationRow(
                        seat = row.seat,
                        shareable = row.shareable,
                            onShare = { onAction(RoundtableAction.ShareInvitation(row.seat.seatNumber)) },
                        onQr = if (row.canShowInvitationQr(capabilities)) {
                            { onAction(RoundtableAction.OpenInvitationQr(row.seat.seatNumber)) }
                        } else null,
                        wide = true,
                    )
                }
                Spacer(Modifier.height(16.dp))
                Text(
                    text = BEARER_NOTE,
                    style = RoundtableType.footnote13,
                    color = colors.ink(32),
                )
                Spacer(Modifier.height(40.dp))
                // TRANSPORT: hairline top, kicker + event count in the header, rows always expanded.
                Column(
                    Modifier
                        .fillMaxWidth()
                        .hairline(hairlineColor()),
                ) {
                    Row(
                        modifier = Modifier.padding(vertical = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Kicker(text = "Transport")
                        Spacer(Modifier.width(12.dp))
                        Text(
                            text = formingWireCount(rows.size),
                            style = RoundtableType.monoStatus12,
                            color = colors.ink(32),
                        )
                    }
                    if (rows.isNotEmpty()) {
                        TransportLog(rows = rows, wide = true)
                        Spacer(Modifier.height(10.dp))
                    }
                }
            }
        },
        right = {
            FormationMembers(mark)
        },
    )
}

/** The 8 dp busy dot beside the FORMING kicker: the `formation_activity_spinner` node. */
@Composable
private fun FormingBusyDot() {
    BusyDot(
        size = 8,
        busy = true,
        testTag = "formation_activity_spinner",
        contentDescription = "Publishing to the relays",
    )
}

private const val BEARER_NOTE = "Invitations are bearer secrets — send each one privately, to a different person."

/**
 * One INVITATIONS row: name (600 15), status (mono 400 11, 6 dp below) and the action pill. The
 * pill is the `share_invitation_N` node in every state — `Share` (filled) while ready, `···`
 * (chip) once the share sheet has opened or a claim is unknown, `✓` (success) once claimed,
 * `✗` (declined; the design's `✕` is in no bundled font) when no longer shareable. It is
 * clickable (with `enabled` semantics and the contentDescription "Export invitation for
 * participant N") only while the seat is shareable; the claimed / no-longer-shareable states
 * are plain tagged badges at full strength.
 *
 * [wide] renders the design's desktop row: padding 18, name 600 17, status mono 400 12 7 dp
 * below, a 16 dp gap and a 40 dp pill.
 */
@Composable
internal fun InvitationRow(
    seat: InvitationSeatSnapshot,
    shareable: Boolean,
    onShare: () -> Unit,
    onQr: (() -> Unit)? = null,
    wide: Boolean = false,
    participantLabel: String = seat.member?.label ?: "Participant ${seat.seatNumber}",
    minHeight: Int? = null,
) {
    val colors = roundtableColors
    val status: String
    val statusColor = when (seat.status) {
        InvitationSeatStatus.READY_TO_SHARE -> {
            status = "Waiting to join"
            colors.ink(40)
        }
        InvitationSeatStatus.SHARE_SHEET_OPENED -> {
            status = "Waiting to join"
            colors.ink(22)
        }
        InvitationSeatStatus.CLAIM_STATUS_UNKNOWN -> {
            status = "a seat was taken · claim unknown"
            colors.ink(40)
        }
        InvitationSeatStatus.CLAIMED -> {
            status = "joined"
            colors.good
        }
        InvitationSeatStatus.NO_LONGER_AVAILABLE -> {
            status = "no longer shareable"
            colors.ink(38)
        }
    }
    val nameColor = if (seat.status == InvitationSeatStatus.NO_LONGER_AVAILABLE) colors.ink(40) else colors.ink
    val (label, variant) = when (seat.status) {
        InvitationSeatStatus.READY_TO_SHARE -> "Share" to SmallPillVariant.FILLED
        InvitationSeatStatus.SHARE_SHEET_OPENED -> "Share" to SmallPillVariant.FILLED
        InvitationSeatStatus.CLAIM_STATUS_UNKNOWN -> "···" to SmallPillVariant.CHIP
        InvitationSeatStatus.CLAIMED -> "✓" to SmallPillVariant.SUCCESS
        InvitationSeatStatus.NO_LONGER_AVAILABLE -> "✗" to SmallPillVariant.DECLINED
    }
    HairlineRow(verticalPadding = if (wide) 18 else 15, minHeight = minHeight) {
        Column(Modifier.weight(1f)) {
            Text(
                text = participantLabel,
                style = if (wide) RoundtableType.rowName17 else RoundtableType.rowName15,
                color = nameColor,
            )
            Spacer(Modifier.height(if (wide) 7.dp else 6.dp))
            Text(
                text = status,
                style = if (wide) RoundtableType.monoStatus12 else RoundtableType.monoStatus11,
                color = statusColor,
            )
        }
        Spacer(Modifier.width(if (wide) 16.dp else 14.dp))
        SmallPill(
            label = label,
            onClick = if (shareable) (onQr ?: onShare) else null,
            variant = variant,
            // Not clickable when not shareable; `enabled` stays true so the ✓ / ✗ badges keep
            // their full-strength foreground (the kit dims a disabled pill's label).
            enabled = true,
            testTag = "share_invitation_${seat.seatNumber}",
            contentDescription = if (shareable) "Share invitation for participant ${seat.seatNumber}" else null,
            // The design's desktop pill is `height:40px; padding:0 20px` (HTML 2409); the kit's
            // variants are 38 / 0 18.
            modifier = if (wide) Modifier.heightIn(min = 40.dp) else Modifier,
            horizontalPadding = if (wide) 20.dp else null,
        )
    }
}

/**
 * TRANSPORT rows synthesized from the founder's snapshot; no event feed exists, so no row
 * carries a time. Only things that arrived from the relays are listed: an invitation is a
 * bearer file handed to the share sheet, never a relay publication, so opening the share sheet
 * (and CLAIM_STATUS_UNKNOWN — the legacy unclaimed state, and a seat [formingSeats] could not
 * back with a verified join) produces no event. `claimedSeats` counts every locally verified seat
 * including the founder's own, so the acceptances line reports `claimedSeats - 1` of the `n - 1`
 * invited seats, and the `seat taken` rows above it can never outnumber it.
 */
private fun formingTransportRows(snapshot: RoundtableSnapshot.CreatorFormation): List<TransportRow> {
    val progress = snapshot.progress
    val n = snapshot.participantCount
    return buildList {
        formingSeats(snapshot).map { it.seat }.forEach { seat ->
            if (seat.status == InvitationSeatStatus.CLAIMED) {
                add(
                    TransportRow(
                        direction = TransportDirection.DOWN,
                        event = "seat taken",
                        who = seat.member?.label ?: "Participant ${seat.seatNumber}",
                        time = null,
                        key = "taken_${seat.seatNumber}",
                    ),
                )
            }
        }
        if (progress != null) {
            add(
                TransportRow(
                    direction = TransportDirection.DOWN,
                    event = "acceptances · ${(progress.claimedSeats - 1).coerceAtLeast(0)} of ${n - 1} received",
                    who = "verified on this device",
                    time = null,
                    testTag = "formation_claim_count",
                    key = "claims",
                ),
            )
            progress.approvals?.let { approvals ->
                add(
                    TransportRow(
                        direction = TransportDirection.DOWN,
                        event = "confirmations · $approvals of $n received",
                        who = "verified on this device",
                        time = null,
                        testTag = "formation_approval_count",
                        key = "approvals",
                    ),
                )
            }
            if (progress.stage == RoundtableFormationStage.CERTIFIED_HANDOFF) {
                add(
                    TransportRow(
                        direction = TransportDirection.DOWN,
                        event = "descriptor derived",
                        who = "every seat committed · wallet exists",
                        time = null,
                        key = "descriptor",
                    ),
                )
            }
        }
    }
}

/**
 * The seated line: `progressMessage` in the design's vocabulary (legacy protocol keeps it
 * verbatim). The one source of the seat count for both layouts (see [formingHeadLine]).
 *
 * This is the design's `seatedLine` slot (HTML 564), directly under the title. Once there is a
 * setup for this seat to approve, the design swaps the whole screen for its review-setup one and
 * that same slot carries HTML 650, so the line becomes HTML 650's sentence — it is the only place
 * the app states it, and [FormationConsent] below opens straight on THE SETUP.
 */
fun formingStageLine(snapshot: RoundtableSnapshot.CreatorFormation): String {
    val progress = snapshot.progress ?: return snapshot.progressMessage
    progress.frost?.let { return it.message() }
    val n = snapshot.participantCount
    return when (progress.stage) {
        // `claimedSeats` already includes the founder's own seat.
        RoundtableFormationStage.WAITING_PARTICIPANTS -> "${progress.claimedSeats.coerceIn(1, n)} of $n seated"
        RoundtableFormationStage.WAITING_APPROVALS ->
            if (progress.canApprove) FormationApproveLine
            else if (progress.localPublicationPending) "Every seat is filled. Sending your wallet confirmation."
            else "Every seat is filled. Waiting for wallet confirmations."
        RoundtableFormationStage.CERTIFIED_HANDOFF -> "Finishing wallet setup"
        else -> snapshot.progressMessage
    }
}

/** Legacy fixture fallback; current native snapshots carry the authenticated table name. */
fun formationTableTitle(threshold: Int, participantCount: Int): String =
    "$threshold-of-$participantCount table"

/**
 * The formation kicker. The design turns FORMING into `EVERY KEY IS IN` in the good colour the
 * moment a setup is on the table for this seat to approve (HTML 561 → 648); the app reaches the
 * same moment when the projection says this seat can approve, and shows it on the screen it is
 * already on rather than pushing the design's separate review screen.
 */
fun formationKicker(progress: RoundtableFormationProgress?): String =
    if (progress?.canApprove == true) "Every key is in" else "Forming"

/** The tone that goes with [formationKicker]: `--good` once every key is in. */
fun formationKickerTone(progress: RoundtableFormationProgress?): KickerTone =
    if (progress?.canApprove == true) KickerTone.GOOD else KickerTone.MUTED

/** `formation_stage` stateDescription: the stage in lowercase, or "legacy" for the older protocol. */
fun formationStageDescription(progress: RoundtableFormationProgress?): String =
    progress?.stage?.name?.lowercase() ?: "legacy"
