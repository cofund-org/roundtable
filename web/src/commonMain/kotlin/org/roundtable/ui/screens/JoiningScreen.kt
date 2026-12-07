/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.message
import org.roundtable.RoundtableWalletType
import org.roundtable.ui.theme.frostAccent
import org.roundtable.RoundtableFormationProgress
import org.roundtable.RoundtableFormationStage
import org.roundtable.RoundtableSnapshot
import org.roundtable.ui.components.BusyDot
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.ScreenHeader
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.StatusDot
import org.roundtable.ui.components.TransportDirection
import org.roundtable.ui.components.TransportLog
import org.roundtable.ui.components.TransportRow
import org.roundtable.ui.mark.MarkSeatLabel
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.shell.TwoColumnStage
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * Screen 5, JOINING: the invitee waiting for the table to form (`Joining`).
 *
 * One lazy item: the header (`back_to_welcome` chevron → `BackToWelcome`, net label), then a
 * `Box` tagged `joining_progress` wrapping the `Column` tagged `formation_progress` that holds
 * the kicker (`JOINING` until the founder's admission is evidenced by a complete roster, then
 * `SEATED`) with the gated busy dot (`formation_activity_spinner`), the title, the wait line
 * (`formation_stage`), TRANSPORT (`formation_saved_acceptance`,
 * `formation_claim_count`, `formation_approval_count`), then the mark, SEATS and the footnote.
 *
 * Order differs from the design (mark before TRANSPORT): the fixture test asserts the transport
 * rows displayed without scrolling on a 659 dp viewport, which a 296 dp mark
 * plus three seat rows above them cannot satisfy. Everything the design lists is still here.
 *
 * On the wide layout (DESKTOP_SYNTHESIS §1.2 JOINING) the item is the design's `400 | flex`
 * stage: `joining_progress` wraps the stage, `formation_progress` is the stage row. Left: the
 * `‹ Back` text link (same `back_to_welcome` tag), kicker + busy dot, 38 sp title, the accent
 * "{n} seats" line, the wait line (`formation_stage`) and the 400 dp mark. Right:
 * SEATS rows, TRANSPORT (10 sp kicker, 50 dp rows) and the footnote at most 420 dp. Same pieces,
 * same tags, same copy; no net label.
 */
fun LazyListScope.joiningScreen(
    snapshot: RoundtableSnapshot.Joining,
    network: String,
    onAction: (RoundtableAction) -> Unit,
) {
    item(key = "joining_body") {
        if (snapshot.progress != null || snapshot.walletType == RoundtableWalletType.FROST) {
            FormationSetupScreen(snapshot, network, onAction)
        } else when (LocalRoundtableLayout.current) {
            RoundtableLayout.PHONE -> JoiningBody(snapshot = snapshot, network = network, onAction = onAction)
            RoundtableLayout.WIDE -> WideJoiningBody(snapshot = snapshot, onAction = onAction)
        }
    }
}

/** The seat count the invitee renders when the older protocol projects no progress. */
private const val LEGACY_SEAT_COUNT = 3

/** The design's `max-width: 420px` on the wide footnote. */
private val WideFootnoteMaxWidth: Dp = 420.dp

/** The seat count the invitee draws: the projected participant count, or the legacy three. */
fun joiningSeatCount(progress: RoundtableFormationProgress?): Int =
    (progress?.participantCount ?: LEGACY_SEAT_COUNT).coerceAtLeast(2)

/**
 * Native seat facts determine which keys have joined and which seat belongs to this device.
 * Legacy projections without those facts use generic labels without guessing the local seat.
 */
fun joiningMarkSpec(snapshot: RoundtableSnapshot.Joining): FormationMarkSpec {
    val progress = snapshot.progress
    val n = joiningSeatCount(progress)
    val completeRoster = progress?.completeRoster == true
    val seating = List(n) { index -> snapshot.memberSeats.firstOrNull { it.seatNumber == index + 1 }?.claimed
        ?: (index == 0 || completeRoster) }
    val labels = List(n) { index ->
        MarkSeatLabel(
            text = snapshot.memberSeats.firstOrNull { it.seatNumber == index + 1 }?.labelFor(snapshot.mySeatNumber) ?: when (index) {
                0 -> "Founder"
                1 -> if (snapshot.mySeatNumber == null) "Another seat" else if (snapshot.mySeatNumber == 2) "You" else "Seat 2"
                else -> "Another seat"
            },
            lit = seating[index],
        )
    }
    return FormationMarkSpec(seatN = n, seating = seating, labels = labels)
}

/** The title: the invitee's snapshot carries no threshold, so no "{m}-of-{n} table" is derivable. */
fun joiningTitle(progress: RoundtableFormationProgress?, seatCount: Int): String =
    if (progress != null) "$seatCount-seat table" else "Your saved table"

/** The footnote under SEATS / TRANSPORT. */
fun joiningFootnote(progress: RoundtableFormationProgress?): String =
    if (progress?.stage == RoundtableFormationStage.CERTIFIED_HANDOFF) {
        "Everyone confirmed the same wallet. Finishing delivery before opening it."
    } else {
        "Your place is saved. Reopen the app to catch up and continue formation when everyone has joined."
    }

@Composable
private fun JoiningBody(
    snapshot: RoundtableSnapshot.Joining,
    network: String,
    onAction: (RoundtableAction) -> Unit,
) {
    val colors = roundtableColors
    val progress = snapshot.progress
    val execution = snapshot.pendingWork.execution
    val n = joiningSeatCount(progress)
    val ownJoinSaved = progress?.ownJoinSaved == true
    val completeRoster = progress?.completeRoster == true
    val busy = progress?.localPublicationPending == true && execution?.serviceEligible == true

    val mark = joiningMarkSpec(snapshot)
    val rows = joiningTransportRows(snapshot)

    Column(Modifier.fillMaxWidth()) {
        ScreenHeader(
            onBack = { onAction(RoundtableAction.BackToWelcome) },
            backTestTag = "back_to_welcome",
            backContentDescription = "Back to welcome screen",
            netLabel = network,
        )
        Box(Modifier.fillMaxWidth().testTag("joining_progress")) {
            Column(Modifier.fillMaxWidth().testTag("formation_progress")) {
                Spacer(Modifier.height(14.dp))
                JoiningKickerRow(completeRoster = completeRoster, busy = busy, everyKeyIsIn = progress?.canApprove == true)
                Spacer(Modifier.height(10.dp))
                ScreenTitle(
                    text = snapshot.tableName,
                    size = 30,
                    heading = true,
                    accentLine = snapshot.threshold?.let { "$it-of-$n" },
                    accentColor = colors.frostAccent.takeIf { snapshot.walletType == RoundtableWalletType.FROST },
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = joiningWaitLine(snapshot),
                    style = RoundtableType.bodySub14,
                    color = colors.ink(55),
                    modifier = Modifier
                        .testTag("formation_stage")
                        .semantics { stateDescription = formationStageDescription(progress) },
                )
                FormationJourney(snapshot.walletType, progress, onAction)
                Spacer(Modifier.height(14.dp))
                Kicker(text = "Transport", size = 10)
                Spacer(Modifier.height(10.dp))
                TransportLog(rows = rows)
                Spacer(Modifier.height(10.dp))
                FormationMembers(mark)
                Spacer(Modifier.height(4.dp))
                Spacer(Modifier.height(16.dp))
                Text(
                    text = joiningFootnote(progress),
                    style = RoundtableType.footnote12,
                    color = colors.ink(32),
                )
                Spacer(Modifier.height(8.dp))
            }
        }
    }
}

/**
 * The wide frame: [TwoColumnStage] ([StagePaddingBelowNotices]: `56 76`, less the notices item's
 * spacer at the top) inside the `joining_progress` box; the stage row is the `formation_progress`
 * node.
 */
@Composable
private fun WideJoiningBody(
    snapshot: RoundtableSnapshot.Joining,
    onAction: (RoundtableAction) -> Unit,
) {
    val colors = roundtableColors
    val progress = snapshot.progress
    val execution = snapshot.pendingWork.execution
    val n = joiningSeatCount(progress)
    val ownJoinSaved = progress?.ownJoinSaved == true
    val completeRoster = progress?.completeRoster == true
    val busy = progress?.localPublicationPending == true && execution?.serviceEligible == true

    val mark = joiningMarkSpec(snapshot)
    val rows = joiningTransportRows(snapshot)

    Box(Modifier.fillMaxWidth().testTag("joining_progress")) {
        TwoColumnStage(
            modifier = Modifier.testTag("formation_progress"),
            contentPadding = StagePaddingBelowNotices,
            left = {
                // The design has no back link here (the invitee is committed); the app's
                // `back_to_welcome` behaviour is kept as the text link.
                BackLink(
                    onClick = { onAction(RoundtableAction.BackToWelcome) },
                    testTag = "back_to_welcome",
                    contentDescription = "Back to welcome screen",
                )
                Spacer(Modifier.height(24.dp))
                JoiningKickerRow(completeRoster = completeRoster, busy = busy, everyKeyIsIn = progress?.canApprove == true)
                Spacer(Modifier.height(14.dp))
                ScreenTitle(
                    text = snapshot.tableName,
                    heading = true,
                    style = RoundtableType.title38,
                )
                if (progress != null) {
                    Spacer(Modifier.height(12.dp))
                    Text(text = snapshot.threshold?.let { "$it-of-$n" } ?: "$n seats", style = RoundtableType.monoValue14, color = if (snapshot.walletType == RoundtableWalletType.FROST) colors.frostAccent else colors.accent)
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    text = joiningWaitLine(snapshot),
                    style = RoundtableType.body15,
                    color = colors.ink(55),
                    modifier = Modifier
                        .testTag("formation_stage")
                        .semantics { stateDescription = formationStageDescription(progress) },
                )
                FormationJourney(snapshot.walletType, progress, onAction)
            },
            right = {
                FormationMembers(mark)
                Spacer(Modifier.height(24.dp))
                Kicker(text = "Transport", size = 10)
                Spacer(Modifier.height(10.dp))
                TransportLog(rows = rows, minHeight = 50, wide = true)
                Spacer(Modifier.height(18.dp))
                Text(
                    text = joiningFootnote(progress),
                    style = RoundtableType.footnote13,
                    color = colors.ink(32),
                    modifier = Modifier.widthIn(max = WideFootnoteMaxWidth),
                )
            },
        )
    }
}

/**
 * `EVERY KEY IS IN` (good) once a setup is on the table for this seat to approve — the design's
 * review-setup kicker (HTML 648), reached here without leaving the screen — `SEATED` (accent) once
 * the roster is complete, `JOINING` until then, plus the gated busy dot.
 */
@Composable
private fun JoiningKickerRow(completeRoster: Boolean, busy: Boolean, everyKeyIsIn: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        when {
            everyKeyIsIn -> Kicker(text = "Every key is in", tone = KickerTone.GOOD)
            completeRoster -> Kicker(text = "Seated", tone = KickerTone.ACCENT)
            else -> Kicker(text = "Joining")
        }
        if (busy) {
            Spacer(Modifier.width(8.dp))
            BusyDot(
                size = 8,
                busy = true,
                testTag = "formation_activity_spinner",
                contentDescription = "Publishing to the relays",
            )
        }
    }
}

/** The SEATS rows: the founder, this device, then every other seat. */
@Composable
private fun JoiningSeatRows(n: Int, completeRoster: Boolean, ownJoinSaved: Boolean, wide: Boolean = false) {
    val colors = roundtableColors
    SeatRow(name = "Founder", note = "seated · started this table", tone = colors.good, wide = wide)
    when {
        completeRoster -> SeatRow(name = "You", note = "seated", tone = colors.good, wide = wide)
        ownJoinSaved -> SeatRow(name = "You", note = "acceptance saved · waiting for the founder", tone = colors.accent, wide = wide)
        else -> SeatRow(name = "You", note = "taking your seat", tone = colors.accent, wide = wide)
    }
    repeat(n - 2) {
        if (completeRoster) {
            SeatRow(name = "Another seat", note = "seated", tone = colors.good, wide = wide)
        } else {
            SeatRow(name = "Another seat", note = "waiting for this seat", tone = colors.accent, wide = wide)
        }
    }
}

/**
 * One SEATS row: name (600 15), mono note in the tone colour, 7 dp dot in the same colour.
 * [wide] is the design's desktop row: padding 16, name 600 16, note mono 400 12 6 dp below, a
 * 16 dp gap before the dot.
 */
@Composable
private fun SeatRow(name: String, note: String, tone: Color, wide: Boolean = false) {
    val colors = roundtableColors
    HairlineRow(verticalPadding = if (wide) 16 else 15) {
        Column(Modifier.weight(1f)) {
            Text(
                text = name,
                style = if (wide) RoundtableType.rowName16 else RoundtableType.rowName15,
                color = colors.ink,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = note,
                style = if (wide) RoundtableType.monoStatus12 else RoundtableType.monoStatus11,
                color = tone,
            )
        }
        Spacer(Modifier.width(if (wide) 16.dp else 14.dp))
        StatusDot(color = tone, size = 7)
    }
}

/**
 * TRANSPORT rows synthesized from the invitee's snapshot; no event feed exists, so no row
 * carries a time. `claimedSeats` counts every locally verified seat including the founder's,
 * so the acceptances line reports `claimedSeats - 1` of the `n - 1` invited seats.
 */
private fun joiningTransportRows(snapshot: RoundtableSnapshot.Joining): List<TransportRow> {
    val progress = snapshot.progress ?: return emptyList()
    val n = progress.participantCount
    return buildList {
        if (progress.ownJoinSaved) {
            add(
                TransportRow(
                    direction = TransportDirection.UP,
                    event = "acceptance saved",
                    who = "Your acceptance is saved",
                    time = null,
                    testTag = "formation_saved_acceptance",
                    key = "join",
                ),
            )
        }
        if (progress.completeRoster) {
            add(
                TransportRow(
                    direction = TransportDirection.DOWN,
                    event = "acceptances · ${(progress.claimedSeats - 1).coerceAtLeast(0)} of ${n - 1} received",
                    who = "every seat is taken",
                    time = null,
                    testTag = "formation_claim_count",
                    key = "claims",
                ),
            )
        }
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

/**
 * The wait line: `progressMessage` in the design's vocabulary (legacy protocol keeps it verbatim).
 *
 * This is the design's `seatedLine` slot (HTML 564). Once there is a setup for this seat to
 * approve the design swaps in its review-setup screen, whose same slot carries HTML 650, so the
 * line becomes [FormationApproveLine] and [FormationConsent] below opens straight on THE SETUP.
 */
internal fun joiningWaitLine(snapshot: RoundtableSnapshot.Joining): String {
    val progress: RoundtableFormationProgress = snapshot.progress ?: return snapshot.progressMessage
    progress.frost?.let { return frostSetupPresentation(progress).title }
    return when (progress.stage) {
        RoundtableFormationStage.WAITING_PARTICIPANTS -> when {
            !progress.ownJoinSaved -> "Taking your seat."
            progress.canReject -> "Your seat is saved. Waiting for the remaining seats."
            progress.localPublicationPending -> "Your acceptance is saved. Sending it to the relays."
            else -> "Your acceptance was sent to the relays. Waiting for the remaining seats."
        }
        RoundtableFormationStage.WAITING_APPROVALS ->
            if (progress.canApprove) FormationApproveLine
            else if (progress.localPublicationPending) "Every seat is filled. Sending your wallet confirmation."
            else "Every seat is filled. Waiting for wallet confirmations."
        RoundtableFormationStage.CERTIFIED_HANDOFF -> "Finishing wallet setup"
        else -> snapshot.progressMessage
    }
}
