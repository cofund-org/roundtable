/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableTallyStatus
import org.roundtable.RoundtableWalletType
import org.roundtable.ui.mark.Mark
import org.roundtable.ui.mark.MarkConfigs
import org.roundtable.ui.mark.MarkSeatLabel
import org.roundtable.ui.mark.rememberMarkFrame
import org.roundtable.ui.theme.roundtableColors

internal data class DisplayedMarkSeat(val number: Int, val leading: Boolean, val verified: Boolean)

internal fun RoundtableTallyStatus.displayedMarkSeats(participantCount: Int, fullRoster: Boolean): List<DisplayedMarkSeat> {
    val group = displayedGroup() ?: return emptyList()
    if (participantCount !in 2..32 || threshold !in 2..participantCount) return emptyList()
    val members = (1..participantCount).filter { group.members and (1u shl (it - 1)) != 0u }
    if (members.size < threshold || members.size != group.members.countOneBits()) return emptyList()

    val shown = if (fullRoster) (1..participantCount).toList() else members
    return shown.map { number ->
        val leading = number in members
        DisplayedMarkSeat(number, leading, leading && group.verified and (1u shl (number - 1)) != 0u)
    }
}

@Composable
internal fun DisplayedSigningGroupMark(
    seats: List<DisplayedMarkSeat>,
    snapshot: RoundtableSnapshot.Wallet,
    dead: Boolean,
) {
    val colors = roundtableColors
    val fullRoster = snapshot.walletType == RoundtableWalletType.FROST
    val signed = seats.map { it.verified }
    val labels = seats.map { seat ->
        val name = snapshot.memberSeats.firstOrNull { it.seatNumber == seat.number }?.labelFor(snapshot.mySeatNumber)
            ?: "Seat ${seat.number}"
        MarkSeatLabel(if (seat.verified) "$name ✓" else name, fullRoster || seat.verified)
    }
    val config = MarkConfigs.Approve.copy(labelStyle = MarkConfigs.ApproveWide.labelStyle)
    Column(Modifier.fillMaxWidth()) {
        Spacer(Modifier.height(8.dp))
        Mark(
            frame = rememberMarkFrame(running = !dead),
            config = config,
            modifier = Modifier.height(config.boxHeight),
            seatN = seats.size,
            signed = signed,
            sigDone = seats.count { it.verified } >= snapshot.threshold,
            labels = labels,
            accentColor = colors.accent,
            dead = dead,
            abandonedLabel = "CANNOT COMPLETE",
            testTag = "displayed_signing_group_mark",
            contentDescription = "Signers. " +
                labels.zip(seats).joinToString(", ") { (label, seat) ->
                    label.text.removeSuffix(" ✓") + when {
                        seat.verified -> ", verified in leading group"
                        seat.leading -> ", waiting in leading group"
                        else -> ", table member"
                    }
                },
        )
        seats.zip(labels).forEach { (seat, label) ->
            ProposalDecisionRow(
                name = label.text.removeSuffix(" ✓"),
                status = when {
                    seat.verified -> "Verified"
                    seat.leading -> "Pending"
                    else -> ""
                },
                statusColor = if (seat.verified) colors.good else colors.textInk(55),
                mark = if (seat.verified) "✓" else "·",
                testTag = "proposal_signer_${seat.number}",
            )
        }
    }
}
