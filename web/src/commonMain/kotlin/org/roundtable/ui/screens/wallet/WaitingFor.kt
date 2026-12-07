/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.roundtable.*
import org.roundtable.ui.components.*
import org.roundtable.ui.format.abbreviateTxid
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * Who a payment is waiting for is said by name. The names are this device's own labels for the
 * table's seats; a screen with no table in hand (another table's attention card) says
 * "another member".
 */
data class TableMembers(val seats: List<RoundtableMemberSeat> = emptyList(), val mySeat: Int? = null,
    /** The seats the table itself is waiting for before this device can start a payment. */
    val waiting: List<Int> = emptyList()) {
    // A name this device was given for the seat, never a key: a line of hex names nobody.
    private fun name(seat: Int): String =
        seats.firstOrNull { it.seatNumber == seat }?.let { it.name.takeUnless { _ -> it.nameConflict } } ?: "Seat $seat"
    /**
     * "Alice", "Alice and Ben", "Alice, Ben and 2 others"; "another member" when none is known,
     * and "the other member" for the one unnamed member of a table of two.
     */
    fun names(seatNumbers: List<Int>): String {
        val others = seatNumbers.filter { it != mySeat }.distinct()
        val named = others.map(::name)
        return when {
            others.size == 1 && seats.size == 2 && named[0].startsWith("Seat ") -> "the other member"
            named.isEmpty() -> "another member"
            named.size == 1 -> named[0]
            named.size == 2 -> "${named[0]} and ${named[1]}"
            else -> "${named[0]}, ${named[1]} and ${named.size - 2} " + if (named.size == 3) "other" else "others"
        }
    }
}
val LocalTableMembers = compositionLocalOf { TableMembers() }

/** Seats of the displayed signing group whose signature this device does not hold yet. */
internal fun RoundtableTallyStatus.seatsStillToSign(): List<Int> {
    // A displayed group supplies one progress meter. Only a seat missing in
    // every remaining group is individually required to complete this payment.
    val missing = sessions.flatMap { it.groups }
        .filter { it.blocked == 0u }
        .map { it.members and it.verified.inv() }
        .reduceOrNull { common, seats -> common and seats } ?: return emptyList()
    return (1..32).filter { missing and (1u shl (it - 1)) != 0u }
}

/**
 * A payment nobody can act on any more: every way to finish it needs a member whose signing data
 * for it can no longer be used. It leaves the cards. Nothing is closed by this: a signature that
 * arrives later still completes the payment, which then shows in Activity.
 */
fun RoundtableMotionSummary.cannotBeActedOn(): Boolean {
    val t = status.tally ?: return false
    if (status.phase in setOf(RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED, RoundtableMotionPhase.CANNOT_COMPLETE,
            RoundtableMotionPhase.STOPPED_HERE, RoundtableMotionPhase.DECLINED_HERE)) return false
    return !t.completionKnown && !t.canApprove && t.work == RoundtableTallyWorkState.BLOCKED &&
        t.sessions.isNotEmpty() && t.sessions.all { it.state == RoundtableTallyWorkState.BLOCKED }
}
/** A payment that has no card: nobody can act on it, or it is an unsent one that cannot be approved. */
fun RoundtableMotionSummary.hasNoCard(): Boolean = cannotBeActedOn() || (isPrivateDraft && !canApproveAndSign)

internal fun whyNotSent(motion: RoundtableMotionSummary, members: TableMembers): String {
    val authors = motion.status.tally?.sessions.orEmpty().flatMap { it.authors }.filter { it.unavailable }
    val who = members.names(authors.map { it.seatNumber })
    return if (authors.isNotEmpty() && authors.all { a -> a.reasons.all { it == RoundtableTallyReason.EXPIRED } })
        "Time ran out waiting for $who. It was not sent."
    else "$who can no longer approve this one. It was not sent."
}

/** One line for the whole table, under Send: who has to open the app before this device can pay. */
@Composable
fun PaymentsWaitingNotice(snapshot: RoundtableSnapshot.Wallet, modifier: Modifier = Modifier) {
    if (snapshot.sendWaitingSeats.isEmpty()) return
    val colors = roundtableColors
    val who = TableMembers(snapshot.memberSeats, snapshot.mySeatNumber).names(snapshot.sendWaitingSeats)
    Row(modifier.fillMaxWidth().testTag("payments_waiting_notice"), verticalAlignment = Alignment.Top) {
        Box(Modifier.padding(top = 6.dp)) { StatusDot(color = colors.accent, size = 6) }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text("Waiting for signing data from $who.", style = RoundtableType.bodySub13, color = colors.ink)
            Text("RoundTable checks for new signing data automatically.",
                style = RoundtableType.footnote12.copy(lineHeight = 18.sp), color = colors.ink(55), modifier = Modifier.padding(top = 3.dp))
        }
    }
}

/** Payments that left the cards on this device without being sent, each with why. */
@Composable
fun ProposalsNotSent(snapshot: RoundtableSnapshot.Wallet, onAction: (RoundtableAction) -> Unit) {
    val ended = snapshot.motions.filter { it.cannotBeActedOn() }
    if (ended.isEmpty()) return
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val members = TableMembers(snapshot.memberSeats, snapshot.mySeatNumber)
    Column(Modifier.fillMaxWidth().padding(top = if (wide) 30.dp else 26.dp).testTag("proposals_not_sent")) {
        HairlineRow(verticalPadding = 0, minHeight = if (wide) 46 else 44) {
            StatusDot(color = colors.ink(32), size = 6)
            Spacer(Modifier.width(12.dp))
            Kicker("ENDED", size = if (wide) 11 else 10, tracking = 0.14.em)
            Spacer(Modifier.width(12.dp))
            Text(if (ended.size == 1) "1 payment was not sent" else "${ended.size} payments were not sent",
                style = if (wide) RoundtableType.bodySub13.copy(lineHeight = 17.sp) else RoundtableType.footnote12.copy(lineHeight = 16.sp),
                color = colors.ink(45), modifier = Modifier.weight(1f))
        }
        ended.forEach { motion ->
            Column(Modifier.fillMaxWidth().hairline(hairlineColor()).padding(vertical = if (wide) 15.dp else 14.dp)) {
                Row(Modifier.fillMaxWidth()) {
                    Text(abbreviateTxid(motion.recipientAddress), style = if (wide) RoundtableType.rowName16 else RoundtableType.rowName15,
                        color = colors.ink, maxLines = 1, modifier = Modifier.weight(1f).alignByBaseline())
                    Spacer(Modifier.width(14.dp))
                    Text("${formatSats(motion.amountSats)} sats", style = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
                        color = colors.ink, softWrap = false, modifier = Modifier.alignByBaseline())
                }
                Spacer(Modifier.height(7.dp))
                Kicker("NOT SENT", tone = KickerTone.DEAD, size = if (wide) 11 else 10, tracking = 0.14.em)
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(whyNotSent(motion, members), style = if (wide) RoundtableType.bodySub13 else RoundtableType.footnote12,
                        color = colors.ink(55), modifier = Modifier.weight(1f))
                    Spacer(Modifier.width(14.dp))
                    Text("Send again", style = RoundtableType.pill12, color = colors.accent,
                        modifier = Modifier.rtClickable({
                            // The Send form, with the same recipient and amount filled in. It is a
                            // new payment: the person reviews and approves it like any other.
                            onAction(RoundtableAction.OpenWalletPage(snapshot.identity.walletId, RoundtableWalletPage.SEND))
                            onAction(RoundtableAction.EditSendDraft(snapshot.identity.walletId,
                                RoundtableSendDraft(recipient = motion.recipientAddress, amount = motion.amountSats.toString())))
                        }, testTag = "proposal_send_again").padding(vertical = 8.dp))
                }
            }
        }
    }
}
