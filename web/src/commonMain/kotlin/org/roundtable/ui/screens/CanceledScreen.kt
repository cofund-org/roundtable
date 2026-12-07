/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableCancellation
import org.roundtable.RoundtableDeliveryPhase
import org.roundtable.RoundtableInvitationNotification
import org.roundtable.RoundtableSnapshot
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.components.CardVariant
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.RtCard
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.shell.StageGutter
import org.roundtable.ui.shell.StageVerticalPadding
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * The `400 | flex` stage padding for a screen rendered under the router's notices item: the
 * design's `56px 76px` with the notices item's own 14 dp top spacer taken off the top, so the
 * back link lands 56 dp under the window edge exactly as in the frame.
 */
val StagePaddingBelowNotices: PaddingValues = PaddingValues(
    start = StageGutter,
    top = StageVerticalPadding - 14.dp,
    end = StageGutter,
    bottom = StageVerticalPadding,
)

/** A saved decline or stop, with the outcome before relay delivery. */
fun LazyListScope.canceledScreen(
    snapshot: RoundtableSnapshot.Canceled,
    onAction: (RoundtableAction) -> Unit,
) {
    item(key = "cancellation_${snapshot.cancellation.contextFingerprint}") {
        CanceledBody(snapshot = snapshot, onAction = onAction)
    }
}

@Composable
private fun CanceledBody(
    snapshot: RoundtableSnapshot.Canceled,
    onAction: (RoundtableAction) -> Unit,
) {
    val colors = roundtableColors
    val cancellation = snapshot.cancellation
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val outcome = when {
        cancellation.certified -> "The wallet had already formed when the decline arrived."
        cancellation.localRejection && cancellation.rejectingSeat != 1 -> "You declined this table. No wallet was created."
        cancellation.rejectingSeat == 1 -> "The founder ended setup before a wallet was created."
        cancellation.rejectingSeat != null -> "Participant ${cancellation.rejectingSeat} declined. No wallet was created."
        else -> "An invitation was declined before a wallet was created."
    }

    val window = LocalWindowInfo.current.containerSize
    val desktopHeight = if (wide) {
        with(LocalDensity.current) { (window.height.toDp() * .82f).coerceAtMost(860.dp) }
    } else 0.dp
    Box(
        Modifier.fillMaxWidth().heightIn(min = desktopHeight).testTag("cancellation_screen")
            .padding(horizontal = if (wide) 32.dp else 0.dp),
        contentAlignment = if (wide) Alignment.Center else Alignment.TopCenter,
    ) {
        Column(Modifier.widthIn(max = 520.dp).fillMaxWidth().padding(bottom = if (wide) 12.dp else 36.dp)) {
            BackLink(
                onClick = { onAction(RoundtableAction.DismissCancellation(cancellation.contextFingerprint)) },
                testTag = "back_to_welcome",
                contentDescription = "Dismiss canceled table",
            )
            Spacer(Modifier.height(if (wide) 26.dp else 18.dp))
            Kicker(
                if (cancellation.certified) "Decline recorded" else "Table closed",
                tone = if (cancellation.certified) KickerTone.MUTED else KickerTone.DEAD,
                size = 10,
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = cancellation.tableName,
                style = if (wide) RoundtableType.title38 else RoundtableType.title30,
                color = colors.ink,
                modifier = Modifier.semantics { heading() },
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = outcome,
                style = if (wide) RoundtableType.body16 else RoundtableType.bodySub14,
                color = colors.ink(65),
                modifier = Modifier.testTag("cancellation_reason"),
            )
            Spacer(Modifier.height(if (wide) 24.dp else 22.dp))
            RtCard(variant = CardVariant.OVER, bordered = true, wide = wide) {
                CancellationNotification(snapshot.notification)
            }
            Spacer(Modifier.height(18.dp))
            PrimaryPill(
                label = "Done",
                onClick = { onAction(RoundtableAction.DismissCancellation(cancellation.contextFingerprint)) },
                testTag = "cancellation_done",
                height = if (wide) 48 else 50,
                modifier = if (wide) Modifier.width(120.dp) else Modifier,
            )
        }
    }
}

/** The reason sentence; the first two strings are pinned by tests. */
internal fun cancellationReason(cancellation: RoundtableCancellation): String = when {
    cancellation.rejectingSeat == 1 -> "The founder ended setup before this wallet was created."
    cancellation.localRejection -> "You rejected this invitation. This table cannot be formed."
    cancellation.rejectingSeat != null ->
        "The invitation for participant ${cancellation.rejectingSeat} was rejected. This table cannot be formed."
    else -> "An invitation was rejected. This table cannot be formed."
}

/**
 * The notification block (`cancellation_notice_status`): delivery evidence, the heading, the
 * relay count line and the detail line as separate text nodes — tests match "Notification
 * pending", "Notification sent to 1 of 3 relays" and the paused detail exactly. Deliberately no
 * live region: relay retries stay quiet.
 */
@Composable
private fun CancellationNotification(notification: RoundtableInvitationNotification) {
    val colors = roundtableColors
    val pending = notification.pendingCount > 0
    val relayCount = notification.relayCount.coerceAtLeast(0)
    val acknowledged = notification.acknowledgedRelayCount.coerceIn(0, relayCount)
    val fullyAcknowledged = relayCount > 0 && acknowledged == relayCount
    val heading = when {
        notification.delivery != null -> "Relay delivery"
        pending -> "Notification pending"
        fullyAcknowledged -> "Notification sent"
        else -> "Cancellation saved"
    }
    val detail = when {
        notification.delivery?.phase == RoundtableDeliveryPhase.STOPPED -> "No more updates are scheduled for this table."
        notification.delivery?.phase == RoundtableDeliveryPhase.FINALIZING -> "Final delivery continues while the app is in use."
        pending && notification.paused -> "Delivery is paused. The cancellation notice is saved on this device."
        notification.delivery != null && !notification.execution.serviceEligible && !notification.runnable ->
            "Waiting for the remaining participants to reconnect."
        pending && notification.retryAtSeconds != null -> "Waiting to retry delivery."
        pending -> "Waiting for a connection."
        fullyAcknowledged -> "Relay acknowledgment does not confirm that every participant has read the notice."
        else -> "The cancellation is saved on this device."
    }
    Column(Modifier.fillMaxWidth().testTag("cancellation_notice_status")) {
        Text(text = heading, style = RoundtableType.rowName14, color = colors.ink)
        if (relayCount > 0) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = "Notification sent to $acknowledged of $relayCount ${if (relayCount == 1) "relay" else "relays"}",
                style = RoundtableType.footnote12,
                color = colors.ink(60),
            )
        }
        Spacer(Modifier.height(6.dp))
        Text(text = detail, style = RoundtableType.footnote12, color = colors.ink(45))
        notification.delivery?.let { delivery ->
            Spacer(Modifier.height(12.dp))
            DeliveryProgress(progress = delivery)
        }
        if (pending) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = "You can leave this screen. Pending notification work is kept.",
                style = RoundtableType.footnote12,
                color = colors.ink(45),
            )
        }
    }
}
