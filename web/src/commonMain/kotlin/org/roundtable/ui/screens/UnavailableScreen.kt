/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableUnavailableReason
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.OverCard
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.mark.Mark
import org.roundtable.ui.mark.MarkConfigs
import org.roundtable.ui.shell.ContentColumn
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** The design's single centred column for this screen (`width:560px`). */
private val UnavailableColumnWidth = 560.dp

/**
 * "Saved table unavailable" with the design's terminal-state treatment: kicker + title, a greyed
 * table mark stamped UNAVAILABLE (frozen — there is no clock on this screen), and an OVER-style
 * card carrying the reason and, when [RoundtableSnapshot.Unavailable.retryAvailable], the
 * "Try opening again" pill. The whole body is one item so `saved_table_unavailable` is a single
 * node; the list, its padding and the top-of-list rows belong to the caller.
 *
 * On the wide layout the item is the design's centred 560 dp column (DESKTOP_SYNTHESIS §1.2),
 * shell-less and without the mark: kicker, the `title38` heading, the reason at `body16`, the
 * OVER card with the 260 dp "Try opening again" pill and its footnote. The tag is the column.
 */
fun LazyListScope.unavailableScreen(
    snapshot: RoundtableSnapshot.Unavailable,
    onAction: (RoundtableAction) -> Unit,
) {
    item(key = "saved_table_unavailable") {
        val colors = roundtableColors
        val layout = LocalRoundtableLayout.current
        val ended = snapshot.reason == RoundtableUnavailableReason.SETUP_ENDED
        val title = if (ended) snapshot.tableName ?: "Table setup ended" else "Saved table unavailable"
        val retry: (@Composable ColumnScope.() -> Unit)? = if (snapshot.retryAvailable && !ended) {
            { UnavailableRetry(onAction = onAction, wide = layout == RoundtableLayout.WIDE) }
        } else {
            null
        }
        when (layout) {
            RoundtableLayout.PHONE -> Column(
                Modifier
                    .fillMaxWidth()
                    .testTag("saved_table_unavailable"),
            ) {
                Spacer(Modifier.height(14.dp))
                Kicker(text = if (ended) "Setup ended" else "Saved table")
                Spacer(Modifier.height(12.dp))
                ScreenTitle(text = title, heading = true)
                Spacer(Modifier.height(2.dp))
                Mark(
                    frame = 0,
                    config = MarkConfigs.Seat,
                    modifier = Modifier.height(MarkConfigs.Seat.boxHeight),
                    seatN = 3,
                    seating = listOf(false, false, false),
                    dead = true,
                    abandonedLabel = if (ended) "ENDED" else "UNAVAILABLE",
                    contentDescription = if (ended) "A table whose setup has ended" else "A table that could not be opened",
                )
                OverCard(
                    kicker = if (ended) "Ended" else "Unavailable",
                    title = snapshot.reason.headline(),
                    body = snapshot.reason.message,
                    actions = retry,
                )
            }

            // Design `padding: 56px 0 72px` under the router's 14 dp notices spacer.
            RoundtableLayout.WIDE -> ContentColumn(
                width = UnavailableColumnWidth,
                modifier = Modifier
                    .padding(top = 42.dp, bottom = 72.dp)
                    .testTag("saved_table_unavailable"),
            ) {
                Kicker(text = if (ended) "Setup ended" else "Saved table")
                Spacer(Modifier.height(14.dp))
                ScreenTitle(text = title, style = RoundtableType.title38, heading = true)
                Spacer(Modifier.height(12.dp))
                // The reason sentence is the page's sub line here; the card keeps the short title.
                Text(text = snapshot.reason.message, style = RoundtableType.body16, color = colors.ink(55))
                Spacer(Modifier.height(28.dp))
                OverCard(
                    kicker = if (ended) "Ended" else "Unavailable",
                    title = snapshot.reason.headline(),
                    // The wide frame's card geometry: radius 18, padding 20, title 600 15.
                    wide = true,
                    actions = retry,
                )
            }
        }
    }
}

/** The `saved_table_retry` pill (50 dp full width; 58 dp / 260 dp wide on the wide frame) and its footnote. */
@Composable
private fun ColumnScope.UnavailableRetry(onAction: (RoundtableAction) -> Unit, wide: Boolean) {
    val colors = roundtableColors
    PrimaryPill(
        label = "Try opening again",
        onClick = { onAction(RoundtableAction.RetryOpenTable) },
        testTag = "saved_table_retry",
        trailingArrow = true,
        height = if (wide) 58 else 50,
        modifier = if (wide) Modifier.width(260.dp) else Modifier,
    )
    Spacer(Modifier.height(9.dp))
    Text(
        text = "Trying again reads the saved data on this device. Nothing is published.",
        style = if (wide) RoundtableType.footnote13 else RoundtableType.footnote11,
        color = colors.ink(32),
    )
}

/** The card's short title; the reason's full sentence is the card body. */
private fun RoundtableUnavailableReason.headline(): String = when (this) {
    RoundtableUnavailableReason.SETUP_ENDED -> "Setup ended"
    RoundtableUnavailableReason.LEGACY_SAVED_TABLE -> "Needs the earlier app"
    RoundtableUnavailableReason.V3_SAVED_TABLE -> "Needs the current app"
    RoundtableUnavailableReason.AMBIGUOUS_SAVED_TABLE -> "More than one saved layout"
    RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE -> "Could not be opened"
}
