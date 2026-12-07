/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.roundtable.ui.components.BusyDot
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * The opening gate names the table only once the catalog identifies it. A deferred opening
 * offers a retry, and navigation remains available.
 */
@Composable
fun OpeningScreen(
    waiting: Boolean = true,
    tableName: String? = null,
    onRetry: (() -> Unit)? = null,
    onBack: (() -> Unit)? = null,
    recoveryStatusUnreadable: Boolean = false,
) {
    val colors = roundtableColors
    if (!waiting) {
        Box(Modifier.fillMaxSize().background(colors.bg).testTag("opening_saved_table")
            .verticalScroll(rememberScrollState()).padding(horizontal = 24.dp)) {
            SetupOutcome(
                tableName = tableName ?: "Saved table",
                status = if (recoveryStatusUnreadable) "Backup status unavailable" else "Opening paused",
                message = when {
                    recoveryStatusUnreadable -> "RoundTable couldn’t read this table’s saved backup status."
                    onBack != null -> "RoundTable couldn’t finish opening the wallet. Your saved table is still listed under Tables."
                    else -> "RoundTable couldn’t finish opening the saved wallet."
                },
                actionLabel = if (recoveryStatusUnreadable) "Check backup status again" else "Try opening again",
                onAction = onRetry,
                actionWidth = if (recoveryStatusUnreadable) 244.dp else 212.dp,
                onBack = onBack,
                illustration = if (recoveryStatusUnreadable) null else LocalOpeningPausedIllustration.current,
            )
        }
        return
    }
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .testTag("opening_saved_table"),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            modifier = Modifier.widthIn(max = 440.dp).padding(horizontal = 34.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            BusyDot(size = 27, busy = true, contentDescription = "Opening")
            Spacer(Modifier.height(20.dp))
            tableName?.takeIf { recoveryStatusUnreadable }?.let {
                Text(it, style = RoundtableType.bodySub14, color = colors.ink, textAlign = TextAlign.Center)
                Spacer(Modifier.height(8.dp))
            }
            Text(
                text = when {
                    recoveryStatusUnreadable -> "Couldn’t read the backup status saved for this wallet."
                    else -> tableName?.let { "Opening $it…" } ?: "Opening RoundTable…"
                },
                style = RoundtableType.bodySub14,
                color = colors.ink(55),
                textAlign = TextAlign.Center,
            )
            if (onBack != null) {
                Spacer(Modifier.height(16.dp))
                BackLink(label = "‹ Back to tables", onClick = onBack, testTag = "opening_back_to_tables")
            }
        }
    }
}
