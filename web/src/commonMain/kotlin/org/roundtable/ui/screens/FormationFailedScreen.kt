/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableFormationFailure
import org.roundtable.RoundtableSnapshot

fun LazyListScope.formationFailedScreen(
    snapshot: RoundtableSnapshot.FormationFailed,
    onAction: (RoundtableAction) -> Unit,
) {
    item(key = "formation_failed_body") {
        val reason = when (snapshot.progress.failure) {
            RoundtableFormationFailure.SEAT_CONFLICT ->
                "Two devices claimed the same seat. No wallet was created on this device."
            RoundtableFormationFailure.CONFLICTING_DRAFT ->
                "The members’ setup records disagree. No wallet was created on this device."
            RoundtableFormationFailure.WALLET_ALREADY_PRESENT ->
                "This wallet is already saved on this device. You can open it from your tables."
            RoundtableFormationFailure.FOREIGN_APPROVAL ->
                "A member’s confirmation was for a different wallet."
            RoundtableFormationFailure.UNSUPPORTED_SIZE ->
                "The member details are too large for this version of RoundTable."
            null -> "RoundTable couldn’t verify the saved setup records."
        }
        Box(Modifier.fillMaxWidth().testTag("formation_failure")) {
            SetupOutcome(
                tableName = snapshot.tableName,
                status = "Setup stopped",
                message = reason,
                actionLabel = "Done",
                onAction = { onAction(RoundtableAction.BackToWelcome) },
                terminal = true,
                actionWidth = 120.dp,
            )
        }
    }
}
