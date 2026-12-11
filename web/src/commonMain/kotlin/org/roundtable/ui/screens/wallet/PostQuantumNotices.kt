/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtablePostQuantum
import org.roundtable.RoundtablePostQuantumNewKey
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableTableMenu
import org.roundtable.ui.components.AlarmAction
import org.roundtable.ui.components.AlarmBox
import org.roundtable.ui.components.AlarmText
import org.roundtable.ui.components.AlarmTitle
import org.roundtable.ui.components.NoteBox
import org.roundtable.ui.components.TextPill
import org.roundtable.ui.screens.LocalRoundtableWorkspace
import org.roundtable.ui.screens.LocalWorkspaceAction
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** A seat as the alarms below name it: "your seat", a member's name, or "Seat 2". */
private fun RoundtableSnapshot.Wallet.seatName(seat: Int): String =
    if (seat == mySeatNumber) "your seat"
    else memberSeats.firstOrNull { it.seatNumber == seat }?.label ?: "Seat $seat"

/**
 * A Post-quantum table's alarms (design §4, §6.8): a member's recovery words used elsewhere, this
 * installation made read-only by another one announcing a key for the same seat, and a detected
 * rollback or clone whose coins should move. Advice for display; nothing here signs.
 */
@Composable
internal fun PostQuantumAlarms(snapshot: RoundtableSnapshot.Wallet, modifier: Modifier = Modifier) {
    val facts = snapshot.postQuantum ?: return
    if (facts.compromisedSeats.isEmpty() && !facts.readOnly && !facts.sweepWanted) return
    Column(modifier.fillMaxWidth().testTag("post_quantum_alarms"), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (facts.compromisedSeats.isNotEmpty()) {
            val names = facts.compromisedSeats.joinToString(", ") { snapshot.seatName(it) }
            AlarmBox(block = true, testTag = "post_quantum_compromised") {
                AlarmTitle("Recovery words used elsewhere")
                AlarmText("A key was announced for $names from recovery words that may be in someone else’s hands. " +
                    "Move this table’s coins to a new table.", muted = true)
            }
        }
        if (facts.readOnly) {
            val workspace = LocalRoundtableWorkspace.current
            val table = workspace.tables.firstOrNull { it.id == workspace.selectedTableId && it.occupied }
            val dispatch = LocalWorkspaceAction.current
            AlarmBox(block = true, testTag = "post_quantum_read_only") {
                AlarmTitle("Your seat moved to another device")
                AlarmText("Another installation announced a new key for your seat, so this device can no longer " +
                    "approve payments for this table.", muted = true)
                // The same path the Members tab offers for every table type.
                if (workspace.supportsMultipleTables && table != null) {
                    Spacer(Modifier.height(8.dp))
                    AlarmAction("Remove from this device", {
                        dispatch(RoundtableAction.OpenTableMenu(RoundtableTableMenu.Unload(table.id, table.loadRevision)))
                    }, testTag = "post_quantum_remove")
                }
            }
        }
        if (facts.sweepWanted) {
            AlarmBox(block = true, testTag = "post_quantum_sweep") {
                AlarmTitle("Move the coins to your new key")
                AlarmText("This device found its signing state rolled back or copied. Send the table’s coins to " +
                    "the table’s current receive address so they are signed with the new key.", muted = true)
            }
        }
    }
}

/**
 * The one-time explanation of larger signatures (design §4 "What the user sees"): after a restore,
 * a detected rollback or clone, or exhaustion, this device signs statelessly until its new key is
 * announced, and payments it signs are larger.
 */
@Composable
internal fun PostQuantumSigningNote(walletId: String, facts: RoundtablePostQuantum) {
    if (!facts.signsStatelessly) return
    var dismissed by rememberSaveable(walletId, facts.newKey) { mutableStateOf(false) }
    if (dismissed) return
    val colors = roundtableColors
    val why = when (facts.newKey) {
        RoundtablePostQuantumNewKey.RESTORE -> "This seat was restored, so it is announcing a new key."
        RoundtablePostQuantumNewKey.ROLLBACK -> "This device found its signing state rolled back or copied, so it is announcing a new key."
        RoundtablePostQuantumNewKey.EXHAUSTION -> "This device’s key has nearly used up its signatures, so it is announcing a new key."
        null -> "This device cannot sign statefully right now."
    }
    NoteBox(Modifier.padding(top = 14.dp), gap = 6.dp, testTag = "post_quantum_signing_note") {
        Text("Larger signatures", style = RoundtableType.rowName14, color = colors.ink)
        Text("$why Until then its signatures are stateless: several times larger, so payments it signs pay " +
            "a higher fee for the same rate.", style = RoundtableType.footnote12, color = colors.ink(65))
        Row { TextPill("Got it", { dismissed = true }) }
    }
}
