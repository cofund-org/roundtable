package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.SegmentedOption
import org.roundtable.ui.components.SegmentedRow
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

@Composable
internal fun FrostRecoveryScan(state: RoundtableRecoveryScanState, onAction: (RoundtableAction) -> Unit) {
    var selected by remember { mutableStateOf(20) }
    val running = state.phase == RoundtableRecoveryScanPhase.RUNNING
    Column(Modifier.fillMaxWidth().padding(top = 30.dp).testTag("frost_recovery_scan"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Kicker("Find wallet activity")
        Text("Scan more addresses", style = RoundtableType.textPill16, color = roundtableColors.ink)
        Text("Choose how many unused addresses to check in a row on both receive and change branches. A finite gap cannot prove that no later addresses were used.",
            style = RoundtableType.bodySub13, color = roundtableColors.ink(65))
        SegmentedRow {
            listOf(20, 1000, 10000).forEach { gap ->
                SegmentedOption(when(gap) { 1000 -> "1,000"; 10000 -> "10,000"; else -> "20" }, gap == selected,
                    { selected = gap }, enabled = !running, testTag = "frost_scan_gap_$gap")
            }
        }
        when (state.phase) {
            RoundtableRecoveryScanPhase.IDLE -> Unit
            RoundtableRecoveryScanPhase.RUNNING -> Text("Checking wallet activity · gap ${state.stopGap}", style = RoundtableType.bodySub13, color = roundtableColors.ink)
            RoundtableRecoveryScanPhase.COMPLETE -> Text("Scan completed · gap ${state.stopGap}", style = RoundtableType.bodySub13, color = roundtableColors.good)
            RoundtableRecoveryScanPhase.FAILED -> Text("The scan did not complete. Your restored keys are retained; try again.", style = RoundtableType.bodySub13, color = roundtableColors.dead)
        }
        SecondaryPill(if (running) "Scanning…" else "Scan wallet activity", { onAction(RoundtableAction.ScanRecoveryWallet(selected)) },
            enabled = !running, testTag = "frost_scan_start")
    }
}
