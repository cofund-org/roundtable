package org.roundtable.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.FactRow
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** Public local observations for the developer view; reading this never drives setup. */
internal data class FormationDiagnosticSnapshot(val tableName: String, val progress: RoundtableFormationProgress)

internal fun RoundtableSnapshot.formationDiagnosticSnapshot(): FormationDiagnosticSnapshot? = when (this) {
    is RoundtableSnapshot.CreatorFormation -> progress?.let { FormationDiagnosticSnapshot(tableName, it) }
    is RoundtableSnapshot.Joining -> progress?.let { FormationDiagnosticSnapshot(tableName, it) }
    is RoundtableSnapshot.FormationFailed -> FormationDiagnosticSnapshot(tableName, progress)
    is RoundtableSnapshot.Wallet -> formationProgress?.let { FormationDiagnosticSnapshot(tableName, it) }
    else -> null
}

@Composable
internal fun FormationSetupDetails(p: RoundtableFormationProgress?, tagPrefix: String) {
    val colors = roundtableColors
    val f = p?.frost
    Column(Modifier.fillMaxWidth().testTag("${tagPrefix}_setup_details")) {
        Text("These checks run automatically. You don’t need to compare codes to continue. Counts describe messages verified on this device, not which members are online.",
            style = RoundtableType.footnote12, color = colors.ink(65))
        Spacer(Modifier.height(12.dp))
        f?.keyContributions?.let { FactRow("Key contributions", "$it of ${p.participantCount}") }
        f?.keyConfirmations?.let { FactRow("Key confirmations", "$it of ${p.participantCount}") }
        p?.approvals?.let { FactRow("Wallet approvals", "$it of ${p.participantCount}") }
        f?.recoveryAcknowledgments?.let { FactRow("Recovery confirmations", "$it of ${p.participantCount}") }
        Text(when {
            p == null -> "Checking the saved delivery state."
            p.localPublicationPending -> "This device has setup messages waiting to send."
            else -> "No setup messages are queued on this device. This is not a receipt from other members."
        },
            style = RoundtableType.footnote12, color = colors.ink(65), modifier = Modifier.padding(vertical = 12.dp))
        @Composable fun code(label: String, value: String, tag: String) {
            Text(label, style = RoundtableType.rowName14, color = colors.ink)
            SelectionContainer { Text(value, style = RoundtableType.monoValue13, color = colors.ink(65),
                modifier = Modifier.fillMaxWidth().padding(top = 6.dp, bottom = 16.dp).testTag(tag)) }
        }
        f?.setupFingerprint?.let { code("Members and signing rule", it, "frost_setup_fingerprint") }
        f?.parametersFingerprint?.let { code("Key-generation parameters", it, "frost_parameters_fingerprint") }
        p?.candidateId?.let { code("Wallet setup identifier", it, "formation_setup_code") }
        Text("Setup codes identify this agreement, not a payment address.",
            style = RoundtableType.footnote12, color = colors.ink(65))
    }
}
