/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableRelayInput
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.RelayTextArea
import org.roundtable.ui.components.Sheet
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hairlineColor
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** The editor's input cap, the same bound `parseWalletRelays` enforces. */
private const val RELAY_INPUT_MAX_LENGTH = 4 * 512 + 16

@Composable
internal fun WalletRelayInfoSheet(relayUrls: List<String>, onClose: () -> Unit) {
    val colors = roundtableColors
    Sheet(onDismiss = onClose, testTag = "wallet_relays_sheet") {
        Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp)) {
            Text("Relays", style = RoundtableType.rowName15, color = colors.ink,
                modifier = Modifier.semantics { heading() })
            Spacer(Modifier.height(12.dp))
            Text("These relays carry proposals and signatures after the table forms.",
                style = RoundtableType.bodySub13, color = colors.ink(55))
            for (url in relayUrls) {
                Spacer(Modifier.height(12.dp))
                Text(url, style = RoundtableType.bodySub13, color = colors.ink)
            }
            Spacer(Modifier.height(22.dp))
            PrimaryPill(label = "Close", onClick = onClose, testTag = "wallet_relays_close", height = 56)
        }
    }
}

/**
 * The wallet-relay editor as a [Sheet] over Welcome (the design's file-picker sheet shape: a
 * `Cancel · title` header over a hairline, then the rows). Same nodes as the dialog it replaces:
 * `wallet_relays_input` (EditableText = [relayUrls] joined by newlines; disabled while busy),
 * `wallet_relays_error`, `wallet_relays_save` and `wallet_relays_cancel` (both disabled while
 * busy).
 *
 * Save parses locally; a parse failure only sets the error. An unchanged list closes without a
 * command. Otherwise exactly one [onSave] fires and the sheet stays busy until the snapshot's list
 * equals the request ([onSaved]) or [saveError] arrives (the error is shown, Save re-enables).
 * The ViewModel owns in-flight command state across rotation; `requested` only tracks which
 * committed snapshot may close this presentation, so it is a plain `remember`.
 */
@Composable
fun RelayEditorSheet(
    relayUrls: List<String>,
    saving: Boolean,
    saveError: String?,
    onCancel: () -> Unit,
    onSaved: () -> Unit,
    onSave: (List<String>) -> Unit,
) {
    val colors = roundtableColors
    var input by rememberSaveable { mutableStateOf(relayUrls.joinToString("\n")) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }
    var requested by remember { mutableStateOf<List<String>?>(null) }
    val busy = saving || requested != null
    LaunchedEffect(relayUrls, saving, saveError, requested) {
        if (requested == relayUrls && !saving) {
            onSaved()
        } else if (requested != null && !saving && saveError != null) {
            error = saveError
            requested = null
        }
    }

    Sheet(onDismiss = { if (!busy) onCancel() }, testTag = "wallet_relays_sheet") {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                // HTML 443: the sheet header's rule sits 14 under its row.
                .hairline(hairlineColor(), top = false, bottom = true)
                .padding(bottom = 14.dp)
                .heightIn(min = 44.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                Box(
                    modifier = Modifier
                        .rtClickable(
                            onClick = onCancel,
                            enabled = !busy,
                            testTag = "wallet_relays_cancel",
                            contentDescription = "Close the relay editor without saving",
                        )
                        .heightIn(min = 44.dp)
                        .padding(horizontal = 4.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = "Cancel",
                        style = RoundtableType.textPill15.copy(fontWeight = FontWeight.W400),
                        color = if (busy) colors.ink(32) else colors.accent,
                    )
                }
            }
            Text(
                text = "Relays",
                style = RoundtableType.rowName15.copy(lineHeight = RoundtableType.rowName15.fontSize),
                color = colors.ink,
                textAlign = TextAlign.Center,
                modifier = Modifier.semantics { heading() },
            )
            Box(Modifier.weight(1f))
        }

        Column(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp),
        ) {
            Spacer(Modifier.height(16.dp))
            Text(
                text = "These relays carry this wallet's proposals and signatures after formation. " +
                    "Invitations give every participant the same relay list.",
                style = RoundtableType.bodySub13,
                color = colors.ink(55),
            )
            Spacer(Modifier.height(22.dp))
            Kicker(text = "One relay URL per line")
            Spacer(Modifier.height(12.dp))
            RelayTextArea(
                value = input,
                onValueChange = { value ->
                    if (value.length <= RELAY_INPUT_MAX_LENGTH) {
                        input = value
                        error = null
                    }
                },
                placeholder = "wss://relay.example.net/",
                enabled = !busy,
                testTag = "wallet_relays_input",
            )
            val shownError = error
            if (shownError != null) {
                Spacer(Modifier.height(10.dp))
                Text(
                    text = shownError,
                    style = RoundtableType.footnote12,
                    color = colors.dead,
                    modifier = Modifier.testTag("wallet_relays_error"),
                )
            }
            Spacer(Modifier.height(12.dp))
            Text(
                text = "Formation uses the app's fixed relay pool. The relays you choose here are fixed once you create the table.",
                style = RoundtableType.footnote12,
                color = colors.ink(32),
            )
            Spacer(Modifier.height(22.dp))
            PrimaryPill(
                label = if (busy) "Saving…" else "Save",
                onClick = {
                    val parsed = try {
                        RoundtableRelayInput.parseWalletRelays(input)
                    } catch (failure: IllegalArgumentException) {
                        error = failure.message
                        null
                    }
                    if (parsed == relayUrls) {
                        onSaved()
                    } else if (parsed != null) {
                        requested = parsed
                        onSave(parsed)
                    }
                },
                enabled = !busy,
                testTag = "wallet_relays_save",
                height = 56,
            )
        }
    }
}
