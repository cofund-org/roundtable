/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.format.receiveAddressAnnotated
import org.roundtable.ui.platform.copyPlainText
import org.roundtable.ui.qr.QrTile
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

private const val COPIED_LABEL_MILLIS = 1_600L

/** The wide frame's copy button is `height:52px;padding:0 32px`: the kit's 20 dp row padding plus this. */
private val WideCopyPillExtraPadding = 12.dp

/** The QR and the clipboard use the same unformatted address. */
@Composable
fun ReceivePanel(address: String, modifier: Modifier = Modifier) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    var copyTick by remember(address) { mutableIntStateOf(0) }
    var copied by remember(address) { mutableStateOf(false) }
    LaunchedEffect(address, copyTick) {
        if (copyTick > 0) {
            copied = true
            delay(COPIED_LABEL_MILLIS)
            copied = false
        }
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        QrTile(data = address, size = if (wide) 282.dp else 236.dp)
        Spacer(Modifier.height(17.dp))
        Text(
            text = receiveAddressAnnotated(address, colors.ink),
            style = if (wide) RoundtableType.monoAddress17 else RoundtableType.monoAddress14.copy(fontWeight = FontWeight.W500),
            color = colors.ink,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .widthIn(max = if (wide) 420.dp else 280.dp)
                .testTag("wallet_receive_address"),
        )
        Spacer(Modifier.height(if (wide) 16.dp else 18.dp))
        PrimaryPill(
            label = if (copied) "Copied" else "Copy address",
            testTag = "wallet_receive_copy",
            height = if (wide) 52 else 56,
            modifier = if (wide) Modifier.pillContentWidth(WideCopyPillExtraPadding) else Modifier,
            onClick = {
                // "Copied" is said only once it is true.
                scope.launch { if (clipboard.copyPlainText("Receive address", address)) copyTick += 1 }
            },
        )
    }
}
