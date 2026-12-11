/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.material3.Text
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.style.TextAlign
import kotlinx.coroutines.launch
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtablePostQuantum
import org.roundtable.RoundtableSnapshot
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.format.SHRINCSNET_FAUCET_URL
import org.roundtable.ui.platform.copyPlainText
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** Keep the receive tools together below the header, with room to scroll at larger text sizes. */
@Composable
fun ReceiveScreen(
    snapshot: RoundtableSnapshot.Wallet,
    listState: LazyListState,
    gutter: Dp,
    listHeader: LazyListScope.() -> Unit,
    network: String = "",
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    Box(Modifier.fillMaxSize().navigationBarsPadding().testTag("wallet_receive_page")) {
        LazyColumn(
            modifier = Modifier.fillMaxSize().testTag("wallet_content"),
            state = listState,
            contentPadding = PaddingValues(
                start = gutter, end = gutter, top = if (wide) 22.dp else 24.dp, bottom = 34.dp,
            ),
        ) {
            listHeader()
            item(key = "wallet_receive_details") {
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                    if (wide) {
                        Text("Receive", style = RoundtableType.displayTitle(RoundtableType.title30),
                            color = roundtableColors.ink)
                        Spacer(Modifier.height(18.dp))
                    }
                    ReceivePanel(address = snapshot.receiveAddress)
                    snapshot.postQuantum?.let { facts ->
                        PostQuantumReceiveNotes(snapshot, facts, network)
                    }
                }
            }
        }
    }
}

/**
 * A Post-quantum table shows one receive address (design §6.8). When a member's new key moved it,
 * a note names whose key changed; the old address is still watched. On Shrincsnet, "Get test coins"
 * copies the address and opens the faucet page, whose link carries no address (design §4, §6.3).
 */
@Composable
private fun PostQuantumReceiveNotes(snapshot: RoundtableSnapshot.Wallet, facts: RoundtablePostQuantum, network: String) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val clipboard = LocalClipboard.current
    val uriHandler = LocalUriHandler.current
    val scope = rememberCoroutineScope()
    facts.receiveMovedBySeat?.let { seat ->
        val who = if (seat == snapshot.mySeatNumber) "your"
            else (snapshot.memberSeats.firstOrNull { it.seatNumber == seat }?.label ?: "Seat $seat") + "’s"
        Spacer(Modifier.height(if (wide) 18.dp else 16.dp))
        Text(
            "This address changed because $who key changed. Payments to the earlier address still arrive and can be spent.",
            style = RoundtableType.bodySub13, color = colors.ink(65), textAlign = TextAlign.Center,
            modifier = Modifier.widthIn(max = if (wide) 420.dp else 300.dp).testTag("wallet_receive_moved_note"),
        )
    }
    if (network.trim().lowercase() == "shrincsnet") {
        Spacer(Modifier.height(if (wide) 14.dp else 12.dp))
        Text(
            "Get test coins ↗", style = if (wide) RoundtableType.pill15 else RoundtableType.pill14, color = colors.accent,
            modifier = Modifier.rtClickable({
                scope.launch { clipboard.copyPlainText("Receive address", snapshot.receiveAddress) }
                uriHandler.openUri(SHRINCSNET_FAUCET_URL)
            }, testTag = "wallet_receive_faucet", contentDescription = "Copy the address and open the Shrincsnet faucet")
                .padding(vertical = 10.dp, horizontal = 12.dp),
        )
    }
}
