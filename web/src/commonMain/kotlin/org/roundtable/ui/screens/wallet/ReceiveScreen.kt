/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableSnapshot
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** Centered when it fits; the same list scrolls on small windows or with enlarged text. */
@Composable
fun ReceiveScreen(
    snapshot: RoundtableSnapshot.Wallet,
    onAction: (RoundtableAction) -> Unit,
    listState: LazyListState,
    gutter: Dp,
    listHeader: LazyListScope.() -> Unit,
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    Box(Modifier.fillMaxSize().navigationBarsPadding().testTag("wallet_receive_page")) {
        LazyColumn(
            modifier = Modifier.fillMaxSize().testTag("wallet_content"),
            state = listState,
            contentPadding = PaddingValues(start = gutter, end = gutter, bottom = 34.dp),
            verticalArrangement = Arrangement.Center,
        ) {
            listHeader()
            item(key = "wallet_receive_details") {
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                    if (wide) {
                        Text("Receive", style = RoundtableType.displayTitle(RoundtableType.title26),
                            color = roundtableColors.ink)
                        Spacer(Modifier.height(18.dp))
                    }
                    ReceivePanel(
                        onAction = onAction,
                        address = snapshot.receiveAddress,
                        threshold = snapshot.threshold,
                        participantCount = snapshot.participantCount,
                    )
                }
            }
        }
    }
}
