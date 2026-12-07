/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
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
import org.roundtable.RoundtableWalletPage
import org.roundtable.RoundtableWalletUiState
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.components.ScreenHeader
import org.roundtable.ui.components.TitledHeader
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * A single scrollable form replaces home. The pinned Back control stays usable with the IME.
 *
 * The trailing space is the design's: the phone screen ends 34 dp under the note (HTML 1141,
 * `margin:12px 0 34px` in a column padded `58px 24px 0`), and the wide one 72 dp under it
 * (HTML 2887, `padding:52px 0 72px`). The note itself carries no bottom padding, so this is the
 * whole distance in both frames.
 */
@Composable
fun SendScreen(
    snapshot: RoundtableSnapshot.Wallet,
    walletUiState: RoundtableWalletUiState,
    onAction: (RoundtableAction) -> Unit,
    listState: LazyListState,
    gutter: Dp,
    listHeader: LazyListScope.() -> Unit,
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    Box(Modifier.fillMaxSize().imePadding().navigationBarsPadding().testTag("wallet_send_page")) {
        LazyColumn(
            modifier = Modifier.fillMaxSize().testTag("wallet_content"),
            state = listState,
            contentPadding = PaddingValues(
                start = gutter,
                end = gutter,
                bottom = if (wide) 72.dp else 34.dp,
            ),
        ) {
            listHeader()
            item(key = "wallet_send_form") {
                SendPanel(snapshot, onAction, walletUiState)
            }
        }
    }
}

/** Chrome, deliberately outside wallet_content so it never scrolls away or traps Back. */
@Composable
fun WalletPageHeader(
    page: RoundtableWalletPage,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (LocalRoundtableLayout.current == RoundtableLayout.WIDE) {
        BackLink(
            label = "‹ Wallet",
            onClick = onBack,
            modifier = modifier,
            testTag = "wallet_page_back",
            contentDescription = "Back to wallet",
        )
    } else if (page == RoundtableWalletPage.RECEIVE) {
        TitledHeader(
            title = "Receive", onBack = onBack, modifier = modifier,
            backTestTag = "wallet_page_back", backContentDescription = "Back to wallet",
        )
    } else {
        ScreenHeader(
            onBack = onBack, modifier = modifier,
            backTestTag = "wallet_page_back", backContentDescription = "Back to wallet",
        )
    }
}
