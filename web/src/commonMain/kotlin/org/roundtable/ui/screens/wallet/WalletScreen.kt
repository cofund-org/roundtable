/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import androidx.compose.runtime.rememberUpdatedState
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.components.LocalBrowserViewLayers
import org.roundtable.ui.components.BrowserListPosition
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableParticipantRole
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletUiState
import org.roundtable.RoundtableWalletPage
import org.roundtable.WalletTab
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.RoundtableTableMenu
import org.roundtable.ui.screens.LocalWorkspaceAction
import org.roundtable.ui.components.WalletHeader
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.shell.Sidebar
import org.roundtable.ui.shell.LocalPageHasWalletHeader
import org.roundtable.ui.shell.TopBar
import org.roundtable.ui.theme.ThemePreference
import org.roundtable.ui.theme.postQuantumAccent
import org.roundtable.ui.theme.roundtableColors

/** The design's content column: 24 dp gutters on a phone, centred at 720 dp on wider screens. */
private val WalletGutter = 24.dp
private val WalletContentMaxWidth = 720.dp

/** The wide frame's columns (DESKTOP_SYNTHESIS §1.3): wallet 720, members 620, payments full width at 48 dp. */
private val WideWalletColumn = 720.dp
private val WideMembersColumn = 620.dp
private val WideWalletGutter = 48.dp
private val WideWalletBottomPadding = 72.dp

/**
 * The first list item (the router's notice rows) always opens with a 14 dp spacer; the wide
 * frame's top padding (48 / 44 / 48) is reached by padding the list by the remainder.
 */
private val NoticesTopSpacer = 14.dp

/** Legacy fixture fallback; current snapshots supply the authenticated table name. */
fun walletTableTitle(threshold: Int, participantCount: Int): String =
    "$threshold-of-$participantCount table"

/** `2-of-3`, the design's `quorumShort`. */
fun walletQuorumShort(threshold: Int, participantCount: Int): String =
    "$threshold-of-$participantCount"

/**
 * Legacy role label. Current headers pair the authenticated table name with its spending quorum.
 */
fun walletRoleLabel(role: RoundtableParticipantRole): String = when (role) {
    RoundtableParticipantRole.FOUNDER -> "founder"
    RoundtableParticipantRole.INVITEE -> "member"
}

/**
 * The wide list's horizontal padding for [tab] in a main column [maxWidth] wide: the wallet and
 * members tabs centre their 720 / 620 dp columns (never closer than 48 dp to the edges, so a
 * narrow window shrinks the column instead of clipping it); payments runs full width at 48 dp.
 */
fun wideWalletGutter(maxWidth: Dp, tab: WalletTab): Dp {
    val column = when (tab) {
        WalletTab.WALLET -> WideWalletColumn
        WalletTab.TABLE -> WideMembersColumn
        WalletTab.MOTIONS -> return WideWalletGutter
    }
    val centred = (maxWidth - column) / 2
    return if (centred > WideWalletGutter) centred else WideWalletGutter
}

/** The wide list's top padding for [tab] (design 48 / 44 / 48), minus the notices item's spacer. */
fun wideWalletTopPadding(tab: WalletTab): Dp = when (tab) {
    WalletTab.WALLET, WalletTab.TABLE -> 48.dp - NoticesTopSpacer
    WalletTab.MOTIONS -> 44.dp - NoticesTopSpacer
}

val LocalWalletBalanceUnit = staticCompositionLocalOf { mutableStateOf(false) }

/** One shared wallet router: child pages replace the tab content without replacing its state. */
@Composable
fun WalletScreen(
    snapshot: RoundtableSnapshot.Wallet,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    themePreference: MutableState<ThemePreference>,
    listHeader: LazyListScope.() -> Unit,
    walletUiState: RoundtableWalletUiState,
) {
    val walletId = snapshot.identity.walletId
    // Above the adaptive branches: resizing never replaces a draft or scroll position.
    val homeState = rememberSaveable(walletId, saver = LazyListState.Saver) { LazyListState() }
    val tabsState = rememberSaveable(walletId, saver = LazyListState.Saver) { LazyListState() }
    val browseState = rememberSaveable(walletId, saver = LazyListState.Saver) { LazyListState() }
    val sendState = rememberSaveable(walletId, saver = LazyListState.Saver) { LazyListState() }
    val receiveState = rememberSaveable(walletId, saver = LazyListState.Saver) { LazyListState() }
    val activityState = rememberSaveable(walletId, walletUiState.activityId, saver = LazyListState.Saver) { LazyListState() }
    val layout = LocalRoundtableLayout.current
    val reviewId = walletUiState.reviewId
    // Keep open proposals in their wallet list at both viewport sizes.
    val page = when {
        snapshot.selectedTab == WalletTab.TABLE -> RoundtableWalletPage.NONE
        walletUiState.walletId != walletId -> RoundtableWalletPage.NONE
        walletUiState.page != RoundtableWalletPage.REVIEW -> walletUiState.page
        snapshot.hasObservedPayment(reviewId) -> RoundtableWalletPage.ACTIVITY
        else -> RoundtableWalletPage.NONE
    }
    val listState = when (page) {
        RoundtableWalletPage.SEND -> sendState
        RoundtableWalletPage.RECEIVE -> receiveState
        RoundtableWalletPage.ACTIVITY -> activityState
        RoundtableWalletPage.REVIEW, RoundtableWalletPage.NONE -> if (snapshot.selectedTab == WalletTab.TABLE) tabsState else if (walletUiState.browseProposals) browseState else homeState
    }
    val expanded = reviewId.takeIf { page == RoundtableWalletPage.NONE && walletUiState.walletId == walletId && walletUiState.page == RoundtableWalletPage.REVIEW }
    var beforeExpansion by remember(listState) { mutableStateOf<Pair<Int, Int>?>(null) }
    LaunchedEffect(listState, expanded) {
        if (expanded != null) {
            if (beforeExpansion == null) beforeExpansion = listState.firstVisibleItemIndex to listState.firstVisibleItemScrollOffset
        } else {
            beforeExpansion?.let { (index, offset) -> listState.scrollToItem(index, offset) }
            beforeExpansion = null
        }
    }
    LaunchedEffect(walletId, page, walletUiState.browseProposals) {
        if (page == RoundtableWalletPage.NONE && walletUiState.browseProposals) {
            snapshotFlow { browseState.layoutInfo.visibleItemsInfo.firstOrNull { (it.key as? String)?.startsWith("proposal:") == true }?.key as? String }
                .distinctUntilChanged().collect { key -> key?.removePrefix("proposal:")?.let { onAction(RoundtableAction.ProposalBrowserAnchor(walletId, it)) } }
        }
    }
    var previousPage by rememberSaveable(walletId) { mutableStateOf(RoundtableWalletPage.NONE) }
    LaunchedEffect(walletId, page) {
        // A resumed table restores its own child scroll; only a new page visit starts at top.
        if (page != RoundtableWalletPage.NONE && previousPage != page) listState.scrollToItem(0)
        previousPage = page
    }
    val history = LocalBrowserViewLayers.current
    val entry = history?.walletEntry
    val browseRows = rememberUpdatedState(walletUiState.proposalRows)
    LaunchedEffect(history, entry, listState) {
        if (history == null || entry == null) return@LaunchedEffect
        val saved = history.readScroll(entry)
        if (saved != null) {
            val count = snapshotFlow { listState.layoutInfo.totalItemsCount }.first { it > 0 }
            var index = saved.index
            if (saved.anchor != null) {
                val row = browseRows.value.indexOfFirst { history.anchorToken(walletId, it.id) == saved.anchor }
                if (row >= 0) index = saved.firstRow + row
            }
            listState.scrollToItem(index.coerceIn(0, count - 1), saved.offset)
        }
        snapshotFlow {
            if (listState.isScrollInProgress || listState.layoutInfo.visibleItemsInfo.isEmpty()) null else
                Triple(listState.firstVisibleItemIndex, listState.firstVisibleItemScrollOffset,
                    listState.layoutInfo.visibleItemsInfo.firstOrNull { it.index == listState.firstVisibleItemIndex }?.key as? String)
        }.collect { position ->
            if (position != null) {
                val (index, offset, key) = position
                val row = if (key?.startsWith("proposal:") == true) browseRows.value.indexOfFirst { "proposal:${it.id}" == key } else -1
                val anchor = if (row >= 0 && key != null) history.anchorToken(walletId, key.removePrefix("proposal:")) else null
                history.writeScroll(entry, BrowserListPosition(index, offset, anchor, if (row >= 0) (index - row).coerceAtLeast(0) else 0))
            }
        }
    }
    val workspaceAction = LocalWorkspaceAction.current
    val balanceUnit = rememberSaveable(walletId) { mutableStateOf(false) }
    CompositionLocalProvider(LocalWalletBalanceUnit provides balanceUnit) {
    when (layout) {
        RoundtableLayout.PHONE -> PhoneWalletScreen(snapshot, network, onAction, themePreference, listHeader, listState, page, walletUiState, { workspaceAction(RoundtableAction.OpenTableMenu(RoundtableTableMenu.Switch)) })
        RoundtableLayout.WIDE -> WideWalletScreen(snapshot, network, onAction, themePreference, listHeader, listState, page, walletUiState)
    }
    }
}

/** Phone navigation stays in the header so the full scroll viewport belongs to the wallet. */
@Composable
private fun PhoneWalletScreen(
    snapshot: RoundtableSnapshot.Wallet,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    themePreference: MutableState<ThemePreference>,
    listHeader: LazyListScope.() -> Unit,
    listState: LazyListState,
    page: RoundtableWalletPage,
    walletUiState: RoundtableWalletUiState,
    onSwitchTable: () -> Unit,
) {
    val colors = roundtableColors
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = colors.bg,
        contentColor = colors.ink,
        topBar = {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(colors.bg)
                    .statusBarsPadding(),
                contentAlignment = Alignment.TopCenter,
            ) {
                Column(Modifier.widthIn(max = WalletContentMaxWidth).fillMaxWidth()) {
                    if (page != RoundtableWalletPage.NONE) {
                        WalletPageHeader(
                            page = page,
                            onBack = { onAction(RoundtableAction.BackToWallet(snapshot.identity.walletId)) },
                            modifier = Modifier.widthIn(max = WalletContentMaxWidth)
                                .padding(horizontal = WalletGutter, vertical = 12.dp),
                        )
                    } else if (snapshot.selectedTab == WalletTab.TABLE) {
                        Row(Modifier.fillMaxWidth().padding(horizontal = WalletGutter, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                            BackLink("‹ Wallet", { onAction(RoundtableAction.SelectTab(WalletTab.WALLET)) },
                                testTag = "navigation_wallet")
                            Text(snapshot.tableName, modifier = Modifier.weight(1f, fill = false),
                                style = org.roundtable.ui.theme.RoundtableType.rowName15, color = colors.ink(55),
                                maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                        }
                    } else {
                        WalletHeader(
                            title = snapshot.tableName,
                            // The chosen spending quorum remains visible beside the table name.
                            quorum = "${snapshot.threshold} of ${snapshot.participantCount}",
                            onMembers = { onAction(RoundtableAction.SelectTab(WalletTab.TABLE)) },
                            netLabel = network,
                            // A Post-quantum table names its network in its identity color.
                            netColor = if (snapshot.walletType == org.roundtable.RoundtableWalletType.POST_QUANTUM)
                                colors.postQuantumAccent else null,
                            onSwitchTable = onSwitchTable,
                            modifier = Modifier
                                .widthIn(max = WalletContentMaxWidth)
                                .padding(horizontal = WalletGutter, vertical = 12.dp),
                        )
                    }
                    WalletBackendBanner(
                        snapshot = snapshot, onAction = onAction,
                        modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
                    )
                }
            }
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding),
            contentAlignment = Alignment.TopCenter,
        ) {
            // Constrain before filling: a portrait tablet keeps the same centered mobile column.
            Box(Modifier.widthIn(max = WalletContentMaxWidth).fillMaxSize()) {
            if (page != RoundtableWalletPage.NONE) {
                WalletPageBody(snapshot, network, onAction, walletUiState, page, listState, WalletGutter, listHeader)
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .widthIn(max = WalletContentMaxWidth)
                        .testTag("wallet_content"),
                    state = listState,
                    contentPadding = PaddingValues(start = WalletGutter, end = WalletGutter, bottom = 40.dp),
                ) {
                    walletItems(snapshot, network, onAction, themePreference, listHeader, walletUiState)
                }
            }
            }
        }
    }
}

/**
 * The wide rendering: the shell (sidebar | pinned top bar over the list). System-bar insets are
 * applied on the frame (zero on desktop, real on a tablet).
 */
@Composable
private fun WideWalletScreen(
    snapshot: RoundtableSnapshot.Wallet,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    themePreference: MutableState<ThemePreference>,
    listHeader: LazyListScope.() -> Unit,
    listState: LazyListState,
    page: RoundtableWalletPage,
    walletUiState: RoundtableWalletUiState,
) {
    val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
    val showsProposalRail = page == RoundtableWalletPage.NONE &&
        snapshot.selectedTab != WalletTab.TABLE && !walletUiState.browseProposals
    val inlineHeading = LocalPageHasWalletHeader.current && showsProposalRail && snapshot.selectedTab == WalletTab.WALLET
    val colors = roundtableColors
    Row(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .statusBarsPadding()
            .navigationBarsPadding(),
    ) {
        Sidebar(snapshot = snapshot, network = network, onAction = onAction)
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxHeight(),
        ) {
            if (!inlineHeading) {
                TopBar(
                    snapshot = snapshot,
                    onAction = onAction,
                    openReviewId = walletUiState.reviewId.takeIf { walletUiState.walletId == snapshot.identity.walletId },
                    showLocalAttention = !showsProposalRail,
                )
            }
            WalletBackendBanner(
                snapshot = snapshot, onAction = onAction,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp),
            )
            BoxWithConstraints(
                modifier = Modifier.weight(1f).fillMaxWidth(),
            ) {
                if (page != RoundtableWalletPage.NONE) {
                    val gutter = if (page == RoundtableWalletPage.ACTIVITY) {
                        maxOf(48.dp, (maxWidth - 944.dp * fontScale) / 2)
                    } else {
                        maxOf(48.dp, (maxWidth - 560.dp) / 2)
                    }
                    Column(Modifier.fillMaxSize()) {
                        WalletPageHeader(
                            page = page,
                            onBack = { onAction(RoundtableAction.BackToWallet(snapshot.identity.walletId)) },
                            modifier = Modifier.padding(start = gutter, end = gutter,
                                top = if (page == RoundtableWalletPage.ACTIVITY) 38.dp else 30.dp),
                        )
                        WalletPageBody(snapshot, network, onAction, walletUiState, page, listState, gutter, listHeader)
                    }
                } else {
                    val gutter = wideWalletGutter(maxWidth, snapshot.selectedTab)
                    LazyColumn(
                        modifier = Modifier.fillMaxSize().testTag("wallet_content"),
                        state = listState,
                        contentPadding = PaddingValues(
                            start = gutter, end = gutter,
                            top = wideWalletTopPadding(snapshot.selectedTab),
                            bottom = WideWalletBottomPadding,
                        ),
                    ) {
                        walletItems(snapshot, network, onAction, themePreference, listHeader, walletUiState, inlineHeading)
                    }
                }
            }
        }
    }
}

/** The scroll body; persistent connection status lives in the wallet shell above it. */
private fun LazyListScope.walletItems(
    snapshot: RoundtableSnapshot.Wallet,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    themePreference: MutableState<ThemePreference>,
    listHeader: LazyListScope.() -> Unit,
    walletUiState: RoundtableWalletUiState,
    inlineHeading: Boolean = false,
) {
    listHeader()
    when (snapshot.selectedTab) {
        WalletTab.WALLET, WalletTab.MOTIONS -> walletHome(snapshot, network, onAction, walletUiState, inlineHeading)
        WalletTab.TABLE -> membersTab(snapshot, network, onAction, themePreference, walletUiState.recoveryScan)
    }
}

@Composable
private fun WalletPageBody(
    snapshot: RoundtableSnapshot.Wallet,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    walletUiState: RoundtableWalletUiState,
    page: RoundtableWalletPage,
    listState: LazyListState,
    gutter: Dp,
    listHeader: LazyListScope.() -> Unit,
) {
    when (page) {
        RoundtableWalletPage.SEND -> SendScreen(snapshot, walletUiState, onAction, listState, gutter, listHeader)
        RoundtableWalletPage.RECEIVE -> ReceiveScreen(snapshot, listState, gutter, listHeader, network)
        RoundtableWalletPage.ACTIVITY -> ActivityScreen(
            snapshot, network, if (walletUiState.page == RoundtableWalletPage.REVIEW) walletUiState.reviewId else walletUiState.activityId,
            onAction, listState, gutter, listHeader,
            walletUiState.openingActivity,
        )
        RoundtableWalletPage.REVIEW, RoundtableWalletPage.NONE -> Unit
    }
}
