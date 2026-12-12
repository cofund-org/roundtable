/*
 * Adapted from Padawan Wallet concepts under the Apache License 2.0.
 * See THIRD_PARTY_LICENSES.md for source attribution.
 */
package org.roundtable.ui

import androidx.compose.foundation.background
import androidx.compose.material3.Text
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.StatusDot
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.foundation.layout.Row
import org.roundtable.ui.screens.WorkspaceSidebar
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

import org.roundtable.RoundtableAction
import org.roundtable.RoundtableCreateForm
import org.roundtable.RoundtableHostCapabilities
import org.roundtable.RoundtableInvitationQrUiState
import org.roundtable.RoundtableInvitationScannerUiState
import org.roundtable.RoundtableInvitationSource
import org.roundtable.RoundtableRecoveryKit
import org.roundtable.RoundtableRestoreDraft
import org.roundtable.RoundtableSettingsSeed
import org.roundtable.WalletTab
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletUiState
import org.roundtable.RoundtableWalletPage
import org.roundtable.RoundtableWorkspaceUiState
import org.roundtable.tableScoped
import org.roundtable.topBarRuntimeNotice
import org.roundtable.ui.screens.LocalRoundtableWorkspace
import org.roundtable.ui.screens.LocalWorkspaceAction
import org.roundtable.ui.components.NoticeRow
import org.roundtable.ui.components.NoticeTone
import org.roundtable.ui.components.ScreenHeader
import org.roundtable.ui.mark.rememberMarkFrame
import org.roundtable.ui.screens.CreateScreen
import org.roundtable.ui.screens.FounderInvitationQrModal
import org.roundtable.ui.screens.InvitationScannerScreen
import org.roundtable.ui.screens.JoinScreen
import org.roundtable.ui.screens.RecoveryKitScreen
import org.roundtable.ui.screens.RestoreScreen
import org.roundtable.ui.screens.SettingsSeedSheet
import org.roundtable.ui.screens.WelcomeScreen
import org.roundtable.ui.screens.WideFormingStage
import org.roundtable.ui.screens.canceledScreen
import org.roundtable.ui.screens.formationFailedScreen
import org.roundtable.ui.screens.formingScreen
import org.roundtable.ui.screens.formingSeats
import org.roundtable.ui.screens.FormationSetupScreen
import org.roundtable.ui.screens.invitationScreen
import org.roundtable.ui.screens.joiningScreen
import org.roundtable.ui.screens.unavailableScreen
import org.roundtable.ui.screens.wallet.WalletScreen
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.LocalPageHasWalletHeader
import org.roundtable.ui.shell.sidebarHeaderBusy
import org.roundtable.ui.shell.ProvideRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.shell.StageGutter
import org.roundtable.ui.theme.LocalRoundtableColors
import org.roundtable.ui.theme.RoundtableDarkColors
import org.roundtable.ui.theme.rememberThemePreference
import org.roundtable.ui.theme.roundtableColors

/** The design's content column: 24 dp gutters on a phone, centred at 720 dp on wider screens. */
private val ContentGutter = 24.dp
private val ContentMaxWidth = 720.dp

/** Design mobile frames pad `58px 24px 30px`; the status bar inset replaces the first 44 px. */
private val ListTopPadding = 14.dp
private val ListBottomPadding = 30.dp

/** Runtime notices are reserved for catastrophic failures; routine work stays in page state. */

/**
 * Routes every [RoundtableSnapshot] to its screen.
 *
 * - [RoundtableSnapshot.Welcome], or [showWelcome] over a later snapshot (resume mode), renders
 *   [WelcomeScreen] on its own layout.
 * - [RoundtableSnapshot.Wallet] renders [WalletScreen], which owns the tab bar (or, on the wide
 *   layout, the sidebar + top bar shell) and the single `wallet_content` list; this router only
 *   supplies the message / runtime-notice rows at its top.
 * - Everything else renders inside one `wallet_content` [LazyColumn] owned here: item 0 is the
 *   `command_error` row (only when [message] is set), then the runtime notice, then the screen.
 *
 * One adaptive tree for both frames: the root resolves [LocalRoundtableLayout] from its own width
 * ([ProvideRoundtableLayout]; wide from 900 dp), the wallet renders the shell, and every other
 * screen reads the layout inside its items to pick its wide variant — full-bleed, no shell.
 */
@Composable
fun RoundtableApp(
    snapshot: RoundtableSnapshot,
    bitcoinNetwork: String,
    message: String?,
    onAction: (RoundtableAction) -> Unit,
    showWelcome: Boolean = false,
    showCreate: Boolean = false,
    showJoin: Boolean = false,
    showRestore: Boolean = false,
    onBack: () -> Unit = {},
    walletRelaySavePending: Boolean = false,
    createForm: RoundtableCreateForm = RoundtableCreateForm(),
    invitationNames: Map<String, String> = emptyMap(),
    walletUiState: RoundtableWalletUiState = RoundtableWalletUiState(),
    workspaceUiState: RoundtableWorkspaceUiState = RoundtableWorkspaceUiState(),

    hostCapabilities: RoundtableHostCapabilities = RoundtableHostCapabilities(),
    invitationSource: RoundtableInvitationSource = RoundtableInvitationSource.UNKNOWN,
    invitationScannerUiState: RoundtableInvitationScannerUiState? = null,
    invitationQrUiState: RoundtableInvitationQrUiState? = null,
    invitationScannerPreview: @Composable BoxScope.() -> Unit = {},
    invitationQrFrame: @Composable BoxScope.() -> Unit = {},
    restoreDraft: RoundtableRestoreDraft? = null,
    recoveryKit: RoundtableRecoveryKit? = null,
    settingsSeed: RoundtableSettingsSeed? = null,
    developerLogUiState: org.roundtable.RoundtableDeveloperLogUiState = org.roundtable.RoundtableDeveloperLogUiState(),
    wideWalletHeader: (@Composable (String, Boolean, Boolean) -> Unit)? = null,
) {
    val shownNetwork = org.roundtable.roundtableShownNetwork(bitcoinNetwork, snapshot, workspaceUiState, createForm, showCreate,
        hostCapabilities.canCreatePostQuantum)
    val stateHolder = rememberSaveableStateHolder()
    val addAnchor = remember { androidx.compose.runtime.mutableStateOf<androidx.compose.ui.geometry.Rect?>(null) }
    if (developerLogUiState.visible) {
        val selectedSetup = if (workspaceUiState.supportsMultipleTables)
            workspaceUiState.tables.firstOrNull { it.id == workspaceUiState.selectedTableId }?.snapshot
        else snapshot
        ProvideRoundtableLayout {
            org.roundtable.ui.screens.DeveloperLogScreen(developerLogUiState, bitcoinNetwork, onAction,
                setupSnapshot = selectedSetup, setupTableId = workspaceUiState.selectedTableId)
        }
        return
    }
    val restoreVisible = restoreDraft != null || showRestore
    val kitVisible = recoveryKit != null && snapshot !is RoundtableSnapshot.Opening
    val tableId = workspaceUiState.selectedTableId
    val alignedTable = workspaceUiState.tables.firstOrNull { it.id == tableId }?.snapshot == snapshot
    val decisionVisible = workspaceUiState.hasInvitationDecision(snapshot)
    val membersVisible = snapshot is RoundtableSnapshot.Wallet && snapshot.selectedTab == WalletTab.TABLE &&
        !workspaceUiState.showTables && !showWelcome && !showCreate && !showJoin && !restoreVisible && !kitVisible && !decisionVisible
    LaunchedEffect(settingsSeed != null, membersVisible) {
        if (settingsSeed != null && !membersVisible) onAction(RoundtableAction.CloseSettingsSeed)
    }
    val scannerVisible = hostCapabilities.canScanInvitationQr && invitationScannerUiState != null &&
        showJoin && !decisionVisible && !restoreVisible && !kitVisible
    val qrTableId = workspaceUiState.selectedTableId
    val qrTableAligned = qrTableId == null || workspaceUiState.tables.firstOrNull { it.id == qrTableId }?.snapshot == snapshot
    val formingRouteVisible = !workspaceUiState.showTables && !showWelcome && !showCreate && !showJoin &&
        !restoreVisible && !kitVisible && !scannerVisible && !decisionVisible
    val fileShareSeat = remember(qrTableId, formingRouteVisible) { androidx.compose.runtime.mutableStateOf<Int?>(null) }
    val formation = snapshot as? RoundtableSnapshot.CreatorFormation
    val shareState = invitationQrUiState ?: fileShareSeat.value?.let { seat ->
        RoundtableInvitationQrUiState(seat, org.roundtable.RoundtableInvitationQrPhase.UNAVAILABLE)
    }
    val qrSeat = formation?.let { forming ->
        shareState?.let { state ->
            formingSeats(forming).firstOrNull { it.seat.seatNumber == state.seatNumber && it.shareable }
        }
    }
    val qrVisible = qrSeat != null && qrTableAligned && formingRouteVisible &&
        (invitationQrUiState == null || hostCapabilities.canDisplayInvitationQr)
    org.roundtable.ui.components.BrowserViewLayer(
        "invite-file", qrVisible && invitationQrUiState == null, reopen = false,
    ) { if (!it) fileShareSeat.value = null }
    val qrAction: (RoundtableAction) -> Unit = remember(onAction, qrTableId, qrTableAligned) {
        { action ->
            if (qrTableId != null && qrTableAligned && action.tableScoped()) {
                onAction(RoundtableAction.ForTable(qrTableId, action))
            } else {
                onAction(action)
            }
        }
    }
    LaunchedEffect(invitationScannerUiState, scannerVisible) {
        if (invitationScannerUiState != null && !scannerVisible) onAction(RoundtableAction.CloseInvitationScanner)
    }
    LaunchedEffect(invitationQrUiState, qrVisible) {
        if (invitationQrUiState != null && !qrVisible) onAction(RoundtableAction.CloseInvitationQr)
        if (!qrVisible) fileShareSeat.value = null
    }
    if (hostCapabilities.tallyResearchPreview && !scannerVisible) {
        val colors = roundtableColors
        ScreenGround(colors.isDark, colors.previewGround, mobileBackground = colors.bg)
    }
    ProvideNetworkColors(shownNetwork) { ProvideRoundtableLayout {
        val pageHeader = wideWalletHeader?.takeIf {
            LocalRoundtableLayout.current == RoundtableLayout.WIDE && snapshot is RoundtableSnapshot.Wallet &&
                !showWelcome && !showCreate && !showJoin && !restoreVisible &&
                !kitVisible
        }
        CompositionLocalProvider(LocalPageHasWalletHeader provides (pageHeader != null),
            org.roundtable.ui.screens.LocalAddTableAnchor provides addAnchor, LocalRoundtableWorkspace provides workspaceUiState, LocalWorkspaceAction provides onAction,
            org.roundtable.ui.screens.LocalDeveloperLogAvailable provides hostCapabilities.canInspectDeveloperLog) {
            Column(Modifier.fillMaxSize().then(
                if (hostCapabilities.tallyResearchPreview) Modifier.windowInsetsPadding(WindowInsets.statusBars) else Modifier
            )) {
            if (pageHeader != null) {
                pageHeader(shownNetwork, hostCapabilities.tallyResearchPreview, sidebarHeaderBusy(snapshot))
            } else if (hostCapabilities.tallyResearchPreview) {
                if (scannerVisible) {
                    // Above the scanner the warning stands on the scanner's black, in the dark
                    // theme's colours: the window and the page around the app are black while the
                    // scanner is shown (its ScreenGround), where the light theme's ink would not read.
                    CompositionLocalProvider(LocalRoundtableColors provides RoundtableDarkColors) {
                        Box(Modifier.fillMaxWidth().background(Color.Black)) { ResearchPreviewBanner() }
                    }
                } else {
                    ResearchPreviewBanner()
                }
            }
            Box(Modifier.weight(1f).fillMaxWidth()) {
            val key = workspaceUiState.selectedTableId?.let { "table:$it" } ?: "single-table"
            val canShowForm = workspaceUiState.supportsMultipleTables || snapshot !is RoundtableSnapshot.Unavailable
            val showRestoreScreen = restoreVisible && !decisionVisible && canShowForm
            val setupPage = when {
                scannerVisible || decisionVisible || kitVisible -> null
                showRestoreScreen -> SetupPage.Restore
                showCreate && canShowForm -> SetupPage.Create
                showJoin && canShowForm -> SetupPage.Join
                snapshot is RoundtableSnapshot.Opening || snapshot is RoundtableSnapshot.Unavailable ||
                    snapshot is RoundtableSnapshot.SetupPending -> null
                snapshot is RoundtableSnapshot.Welcome || showWelcome -> SetupPage.Welcome
                else -> null
            }
            val stateKey = when {
                scannerVisible -> "workspace:scanner"
                restoreVisible -> "workspace:restore"
                kitVisible -> "workspace:kit:${recoveryKit?.tableId}"
                showCreate -> "workspace:create"
                showJoin -> "workspace:join"
                else -> key
            }
            SetupPageTransition(setupPage) { page, active ->
                val pageKey = when (page) {
                    SetupPage.Create -> "workspace:create"
                    SetupPage.Join -> "workspace:join"
                    SetupPage.Restore -> "workspace:restore"
                    SetupPage.Welcome -> key
                    null -> stateKey
                }
                stateHolder.SaveableStateProvider(pageKey) {
                    val screenAction: (RoundtableAction) -> Unit = remember(onAction, tableId, alignedTable, showCreate, showJoin, restoreVisible, kitVisible, decisionVisible,
                        formingRouteVisible, qrTableAligned, formation, fileShareSeat, hostCapabilities.canDisplayInvitationQr) {
                        { action ->
                            if (action is RoundtableAction.ShareInvitation && !hostCapabilities.canDisplayInvitationQr) {
                                if (formingRouteVisible && qrTableAligned &&
                                    formation?.let { formingSeats(it).any { row -> row.shareable && row.seat.seatNumber == action.seatNumber } } == true
                                ) fileShareSeat.value = action.seatNumber
                            } else if (tableId != null && !showCreate && !showJoin && !restoreVisible && !kitVisible && !decisionVisible && action.tableScoped()) {
                                // Parallel StateFlow emissions may temporarily pair a preceding
                                // snapshot with the next selection. Never stamp it with that ID.
                                if (alignedTable) onAction(RoundtableAction.ForTable(tableId, action))
                            } else onAction(action)
                        }
                    }
                    val pageAction = if (active) screenAction else { _: RoundtableAction -> }
                    RoundtableScreens(
                        setupPage = page,
                        decisionScreen = decisionVisible,
                        snapshot = snapshot,
                        bitcoinNetwork = shownNetwork,
                        message = message,
                        onAction = pageAction,
                        resumeWelcome = showWelcome,
                        onBack = if (workspaceUiState.supportsMultipleTables) { { pageAction(RoundtableAction.BackToWelcome) } } else onBack,
                        walletRelaySavePending = walletRelaySavePending,
                        createForm = createForm,
                        invitationNames = invitationNames,
                        walletUiState = walletUiState,
                        hostCapabilities = hostCapabilities,
                        invitationSource = invitationSource,
                        invitationScannerUiState = invitationScannerUiState.takeIf { scannerVisible },
                        invitationScannerPreview = invitationScannerPreview,
                        restoreDraft = restoreDraft,
                        recoveryKit = recoveryKit,
                    )
                }
            }
            if (membersVisible && settingsSeed != null) {
                SettingsSeedSheet(settingsSeed, onAction)
            }

            if (workspaceUiState.activeMenu != null && !developerLogUiState.visible)
                org.roundtable.ui.screens.TableManagementMenu(workspaceUiState, onAction)

            if (qrVisible) {
                val state = requireNotNull(shareState)
                val seat = requireNotNull(qrSeat).seat
                FounderInvitationQrModal(
                    state = state,
                    tableLabel = formation?.tableName.orEmpty(),
                    participantLabel = if (formation?.progress != null) {
                        org.roundtable.ui.screens.formationInvitationLabel(
                            seat, formation.memberSeats.firstOrNull { it.seatNumber == state.seatNumber },
                        )
                    } else seat.member?.label ?: "Participant ${state.seatNumber}",
                    onClose = {
                        fileShareSeat.value = null
                        if (invitationQrUiState != null) qrAction(RoundtableAction.CloseInvitationQr)
                    },
                    onDownload = { qrAction(RoundtableAction.ShareInvitation(state.seatNumber)) },
                    frame = invitationQrFrame,
                )
            }
            }
            }
        }
    } }
}

@Composable
private fun ResearchPreviewBanner() {
    // The app's own banner: in the theme's colours on every table, like the page ground around it.
    val colors = org.roundtable.ui.theme.LocalThemeColors.current ?: roundtableColors
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val bannerSize = if (maxWidth < 700.dp) 11.sp else 12.sp
        Row(
            Modifier.fillMaxWidth().testTag("tally-research-preview")
                .background(colors.previewGround).hairline(colors.accent(30), top = false, bottom = true)
                .heightIn(min = 33.dp).padding(horizontal = 16.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(11.dp),
        ) {
            StatusDot(color = colors.accent, size = 7)
            Text("Research preview. Do not store real funds.", style = RoundtableType.monoStatus12.copy(fontSize = bannerSize, lineHeight = 18.sp),
                color = colors.ink)
        }
    }
}

@Composable
private fun RoundtableScreens(
    setupPage: SetupPage?,
    decisionScreen: Boolean,
    snapshot: RoundtableSnapshot,
    bitcoinNetwork: String,
    message: String?,
    onAction: (RoundtableAction) -> Unit,
    resumeWelcome: Boolean,
    onBack: () -> Unit,
    walletRelaySavePending: Boolean,
    createForm: RoundtableCreateForm,
    invitationNames: Map<String, String>,
    walletUiState: RoundtableWalletUiState,
    hostCapabilities: RoundtableHostCapabilities,
    invitationSource: RoundtableInvitationSource,
    invitationScannerUiState: RoundtableInvitationScannerUiState?,
    invitationScannerPreview: @Composable BoxScope.() -> Unit,
    restoreDraft: RoundtableRestoreDraft?,
    recoveryKit: RoundtableRecoveryKit?,
) {
    val themePreference = rememberThemePreference()
    val welcomeSnapshot = snapshot as? RoundtableSnapshot.Welcome
    val runtimeNotice = topBarRuntimeNotice(snapshot.runtimeNotice)?.takeIf { notice ->
        snapshot !is RoundtableSnapshot.Unavailable && snapshot !is RoundtableSnapshot.SetupPending &&
            (snapshot as? RoundtableSnapshot.Wallet)?.requiresReopen != true && !decisionScreen &&
            notice.isNotBlank()
    }

    when {
        invitationScannerUiState != null ->
            InvitationScannerScreen(
                state = invitationScannerUiState,
                onCancel = { onAction(RoundtableAction.CloseInvitationScanner) },
                preview = invitationScannerPreview,
            )

        setupPage == SetupPage.Restore ->
            RestoreScreen(
                draft = restoreDraft ?: RoundtableRestoreDraft(),
                onAction = onAction,
                network = bitcoinNetwork,
                message = message,
            )

        recoveryKit != null && !decisionScreen && snapshot !is RoundtableSnapshot.Opening ->
            RecoveryKitScreen(kit = recoveryKit, onAction = onAction, message = message, network = bitcoinNetwork)

        setupPage == SetupPage.Create ->
            CreateScreen(
                onAction = onAction,
                markFrame = rememberMarkFrame(),
                enabled = !walletRelaySavePending,
                form = createForm,
                capabilities = hostCapabilities,
                message = message,
            )

        setupPage == SetupPage.Join ->
            JoinScreen(
                onAction = onAction,
                message = message,
                capabilities = hostCapabilities,
            )

        snapshot is RoundtableSnapshot.Opening ->
            org.roundtable.ui.screens.OpeningScreen(
                waiting = snapshot.waiting,
                tableName = snapshot.tableName,
                recoveryStatusUnreadable = snapshot.recoveryStatusUnreadable,
                onRetry = { onAction(RoundtableAction.RetryOpenTable) },
                onBack = if (LocalRoundtableWorkspace.current.supportsMultipleTables) {
                    { onAction(RoundtableAction.ShowTables) }
                } else null,
            )

        setupPage == SetupPage.Welcome ->
            WelcomeScreen(
                snapshot = welcomeSnapshot,
                resumeMode = resumeWelcome && welcomeSnapshot == null,
                network = bitcoinNetwork,
                message = message,
                walletRelaySavePending = walletRelaySavePending,
                onAction = onAction,
                resumeWallet = snapshot is RoundtableSnapshot.Wallet,
                canEditWalletRelays = hostCapabilities.canEditWalletRelays,
            )

        snapshot is RoundtableSnapshot.Wallet -> CompositionLocalProvider(
            org.roundtable.ui.screens.wallet.LocalTableMembers provides
                org.roundtable.ui.screens.wallet.TableMembers(snapshot.memberSeats, snapshot.mySeatNumber, snapshot.sendWaitingSeats)) {
            WalletScreen(
                snapshot = snapshot,
                network = bitcoinNetwork,
                onAction = onAction,
                themePreference = themePreference,
                walletUiState = walletUiState,
                listHeader = {
                    val sendError = walletUiState.sendError.takeIf {
                        walletUiState.walletId == snapshot.identity.walletId && walletUiState.page == RoundtableWalletPage.SEND
                    }
                    noticeRows(sendError ?: message, runtimeNotice)
                },
            )
            // Beside the wallet screen and not inside it: see the dialog for why.
            org.roundtable.ui.screens.wallet.LeaveUnsentPaymentDialog(snapshot, walletUiState, onAction)
        }

        else -> {
            val workspace = LocalRoundtableWorkspace.current
            Row(Modifier.fillMaxSize()) {
                if (workspace.supportsMultipleTables && (workspace.selectedTableId != null || snapshot is RoundtableSnapshot.InvitationReview) &&
                    LocalRoundtableLayout.current == RoundtableLayout.WIDE) {
                    if (snapshot is RoundtableSnapshot.InvitationReview) {
                        val workspaceAction = LocalWorkspaceAction.current
                        // A reviewed invitation is not a joined table. Keep navigation available,
                        // without highlighting the previously selected wallet as this invitation.
                        val invitationNavigation: (RoundtableAction) -> Unit = { if (!snapshot.saving) workspaceAction(it) }
                        CompositionLocalProvider(LocalRoundtableWorkspace provides workspace.copy(selectedTableId = null),
                            LocalWorkspaceAction provides invitationNavigation) {
                            WorkspaceSidebar(bitcoinNetwork, invitationNavigation)
                        }
                    } else WorkspaceSidebar(bitcoinNetwork, LocalWorkspaceAction.current)
                }
                Box(Modifier.weight(1f)) {
                    ListScreen(snapshot, bitcoinNetwork, message, runtimeNotice, onAction, onBack, invitationNames,
                        hostCapabilities, invitationSource)
                }
            }
        }
    }
}

/**
 * The single-list screens: Unavailable, Forming, Joining, Formation failed, Invitation review and
 * Canceled. The screens render their own header (chevron + net label) as their first item.
 *
 * On the phone layout the list is the 720 dp column with 24 dp gutters. On the wide layout it is
 * full-bleed (no width clamp, no gutters): each screen's wide branch lays out its own two-column
 * stage inside its items, and only the notices item keeps the page gutter ([StageGutter]). The
 * notices stay item 0 either way.
 */
@Composable
private fun ListScreen(
    snapshot: RoundtableSnapshot,
    network: String,
    message: String?,
    runtimeNotice: String?,
    onAction: (RoundtableAction) -> Unit,
    onBack: () -> Unit,
    invitationNames: Map<String, String>,
    hostCapabilities: RoundtableHostCapabilities,
    invitationSource: RoundtableInvitationSource,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val multiTable = LocalRoundtableWorkspace.current.supportsMultipleTables
    val listState = rememberLazyListState()
    // The formation screens' chevron dispatches BackToWelcome; the caller's onBack keeps owning it,
    // exactly as the previous header did.
    val formationActions: (RoundtableAction) -> Unit = remember(onAction, onBack) {
        { action -> if (action is RoundtableAction.BackToWelcome) onBack() else onAction(action) }
    }
    val contentKey = when (snapshot) {
        is RoundtableSnapshot.SetupPending -> "pending:${snapshot.context.localId}"
        is RoundtableSnapshot.InvitationReview -> "review:${snapshot.facts.reviewId}"
        is RoundtableSnapshot.Canceled -> "canceled:${snapshot.cancellation.contextFingerprint}"
        is RoundtableSnapshot.CreatorFormation -> if (snapshot.progress != null || snapshot.walletType == org.roundtable.RoundtableWalletType.FROST)
            "formation:${snapshot.tableName}:${org.roundtable.ui.screens.formationSetupPresentation(snapshot.walletType, snapshot.progress).step}:${snapshot.progress?.canApprove}" else null
        is RoundtableSnapshot.Joining -> if (snapshot.progress != null || snapshot.walletType == org.roundtable.RoundtableWalletType.FROST)
            "formation:${snapshot.tableName}:${org.roundtable.ui.screens.formationSetupPresentation(snapshot.walletType, snapshot.progress).step}:${snapshot.progress?.canApprove}" else null
        else -> null
    }
    LaunchedEffect(contentKey) {
        if (contentKey != null) listState.scrollToItem(0)
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = colors.bg,
        contentColor = colors.ink,
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentAlignment = Alignment.TopCenter,
        ) {
            // The wide FORMING screen is the one pinned stage in the design (`inset:0;
            // overflow:hidden`, only its left column scrolls), so it is not an item of a list: as
            // one it could be scrolled by the list's own bottom padding and notices spacer, which
            // moved the "pinned" mark off the frame centre. The notices keep their place above it
            // and their nodes; with no notice the stage gets the viewport exactly.
            if (wide && snapshot is RoundtableSnapshot.CreatorFormation && snapshot.progress == null && snapshot.walletType != org.roundtable.RoundtableWalletType.FROST) {
                // `wallet_content` goes on the stage's own scrolling left column, never on this
                // wrapper: the tag names the one scroll container the tests drive, and a
                // `performScrollToNode` against a plain Column throws instead of scrolling.
                Column(Modifier.fillMaxSize()) {
                    NoticeBlock(
                        message = message,
                        runtimeNotice = runtimeNotice,
                        horizontalPadding = StageGutter,
                        topPadding = 0.dp,
                    )
                    WideFormingStage(
                        snapshot = snapshot,
                        onAction = formationActions,
                        modifier = Modifier.weight(1f),
                        contentTestTag = "wallet_content",
                        capabilities = hostCapabilities,
                    )
                }
                return@Box
            }
            LazyColumn(
                modifier = if (wide) {
                    Modifier
                        .fillMaxSize()
                        .testTag("wallet_content")
                } else {
                    Modifier
                        .fillMaxWidth()
                        .widthIn(max = ContentMaxWidth)
                        .testTag("wallet_content")
                },
                state = listState,
                contentPadding = if (wide) {
                    PaddingValues(bottom = ListBottomPadding)
                } else {
                    PaddingValues(start = ContentGutter, end = ContentGutter, bottom = ListBottomPadding)
                },
            ) {
                noticeRows(message, runtimeNotice, horizontalPadding = if (wide) StageGutter else 0.dp)
                when (snapshot) {
                    is RoundtableSnapshot.SetupPending -> item(key = "joining_body") {
                        FormationSetupScreen(snapshot, network, formationActions)
                    }
                    is RoundtableSnapshot.Unavailable -> {
                        // The wide frame has no net-label header row: the screen is a centred column.
                        if (!wide) item(key = "unavailable_header") {
                            ScreenHeader(
                                onBack = if (multiTable) { { onAction(RoundtableAction.ShowTables) } } else null,
                                backTestTag = "unavailable_back_to_tables",
                                backContentDescription = "Back to tables",
                                netLabel = network,
                            )
                        }
                        unavailableScreen(snapshot, onAction)
                    }
                    is RoundtableSnapshot.CreatorFormation -> formingScreen(snapshot, network, formationActions, hostCapabilities)
                    is RoundtableSnapshot.Joining -> joiningScreen(snapshot, network, formationActions)
                    is RoundtableSnapshot.FormationFailed -> formationFailedScreen(snapshot, formationActions)
                    is RoundtableSnapshot.InvitationReview -> invitationScreen(snapshot, network, onAction,
                        invitationNames[snapshot.facts.draftKey] ?: snapshot.facts.initialMemberName.orEmpty(),
                        invitationSource)
                    is RoundtableSnapshot.Canceled -> canceledScreen(snapshot, onAction)
                    // Routed to their own screens by RoundtableApp.
                    is RoundtableSnapshot.Welcome, is RoundtableSnapshot.Wallet, is RoundtableSnapshot.Opening -> Unit
                }
            }
        }
    }
}

/**
 * The rows every list starts with: the `command_error` notice (exactly one node, only while a
 * message is set; the tag node merges the message text) and the filtered runtime notice.
 * [horizontalPadding] is the item's own gutter for a list that has none (the wide full-bleed
 * list); lists with content padding pass 0.
 */
private fun LazyListScope.noticeRows(message: String?, runtimeNotice: String?, horizontalPadding: Dp = 0.dp) {
    // One always-present item: a keyed LazyColumn anchors on its first visible key, so rows
    // inserted above it would land outside the viewport (and out of composition). Growing the
    // first item in place keeps a notice that appears later visible.
    item(key = "notices") {
        NoticeBlock(
            message = message,
            runtimeNotice = runtimeNotice,
            horizontalPadding = horizontalPadding,
            // Never zero-height: a zero-size first item is not "visible", so the list would anchor
            // on the next item and a notice appearing later would open above the viewport.
            topPadding = ListTopPadding,
        )
    }
}

/** The notice rows themselves, so the pinned wide forming stage can render them outside a list. */
@Composable
private fun NoticeBlock(
    message: String?,
    runtimeNotice: String?,
    horizontalPadding: Dp,
    topPadding: Dp,
) {
    Column(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = horizontalPadding),
    ) {
        if (topPadding > 0.dp) Spacer(Modifier.height(topPadding))
        if (message != null) {
            NoticeRow(
                text = message,
                tone = noticeTone(message).toNoticeTone(),
                modifier = Modifier.semantics(mergeDescendants = true) {},
                testTag = "command_error",
            )
        }
        if (runtimeNotice != null) {
            NoticeRow(
                text = runtimeNotice,
                tone = noticeTone(runtimeNotice).toNoticeTone(),
                testTag = "runtime_notice",
            )
        }
    }
}

enum class StatusTone {
    SUCCESS,
    PROGRESS,
    ATTENTION,
    ERROR,
}

fun noticeTone(message: String): StatusTone = when {
    message.contains("network is unavailable", ignoreCase = true) -> StatusTone.ATTENTION
    message.contains("could not", ignoreCase = true) ||
        message.contains("unavailable", ignoreCase = true) ||
        message.contains("refused this table", ignoreCase = true) -> StatusTone.ERROR
    message.contains("paused", ignoreCase = true) ||
        message.contains("retry", ignoreCase = true) ||
        message.contains("required", ignoreCase = true) -> StatusTone.ATTENTION
    message == "Native RoundTable runtime ready" ||
        message.contains("complete", ignoreCase = true) ||
        message.contains("recorded", ignoreCase = true) -> StatusTone.SUCCESS
    else -> StatusTone.PROGRESS
}

/** The kit's notice tone for a [StatusTone]. */
fun StatusTone.toNoticeTone(): NoticeTone = when (this) {
    StatusTone.SUCCESS -> NoticeTone.SUCCESS
    StatusTone.PROGRESS -> NoticeTone.PROGRESS
    StatusTone.ATTENTION -> NoticeTone.ATTENTION
    StatusTone.ERROR -> NoticeTone.ERROR
}

