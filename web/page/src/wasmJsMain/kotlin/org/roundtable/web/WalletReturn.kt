@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.web

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import kotlin.js.Promise
import kotlinx.coroutines.await
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import org.roundtable.ui.components.BrowserViewLayers
import org.roundtable.ui.components.BrowserListPosition
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletPage
import org.roundtable.WalletTab
import org.roundtable.replacementAction
import org.roundtable.ui.screens.wallet.currentProposals
import org.roundtable.ui.screens.wallet.proposalAnchor

private fun hasReturnPanel(): Boolean = js("!!globalThis.roundtableWalletReturn")
private fun rememberCard(card: String?): Unit = js("globalThis.roundtableWalletReturn.remember(card)")
internal fun returningToProposal(): Boolean = js("document.getElementById('wallet-return')?.hidden === false")
private fun activePress(): Promise<JsAny?>? = js("globalThis.roundtableWalletReturn.activePress()")
private fun takeOpeningRetry(): Boolean = js("globalThis.roundtableWalletReturn.takeOpeningRetry()")
private fun finishReturn(): String? = js("globalThis.roundtableWalletReturn.finish()")
private fun visible(): Boolean = js("!document.hidden")
private fun fingerprint(network: String, table: String, wallet: String, motion: String): Promise<JsString?> =
    js("globalThis.roundtableWalletReturn.fingerprint(network, table, wallet, motion)")

/** Restore navigation only. The wallet, its proposal list, and all review authority come from the new host. */
@Composable
internal fun WalletReturn(state: PageState, network: String, onReturnFinished: () -> Unit, onAction: (RoundtableAction) -> Unit) {
    if (!hasReturnPanel()) return
    val failed = state.failure != null || state.openFailed || state.openElsewhere
    if (!state.opened && !failed) return
    if (!failed && (state.snapshot as? RoundtableSnapshot.Opening)?.waiting == true && !state.workspaceUiState.showTables) return
    val workspace = state.workspaceUiState
    val ui = state.walletUiState
    val table = workspace.selectedTableId
    val paused = !failed && !workspace.showTables && (state.snapshot as? RoundtableSnapshot.Opening)?.waiting == false
    val wallet = (state.snapshot as? RoundtableSnapshot.Wallet)?.takeIf {
        !failed && !workspace.showTables && !state.showWelcome && !state.showCreate && !state.showJoin &&
            state.restoreDraft == null && state.recoveryKit == null && state.settingsSeed == null && !state.developerLogUiState.visible &&
            !it.requiresReopen && it.selectedTab != WalletTab.TABLE && !ui.browseProposals &&
            (ui.walletId != it.identity.walletId || ui.page == RoundtableWalletPage.NONE) &&
            workspace.tables.firstOrNull { row -> row.id == table }?.snapshot == it
    }
    val walletId = wallet?.identity?.walletId
    val ids = wallet?.currentProposals()?.take(8)?.map { it.id }.orEmpty()
    val anchor = ids.getOrNull(proposalAnchor(ids, ui.proposalAnchorId, ui.proposalAnchorIndex))
    val settled = wallet?.proposalOverview?.backfillPending == false && !wallet.storagePending
    var requested by remember { mutableStateOf<String?>(null) }
    var returnPending by remember { mutableStateOf(returningToProposal()) }
    var opening by remember { mutableStateOf<String?>(null) }
    fun finishHandoff() {
        if (returnPending) {
            returnPending = false
            onReturnFinished()
        }
    }
    val selected = (state.snapshot as? RoundtableSnapshot.Wallet)?.selectedMotion
    if (returnPending && opening != null) {
        val needsEvidence = selected != null && selected.summary.id == opening && selected.review == null
        LaunchedEffect(ui.reviewId, ui.reviewLoading, needsEvidence, failed) {
            if (failed || (ui.reviewId == opening && (!ui.reviewLoading || needsEvidence))) finishHandoff()
        }
    }
    LaunchedEffect(network, table, walletId, ids, anchor, settled, paused) {
        if (walletId != null || paused) activePress()?.await<JsAny?>()
        if (paused && table != null && takeOpeningRetry()) {
            // Use the person's pending click for one retry of the selected local store.
            // Its next opening or wallet frame cancels this effect. A missing reply
            // still exposes the ordinary manual retry screen after one opening budget.
            onAction(RoundtableAction.ForTable(table, RoundtableAction.RetryOpenTable))
            delay(10_000L)
        }
        finishReturn()?.let { requested = it }
        rememberCard(null)
        if (walletId == null || table == null) {
            requested = null
            if (opening == null) finishHandoff()
            return@LaunchedEffect
        }
        suspend fun token(id: String) = fingerprint(network, table, walletId, id).await<JsString?>()?.toString()
        val anchorToken = anchor?.let { token(it) }
        rememberCard(anchorToken)
        val wanted = requested
        if (wanted == null) {
            if (opening == null) finishHandoff()
            return@LaunchedEffect
        }
        val match = if (anchorToken == wanted) anchor else ids.firstOrNull { it != anchor && token(it) == wanted }
        if (match != null || settled) requested = null
        if (match != null && visible()) {
            opening = match
            onAction(RoundtableAction.ForTable(table, RoundtableAction.OpenMotion(match)))
        } else finishHandoff()
    }
}

// Browser entries describe a read-only destination. Only the host can decide whether
// that destination still exists in the selected seat's current incarnation.
private fun observeViews(owner: String?, route: String, blocked: Boolean, dispatch: (String, String) -> Boolean): Unit =
    js("globalThis.roundtableWalletViews?.update(owner, route, blocked, dispatch)")
private fun historyAttempt(): Int = js("globalThis.roundtableWalletViews?.attempt ?? 0")
private fun expireAttempt(attempt: Int): Unit = js("{ globalThis.roundtableWalletViews?.expire(attempt); globalThis.roundtableHistoryPaint?.(); }")
private fun historyPaint(): Unit = js("globalThis.roundtableHistoryPaint?.()")
private fun entryFor(owner: String?, route: String): String? = js("globalThis.roundtableWalletViews?.entryFor(owner,route) ?? null")
private fun scrollText(entry: String): String? = js("globalThis.roundtableWalletViews?.readScroll(entry) ?? null")
private fun saveScroll(entry: String, value: String): Unit = js("globalThis.roundtableWalletViews?.saveScroll(entry,value)")

internal fun browserViewLayers(network: String) = BrowserViewLayers(
    readScroll = { entry ->
        scrollText(entry)?.split(':')?.takeIf { it.size == 4 }?.let {
            val index = it[0].toIntOrNull()
            val offset = it[1].toIntOrNull()
            val base = it[2].toIntOrNull()
            if (index == null || offset == null || base == null) null
            else BrowserListPosition(index, offset, it[3].ifEmpty { null }, base)
        }
    },
    writeScroll = { entry, p -> saveScroll(entry, "${p.index}:${p.offset}:${p.firstRow}:${p.anchor.orEmpty()}") },
    anchorToken = { wallet, id -> fingerprint(network, "list", wallet, id).await<JsString?>()?.toString() },
)
private fun unavailableView(): Unit = js("globalThis.roundtableWalletViews?.unavailable()")

private fun org.roundtable.RoundtableTableMenu.historyStep(): String = when (this) {
    org.roundtable.RoundtableTableMenu.Switch -> "switch"
    org.roundtable.RoundtableTableMenu.Add -> "add"
    org.roundtable.RoundtableTableMenu.MakeRoom -> "space"
    is org.roundtable.RoundtableTableMenu.Attention -> "attention:$tableId"
    is org.roundtable.RoundtableTableMenu.Unload -> "unload:$tableId:$revision"
}

private const val ROUTE_SETTLE_MS = 3_000L
private data class LayerReturn(val owner: String?, val step: String, val attempt: Int)
private data class PaymentView(val owner: String, val step: String, val attempt: Int)
private data class PaymentBookmark(val id: String, val step: String)

@Composable
internal fun WalletProposalHistory(state: PageState, network: String, onAction: (RoundtableAction) -> Unit) {
    if (!hasReturnPanel() || !state.opened || state.awaitingStartupDestination || state.openFailed ||
        state.openElsewhere || state.failure != null || state.snapshot is RoundtableSnapshot.Opening) return
    val workspace = state.workspaceUiState
    val table = workspace.selectedTableId
    val row = workspace.tables.firstOrNull { it.id == table }
    if (table != null && row == null) return
    val owner = row?.let { "${it.id}:${it.loadRevision}" }
    val wallet = row?.snapshot as? RoundtableSnapshot.Wallet
    val walletId = wallet?.identity?.walletId
    val ui = state.walletUiState
    val aligned = walletId != null && ui.walletId == walletId
    if (state.snapshot is RoundtableSnapshot.Wallet && (!aligned || row?.snapshot != state.snapshot)) return
    val layers = org.roundtable.ui.components.LocalBrowserViewLayers.current
    var pendingLayer by remember { mutableStateOf<LayerReturn?>(null) }
    val layerReturn = pendingLayer
    LaunchedEffect(layerReturn, owner, layers) {
        if (layerReturn == null) return@LaunchedEffect
        val (seat, step, attempt) = layerReturn
        if (layers != null && seat == owner && currentHistoryRequest(seat, step, attempt)) {
            // The host can publish Create before Compose has mounted its wallet-type picker.
            // Wait for that exact destination's handler before applying the browser traversal.
            val name = step.substringAfter(':')
            val bound = withTimeoutOrNull(ROUTE_SETTLE_MS) { layers.awaitBinding(name); true } == true
            if (currentHistoryRequest(seat, step, attempt) && (!bound || !layers.navigate(name, true))) {
                unavailableView()
                historyPaint()
            }
        }
        pendingLayer = null
    }
    val dispatch by rememberUpdatedState(onAction)
    fun forWallet(action: RoundtableAction): RoundtableAction? =
        table?.takeIf { aligned }?.let { RoundtableAction.ForTable(it, action) }

    val payment = when {
        !aligned -> null
        ui.page == RoundtableWalletPage.SEND && ui.replacementDraft?.recoveryParent != null -> ui.replacementDraft?.recoveryParent?.let { "edit" to it }
        ui.page == RoundtableWalletPage.ACTIVITY -> ui.activityId?.let { "activity" to it }
        ui.page == RoundtableWalletPage.REVIEW -> ui.reviewId?.let { (if (wallet?.hasObservedPayment(it) == true) "activity" else "review") to it }
        else -> null
    }
    val incarnation = if (payment?.first == "review")
        wallet?.selectedMotion?.takeIf { it.summary.id == payment.second }?.incarnation
            ?: ui.reviewPreview?.takeIf { it.id == payment.second }?.incarnation
            ?: wallet?.motions?.firstOrNull { it.id == payment.second }?.incarnation
        else null
    var bookmark by remember(owner, payment, incarnation) { mutableStateOf<PaymentBookmark?>(null) }
    var wanted by remember { mutableStateOf<PaymentView?>(null) }
    LaunchedEffect(network, owner, walletId, payment, incarnation) {
        if (payment != null && table != null && walletId != null) {
            val token = fingerprint(network, table, walletId, payment.second).await<JsString?>()?.toString()
            bookmark = token?.let { PaymentBookmark(payment.second, "${payment.first}:$it" + (incarnation?.let { n -> ":$n" } ?: "")) }
        }
    }
    val request = wanted
    val known = if (request != null && aligned && wallet != null)
        (wallet.motions.map { it.id } + wallet.proposalOverview?.attention.orEmpty().map { it.id } +
            ui.proposalRows.map { it.id } + wallet.recentTransactions.map { it.transactionId } + listOfNotNull(ui.reviewId)).distinct()
        else emptyList()
    val settled = wallet?.proposalOverview?.backfillPending == false && !wallet.storagePending && !ui.loadingProposals
    LaunchedEffect(request, owner, known, settled, wallet?.selectedMotion?.summary?.id) {
        if (request == null) return@LaunchedEffect
        if (request.owner != owner || table == null || walletId == null) { wanted = null; return@LaunchedEffect }
        val parts = request.step.split(':')
        val kind = parts[0]
        val token = parts.getOrNull(1) ?: return@LaunchedEffect
        val expectedIncarnation = parts.getOrNull(2)?.toLongOrNull()
        val id = known.firstOrNull { fingerprint(network, table, walletId, it).await<JsString?>()?.toString() == token }
        if (id != null) {
            if (!currentHistoryRequest(owner, request.step, request.attempt)) { wanted = null; return@LaunchedEffect }
            val summary = (listOfNotNull(wallet?.selectedMotion?.summary) + wallet?.motions.orEmpty() + wallet?.proposalOverview?.attention.orEmpty() + ui.proposalRows)
                .firstOrNull { it.id == id }
            if (expectedIncarnation != null && wallet?.hasObservedPayment(id) != true && summary?.incarnation != expectedIncarnation) {
                unavailableView(); wanted = null; return@LaunchedEffect
            }
            val action = when {
                wallet?.hasObservedPayment(id) == true || kind == "activity" -> RoundtableAction.OpenActivity(walletId, id)
                kind == "edit" -> {
                    // Re-read the original; the history entry carries no signing or replacement authority.
                    val detail = wallet?.selectedMotion
                    if (detail?.summary?.id != id) {
                        dispatch(RoundtableAction.ForTable(table, RoundtableAction.OpenMotion(id)))
                        return@LaunchedEffect
                    }
                    detail.replacementAction(wallet) ?: run { unavailableView(); wanted = null; return@LaunchedEffect }
                }
                else -> RoundtableAction.OpenMotion(id)
            }
            dispatch(RoundtableAction.ForTable(table, action))
            wanted = null
        } else if (currentHistoryRequest(owner, request.step, request.attempt)) {
            // Allow the first complete history publication to supersede the opening placeholder.
            // Changes of owner, request or IDs cancel this continuation.
            delay(if (settled) 1_000L else 10_000L)
            if (currentHistoryRequest(owner, request.step, request.attempt)) unavailableView()
            wanted = null
        }
    }
    if (payment != null && bookmark == null) return
    val log = state.developerLogUiState

    val steps = buildList {
        if (aligned) {
            if (ui.browseProposals && bookmark?.step?.startsWith("activity:") != true) { add("browse"); if (ui.browseDismissedProposals) add("hidden") }
            when (ui.page) {
                RoundtableWalletPage.SEND -> {
                    bookmark?.step?.takeIf { it.startsWith("edit:") }?.let { add("review:" + it.substringAfter(':')) }
                    add(bookmark?.step ?: "send")
                }
                RoundtableWalletPage.RECEIVE -> add("receive")
                else -> bookmark?.step?.let(::add)
            }
        }
        if (wallet?.selectedTab == WalletTab.TABLE) add("members")
        val form = when { state.showCreate -> "start"; state.showJoin -> "join"; state.restoreDraft != null -> "file"; else -> null }
        if (form != null) { addAll(workspace.entryOrigin.map { it.historyStep() }); add(form) }
        if (state.snapshot is RoundtableSnapshot.InvitationReview) add("invitation")
        if (state.invitationScannerUiState != null) add("scanner")
        if (state.invitationQrUiState != null) add("invite-qr")
        if (state.restoreDraft?.savedTable != null) add("matched-file")
        if (state.settingsSeed != null) add("seed")
        if (log.visible) { add("log"); log.inspectedKey?.let { add("log-detail:$it") } }
        addAll(workspace.menus.ifEmpty { listOfNotNull(workspace.activeMenu) }.map { it.historyStep() })
        layers?.steps?.forEach { add("layer:$it") }
    }
    val route = steps.joinToString("/")
    val blocked = ui.leaveRequest != null || workspace.unloading || state.createForm.saving ||
        state.restoreDraft?.saving == true || state.recoveryKit?.saving == true
    // A refused host action need not produce a new screen. Wait for its acknowledgement
    // and give any asynchronous route lookup a chance to publish before falling back.
    LaunchedEffect(state.historyAck, owner, route, blocked, request, layerReturn, ui.reviewLoading, ui.loadingProposals) {
        val attempt = historyAttempt()
        if (attempt != 0 && !blocked && request == null && layerReturn == null && !ui.reviewLoading && !ui.loadingProposals) {
            delay(ROUTE_SETTLE_MS)
            if (visible()) expireAttempt(attempt)
        }
    }
    androidx.compose.runtime.SideEffect {
        observeViews(owner, route, blocked) { direction, step ->
            if (direction == "cancelguard") {
                val leave = ui.leaveRequest ?: return@observeViews false
                val keep = forWallet(RoundtableAction.ResolveLeavePayment(leave.requestId, false)) ?: return@observeViews false
                dispatch(keep); return@observeViews true
            }
            val opening = direction == "open"
            if (workspace.unloading || state.restoreDraft?.saving == true || state.createForm.saving) return@observeViews false
            if (direction == "select") {
                val target = workspace.tables.firstOrNull { it.occupied && "${it.id}:${it.loadRevision}" == step } ?: return@observeViews false
                dispatch(RoundtableAction.SelectTable(target.id)); return@observeViews true
            }
            if (step.startsWith("layer:")) {
                if (layers == null) return@observeViews false
                if (!opening) return@observeViews layers.navigate(step.substringAfter(':'), false)
                pendingLayer = LayerReturn(owner, step, historyAttempt())
                return@observeViews true
            }
            if (opening && (step.startsWith("review:") || step.startsWith("activity:") || step.startsWith("edit:"))) {
                if (!aligned || owner == null) return@observeViews false
                wanted = PaymentView(owner, step, historyAttempt()); return@observeViews true
            }
            val action = when {
                step == "members" -> forWallet(RoundtableAction.SelectTab(if (opening) WalletTab.TABLE else WalletTab.WALLET))
                step == "send" || step == "receive" || step.startsWith("activity:") || step.startsWith("edit:") -> walletId?.let {
                    forWallet(if (opening) RoundtableAction.OpenWalletPage(it, if (step == "send") RoundtableWalletPage.SEND else RoundtableWalletPage.RECEIVE)
                        else RoundtableAction.BackToWallet(it))
                }
                step.startsWith("review:") -> forWallet(RoundtableAction.CloseMotion)
                step == "browse" -> forWallet(if (opening) RoundtableAction.BrowseProposals else RoundtableAction.CloseProposalBrowser)
                step == "hidden" -> forWallet(if (opening) RoundtableAction.ShowDismissedProposals else RoundtableAction.ShowCurrentProposals)
                step == "log" -> RoundtableAction.DeveloperLog(if (opening) org.roundtable.RoundtableDeveloperLogCommand.Open else org.roundtable.RoundtableDeveloperLogCommand.Close)
                step.startsWith("log-detail:") -> {
                    val key = step.substringAfter(':')
                    if (opening && log.entries.none { it.key == key }) null
                    else RoundtableAction.DeveloperLog(org.roundtable.RoundtableDeveloperLogCommand.Inspect(key.takeIf { opening }))
                }
                step == "seed" -> if (opening) null else forWallet(RoundtableAction.CloseSettingsSeed)
                step == "invite-qr" -> if (opening) null else RoundtableAction.CloseInvitationQr
                step == "scanner" -> if (opening) null else RoundtableAction.CloseInvitationScanner
                step == "invitation" -> if (opening) null else (state.snapshot as? RoundtableSnapshot.InvitationReview)?.let { RoundtableAction.CloseInvitation(it.facts.reviewId) }
                step == "matched-file" -> if (opening) null else state.restoreDraft?.savedTable?.let { RoundtableAction.ClearMatchedRestoreFile(it.tableId, it.revision) }
                !opening && step in listOf("start","join","file") -> RoundtableAction.BackToWelcome
                !opening -> RoundtableAction.CloseTableMenu
                step == "start" -> RoundtableAction.StartTable
                step == "join" -> RoundtableAction.JoinTable
                step == "file" -> RoundtableAction.OpenRestore
                step.startsWith("attention:") -> workspace.tables.firstOrNull { it.id == step.substringAfter(':') }?.let {
                    RoundtableAction.OpenTableMenu(org.roundtable.RoundtableTableMenu.Attention(it.id))
                }
                step.startsWith("unload:") -> workspace.tables.firstOrNull { "unload:${it.id}:${it.loadRevision}" == step }?.let {
                    RoundtableAction.OpenTableMenu(org.roundtable.RoundtableTableMenu.Unload(it.id,it.loadRevision))
                }
                step == "switch" -> RoundtableAction.OpenTableMenu(org.roundtable.RoundtableTableMenu.Switch)
                step == "add" || step == "space" -> RoundtableAction.OpenTableMenu(org.roundtable.RoundtableTableMenu.Add)
                else -> null
            }
            if (action != null) dispatch(action)
            action != null
        }
        layers?.walletEntry = if (aligned) entryFor(owner, route) else null
        historyPaint()
    }
}
private fun currentHistoryRequest(owner: String?, step: String, attempt: Int): Boolean =
    js("globalThis.roundtableWalletViews?.wants(owner, step, attempt) === true")
