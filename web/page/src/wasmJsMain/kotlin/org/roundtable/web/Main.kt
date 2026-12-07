@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.web

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.ComposeViewport
import androidx.compose.ui.window.ComposeViewportConfiguration
import kotlin.js.Promise
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.await
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableFilePurpose
import org.roundtable.RoundtableHostToPage
import org.roundtable.RoundtablePageToHost
import org.roundtable.RoundtablePageWire
import org.roundtable.RoundtablePreviewFixtures
import org.roundtable.RoundtableSnapshot
import org.roundtable.ui.RoundtableApp
import org.roundtable.ui.RoundtableTheme
import org.roundtable.ui.mark.LocalWelcomeMarkAtlas
import org.roundtable.ui.screens.LocalOpeningPausedIllustration
import org.roundtable.ui.platform.RoundtableWebFonts
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.platform.WithEmojiFallback
import org.roundtable.ui.qr.QrCode
import org.roundtable.ui.qr.QrInvitationTransport

private fun removeStartupStatus(): Unit = js("{ if (!document.documentElement.hasAttribute('data-wallet-history-opening')) document.getElementById('startup-status')?.remove(); }")

private fun fetchArrayBuffer(url: String): Promise<JsAny> =
    js("fetch(url).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status + ' for ' + url); return r.arrayBuffer(); })")
private fun byteLength(buffer: JsAny): Int = js("buffer.byteLength")
private fun int8View(buffer: JsAny): JsAny = js("new Int8Array(buffer)")
private fun byteAt(view: JsAny, index: Int): Int = js("view[index]")

private suspend fun fetchBytes(url: String): ByteArray {
    val buffer = fetchArrayBuffer(url).await<JsAny>()
    val view = int8View(buffer)
    return ByteArray(byteLength(buffer)) { byteAt(view, it).toByte() }
}

private suspend fun loadEmoji(): ByteArray = fetchBytes("fonts/${RoundtableWebFonts.EMOJI_FILE}.ttf")

@Composable
private fun welcomeMarkAtlas(): ImageBitmap? {
    val atlas by produceState<ImageBitmap?>(null) {
        try {
            val image = org.jetbrains.skia.Image.makeFromEncoded(fetchBytes("welcome-mark-grain.png"))
            try {
                if (image.width == 448 && image.height == 1296) value = image.toComposeImageBitmap()
            } finally {
                image.close()
            }
        } catch (canceled: CancellationException) {
            throw canceled
        } catch (_: Exception) {
            // The backdrop keeps its standard blur if the optional texture fails to load.
        }
    }
    return atlas
}

@Composable
private fun openingPausedIllustration(snapshot: RoundtableSnapshot, showingTables: Boolean = false): ImageBitmap? {
    val load = snapshot is RoundtableSnapshot.Opening && !snapshot.recoveryStatusUnreadable && !showingTables
    val bitmap by produceState<ImageBitmap?>(null, load) {
        if (!load || value != null) return@produceState
        try {
            val image = org.jetbrains.skia.Image.makeFromEncoded(fetchBytes("roundtable-waiting-cat.png"))
            try {
                value = image.toComposeImageBitmap()
            } finally {
                image.close()
            }
        } catch (canceled: CancellationException) {
            throw canceled
        } catch (_: Exception) {
            // The optional illustration is independent of wallet opening.
        }
    }
    return bitmap.takeIf { load }
}

private fun queryParameter(name: String): String? =
    js("new URLSearchParams(window.location.search).get(name)")
private fun openQuery(query: String): Unit = js("{ window.location.search = query; }")

// Both renderers attach to the same wallet host, configured once by wallet-bootstrap.js.
private fun updateWalletHeader(network: String?, notice: Boolean, busy: Boolean): Unit =
    js("globalThis.roundtableWalletHeader(network, notice, busy)")

@Composable
private fun BrowserWalletHeader(network: String, notice: Boolean, busy: Boolean) {
    androidx.compose.runtime.DisposableEffect(Unit) {
        onDispose { updateWalletHeader(null, false, false) }
    }
    SideEffect { updateWalletHeader(network, notice, busy) }
}

private fun pageNetwork(): String = js("globalThis.roundtablePageNetwork")
private fun attachHost(onMessage: (String) -> Unit, onNavigation: (String, String?) -> Unit,
    onFailure: (String) -> Unit, onElsewhere: () -> Unit): JsAny =
    js("globalThis.roundtableAttachHost(onMessage, onNavigation, onFailure, onElsewhere)")
private fun sendToHost(port: JsAny, text: String): Unit = js("port(text)")
private fun tableSelected(): Unit = js("globalThis.roundtableTableSelected()")
private fun revealPausedOpening(): Unit = js("globalThis.roundtableHistoryPaint?.('Paused')")
private fun browserBackFrom(step: String): Boolean = js("globalThis.roundtableWalletViews?.backFrom(step) === true")

private fun browserBackStep(action: RoundtableAction): String? = when (action) {
    is RoundtableAction.ForTable -> browserBackStep(action.action)
    RoundtableAction.CloseMotion -> "review:"
    RoundtableAction.CloseProposalBrowser -> "browse"
    is RoundtableAction.BackToWallet -> ""
    RoundtableAction.BackToWelcome, RoundtableAction.CancelRestore, RoundtableAction.CloseTableMenu -> ""
    RoundtableAction.CloseSettingsSeed -> "seed"
    is RoundtableAction.SelectTab -> "members".takeIf { action.tab == org.roundtable.WalletTab.WALLET }
    is RoundtableAction.DeveloperLog -> when (val command = action.command) {
        org.roundtable.RoundtableDeveloperLogCommand.Close -> "log"
        is org.roundtable.RoundtableDeveloperLogCommand.Inspect -> "log-detail".takeIf { command.key == null }
        else -> null
    }
    else -> null
}
private fun resolvedLeave(leave: Boolean): Unit = js("globalThis.roundtableWalletViews?.resolveLeave(leave)")
private fun navigationTrace(): String? = js("globalThis.roundtableRecentNavigation?.() ?? null")
private fun followTablePayment(id: String): Unit = js("globalThis.roundtableWalletViews?.followPayment(id)")
private fun rememberSelection(id: String): Unit = js("globalThis.roundtableWalletViews?.selecting(id)")

private fun pageVisible(): Boolean = js("document.visibilityState === 'visible'")
private fun onVisibilityChange(handler: () -> Unit): Unit = js("document.addEventListener('visibilitychange', handler)")
private fun browserOnline(): Boolean = js("window.navigator.onLine !== false")
private fun onWindowOffline(handler: () -> Unit): Unit = js("window.addEventListener('offline', handler)")
private fun onWindowOnline(handler: () -> Unit): Unit = js("window.addEventListener('online', handler)")
private fun onWindowBlur(handler: () -> Unit): Unit = js("window.addEventListener('blur', handler)")
private fun randomByte(): Int = js("crypto.getRandomValues(new Uint8Array(1))[0]")
private fun copyText(text: String): Unit = js("{ if (navigator.clipboard) navigator.clipboard.writeText(text).catch(function () {}); }")
private fun chooseFile(accept: String, onChosen: (String, JsAny) -> Unit, onCanceled: () -> Unit): Unit =
    js("globalThis.roundtableChooseFile(accept, onChosen, onCanceled)")
private fun pendingDownload(table: String): String? = js("(() => { try { return localStorage.getItem('roundtable.pendingBackup.' + table) } catch (_) { return null } })()")
private fun rememberDownload(table: String, digest: String?): Unit = js("(() => { try { const k = 'roundtable.pendingBackup.' + table; if (digest == null) localStorage.removeItem(k); else localStorage.setItem(k, digest) } catch (_) {} })()")

private fun saveFile(name: String, bytes: JsAny): Unit = js("globalThis.roundtableSaveFile(name, bytes)")
private fun newInt8Array(size: Int): JsAny = js("new Int8Array(size)")
private fun setByte(view: JsAny, index: Int, value: Int): Unit = js("{ view[index] = value; }")
/** Names the screen being shown, on the page's root element, for tools that drive the page. */
private fun markScreen(name: String, table: String? = null, wallet: String? = null, review: String? = null, navigate: ((String) -> Unit)? = null): Unit = js("{ const root = document.getElementById('root'); if (!root.hidden) { root.dataset.screen = name; globalThis.roundtableHistoryPaint?.(name); globalThis.roundtableScreenDrawn?.(table, wallet, review, navigate); } }")
// The HTML status owns the opening frame; this marker does not hand the screen to Compose.
private fun markOpening(): Unit = js("{ const root = document.getElementById('root'); if (!root.hidden) root.dataset.screen = 'Opening'; }")
private fun lastPageFailure(): String? = js("globalThis.roundtableLastFailure()")

private fun ByteArray.toInt8Array(): JsAny = newInt8Array(size).also { view -> forEachIndexed { index, byte -> setByte(view, index, byte.toInt()) } }
private fun JsAny.toByteArray(): ByteArray = ByteArray(byteLength(this)) { byteAt(this, it).toByte() }

/**
 * From Compose 1.9 the page would also keep a hidden copy of every text on screen in its HTML, for
 * screen readers: a recovery kit's words, names, addresses and amounts, readable there by anything
 * that reads the page. The screens draw them only on the canvas (see [screenName]), so the copy is
 * off, as before Compose 1.9. What the page still holds, as it always has, is the text of the field
 * being typed in, in the hidden field that takes the typing, while that field has focus.
 */
@OptIn(ExperimentalComposeUiApi::class)
private val pageViewport: ComposeViewportConfiguration.() -> Unit = { isA11YEnabled = false }

@OptIn(ExperimentalComposeUiApi::class)
fun main() {
    MainScope().launch {
        val fonts = RoundtableWebFonts.files.map { name -> async { name to fetchBytes("fonts/$name.ttf") } }
        suspend fun installFonts() {
            fonts.awaitAll().forEach { (name, data) -> RoundtableWebFonts.install(name, data) }
        }
        val fixture = queryParameter("fixture")
        val network = pageNetwork()
        if (queryParameter("fixtures") != null || fixture != null) {
            installFonts()
            // The page's loading line goes when the app reports its first screen; fixtures report none.
            removeStartupStatus()
            ComposeViewport(viewportContainerId = "root", configure = pageViewport) {
                CompositionLocalProvider(LocalWelcomeMarkAtlas provides welcomeMarkAtlas()) {
                    WithEmojiFallback(::loadEmoji) { if (fixture == null) FixtureList(network) else Fixture(fixture, network) }
                }
            }
            return@launch
        }
        // The app: the screens drawn from what the wallet's host publishes.
        var send: (String) -> Unit = {}
        fun pickFile(request: Long, purpose: RoundtableFilePurpose) = chooseFile(
            accept = if (purpose == RoundtableFilePurpose.INVITATION) ".seat,.bin" else ".table,.bin",
            onChosen = { name, bytes -> send(RoundtablePageWire.encode(RoundtablePageToHost.FileChosen(request, name, bytes.toByteArray()))) },
            onCanceled = { send(RoundtablePageWire.encode(RoundtablePageToHost.FileChoiceCanceled(request))) })
        var pageFileRequest = 0L
        fun pickFromTap(purpose: RoundtableFilePurpose) {
            val request = --pageFileRequest
            send(RoundtablePageWire.encode(RoundtablePageToHost.FilePickerOpened(request, purpose)))
            pickFile(request, purpose)
        }
        val scanner = PageInvitationScanner(this, report = queryParameter("debug") != null) { message -> send(RoundtablePageWire.encode(message)) }
        val pendingDownloads = androidx.compose.runtime.mutableStateMapOf<String, String>()
        var recoveryToVerify by mutableStateOf<Long?>(null)
        fun finishRecovery(request: Long, message: RoundtablePageToHost) {
            if (recoveryToVerify == request) {
                recoveryToVerify = null
                send(RoundtablePageWire.encode(message))
            }
        }
        lateinit var state: PageState
        state = PageState(perform = { asked ->
            when (asked) {
                RoundtableHostToPage.ScanInvitation -> scanner.start()
                RoundtableHostToPage.StopInvitationScan -> scanner.stop()
                is RoundtableHostToPage.InvitationQrContent -> {
                    val frames = state.showInvitationQr(asked.bytes, ByteArray(QrInvitationTransport.TRANSFER_ID_BYTES) { randomByte().toByte() })
                    send(RoundtablePageWire.encode(if (frames != null) RoundtablePageToHost.InvitationQrShown(asked.seatNumber, frames)
                        else RoundtablePageToHost.InvitationQrFailed(asked.seatNumber)))
                }
                is RoundtableHostToPage.CopyText -> copyText(asked.text)
                is RoundtableHostToPage.SaveFile -> {
                    val request = asked.recoveryRequest
                    if (request == null) saveFile(asked.name, asked.bytes.toInt8Array())
                    else try {
                        saveFile(asked.name, asked.bytes.toInt8Array())
                        asked.recoveryTableId?.let { table -> asked.recoveryDigest?.let { digest ->
                            pendingDownloads[table] = digest
                            rememberDownload(table, digest)
                        } }
                        recoveryToVerify = request
                    } catch (_: Throwable) {
                        send(RoundtablePageWire.encode(RoundtablePageToHost.RecoveryFileFailed(request)))
                    }
                }
                is RoundtableHostToPage.VerifySavedFile -> recoveryToVerify = asked.request
                is RoundtableHostToPage.ChooseFile -> pickFile(asked.request, asked.purpose)
                else -> Unit
            }
        })
        val networkRecovery = PageNetworkRecovery(
            initiallyOnline = browserOnline(),
            canForward = { state.opened && !state.openElsewhere && state.failure == null && pageVisible() },
            notifyHost = { send(RoundtablePageWire.encode(RoundtablePageToHost.NetworkRestored)) },
        )
        onWindowOffline(networkRecovery::offline)
        onWindowOnline(networkRecovery::online)
        val port = attachHost(
            // Count a View sent by the lightweight screen in the same action/ack sequence.
            onNavigation = { table, id -> state.sending(RoundtableAction.ForTable(table,
                if (id == null) RoundtableAction.CloseMotion else RoundtableAction.OpenMotion(id))) },
            onMessage = { text ->
                val wasOpen = state.opened
                val message = RoundtablePageWire.decodeFromHost(text)
                state.receive(message)
                rememberPreparation(state, network, message)
                if (!wasOpen && state.opened) networkRecovery.forwardIfReady()
            },
            onFailure = { reason -> recoveryToVerify = null; state.failure = reason },
            onElsewhere = { state.openElsewhere = true })
        send = { text -> sendToHost(port, text) }
        fun tellVisibility() = send(RoundtablePageWire.encode(RoundtablePageToHost.Visible(pageVisible())))
        onVisibilityChange {
            tellVisibility()
            networkRecovery.forwardIfReady()
        }
        tellVisibility()
        // Whether an invitation can be scanned here: the host's screens offer it only if so.
        scanner.watchAvailability { available -> send(RoundtablePageWire.encode(RoundtablePageToHost.CanScanInvitation(available))) }
        // An invitation on screen admits whoever sees it. As on the desktop, it leaves the
        // screen as soon as this window is no longer the one in front of the person.
        onWindowBlur {
            if (state.invitationQrUiState != null) {
                if (queryParameter("debug") != null) println("RoundTable page: the window is no longer in front; the invitation's QR codes close")
                state.sending(RoundtableAction.CloseInvitationQr)
                send(RoundtablePageWire.encode(RoundtablePageToHost.Act(RoundtableAction.CloseInvitationQr)))
            }
        }
        // The host can reopen local storage while the page downloads and installs its fonts.
        installFonts()
        ComposeViewport(viewportContainerId = "root", configure = pageViewport) {
            val debug = queryParameter("debug") != null
            WithEmojiFallback(loadEmoji = {
                // Let the initial wallet programs and authenticated catalog finish before
                // the optional font uses the connection and rebuilds the font resolver.
                snapshotFlow { state.opened || state.openFailed || state.openElsewhere || state.failure != null }.first { it }
                loadEmoji()
            }) {
                val kit = state.recoveryKit
                val table = kit?.tableId
                val digest = table?.let { pendingDownloads[it] ?: pendingDownload(it) }
                androidx.compose.runtime.LaunchedEffect(table, kit?.fileSaved) {
                    if (table != null && kit.fileSaved) {
                        pendingDownloads.remove(table)
                        rememberDownload(table, null)
                    }
                }
                val verify: (() -> Unit)? = if (table != null && digest != null && kit.fileSaved == false) {
                    { send(RoundtablePageWire.encode(RoundtablePageToHost.VerifyDownloadedRecovery(table, digest))) }
                } else null
                val browserLayers = remember(network) { browserViewLayers(network) }
                CompositionLocalProvider(
                    org.roundtable.ui.components.LocalBrowserViewLayers provides browserLayers,
                    org.roundtable.ui.screens.LocalVerifyDownloadedRecovery provides verify,
                    LocalWelcomeMarkAtlas provides welcomeMarkAtlas(),
                    LocalOpeningPausedIllustration provides openingPausedIllustration(state.snapshot, state.workspaceUiState.showTables),
                ) {
                    org.roundtable.ui.components.BrowserViewLayer("verify-download", recoveryToVerify != null, false) {
                        if (!it) recoveryToVerify?.let { request -> finishRecovery(request, RoundtablePageToHost.FileChoiceCanceled(request)) }
                    }
                    Live(state, scanner, network, debug, onReturnFinished = {
                        send(RoundtablePageWire.encode(RoundtablePageToHost.ProposalReturnFinished))
                    }) browserAction@{ action ->
                        val localAction = if (action is RoundtableAction.ForTable) action.action else action
                        if (localAction is RoundtableAction.ResolveLeavePayment) resolvedLeave(localAction.remove || localAction.leaveWithDraft)
                        if (browserBackStep(action)?.let(::browserBackFrom) == true) return@browserAction
                        if (action is RoundtableAction.SelectTable) rememberSelection(action.tableId)
                        if (action is RoundtableAction.OpenTableMotion) followTablePayment(action.tableId)
                        if (action is RoundtableAction.SelectTable && (state.workspaceUiState.showTables ||
                                action.tableId != state.workspaceUiState.selectedTableId)) tableSelected()
                        // With `?debug`, the kind of each action sent, never its contents.
                        if (debug) println("RoundTable page sends: ${actionKind(action)}")
                        // Safari requires the picker to open in the tap, before a worker round trip.
                        when (action) {
                            RoundtableAction.SelectInvitation -> pickFromTap(RoundtableFilePurpose.INVITATION)
                            RoundtableAction.PickRestoreFile -> pickFromTap(RoundtableFilePurpose.RESTORE)
                            else -> {
                                forgetEditedForm(state, network, action)
                                state.sending(action)
                                send(RoundtablePageWire.encode(RoundtablePageToHost.Act(action)))
                            }
                        }
                    }
                }
                recoveryToVerify?.let { request ->
                    val cancel = { finishRecovery(request, RoundtablePageToHost.FileChoiceCanceled(request)) }
                    val chooseSavedFile = {
                        try {
                            chooseFile(".table",
                                onChosen = { name, bytes ->
                                    finishRecovery(request, RoundtablePageToHost.FileChosen(request, name, bytes.toByteArray()))
                                },
                                onCanceled = cancel,
                            )
                        } catch (_: Throwable) {
                            finishRecovery(request, RoundtablePageToHost.RecoveryFileFailed(request))
                        }
                    }
                    val inMembers = (state.snapshot as? RoundtableSnapshot.Wallet)?.selectedTab == org.roundtable.WalletTab.TABLE &&
                        state.recoveryKit == null && !state.workspaceUiState.showTables && state.workspaceUiState.activeMenu == null
                    RoundtableTheme {
                        if (inMembers) org.roundtable.ui.shell.ProvideRoundtableLayout {
                            org.roundtable.ui.screens.VerifyReexportedRecoverySheet(chooseSavedFile, cancel)
                        } else AlertDialog(
                            onDismissRequest = cancel,
                            title = { Text("Verify the saved table file") },
                            text = { Text("Choose the .table file you just downloaded. RoundTable will check that it can restore your part of this table.") },
                            confirmButton = { TextButton(onClick = chooseSavedFile) { Text("Choose saved file") } },
                            dismissButton = { TextButton(onClick = cancel) { Text("Cancel") } },
                        )
                    }
                }
            }
        }
    }
}

private fun actionKind(action: RoundtableAction): String =
    if (action is RoundtableAction.ForTable) "ForTable(${actionKind(action.action)})" else action::class.simpleName ?: "?"

/** The app's screens, as on Android and the desktop, drawn from the host's published values. */
@Composable
private fun Live(state: PageState, scanner: PageInvitationScanner, network: String, debug: Boolean,
    onReturnFinished: () -> Unit, onAction: (RoundtableAction) -> Unit) {
    RestorePendingSendForm(state, network, onAction)
    WalletProposalHistory(state, network, onAction)
    WalletReturn(state, network, onReturnFinished, onAction)
    var firstScreenDrawn by remember(state) { mutableStateOf(false) }
    if (!firstScreenDrawn) {
        if (state.awaitingStartupDestination) {
            SideEffect { markOpening() }
            return
        }
        SideEffect {
            removeStartupStatus()
            firstScreenDrawn = true
        }
    }
    if (state.openElsewhere && state.failure == null) {
        // The waiting page is entirely HTML. Let it follow the live browser theme
        // instead of painting a Compose background over its CSS.
        SideEffect { markScreen("OpenElsewhere") }
        return
    }
    RoundtableTheme {
        val failure = state.failure
        if (failure != null || state.openFailed) {
            SideEffect { markScreen(if (failure != null) "Failed" else "OpenFailed") }
            Text(failure ?: "The saved tables could not be opened. Reload the page to try again.",
                color = roundtableColors.ink, fontSize = 16.sp,
                modifier = Modifier.fillMaxSize().background(roundtableColors.bg).padding(24.dp))
            return@RoundtableTheme
        }
        if ((state.snapshot as? RoundtableSnapshot.Opening)?.waiting == false)
            SideEffect { revealPausedOpening() }
        val layer = org.roundtable.ui.components.LocalBrowserViewLayers.current?.steps?.lastOrNull()
        val shown = screenName(state, scanner.preview != null) + (layer?.let { " layer=$it" } ?: "")
        val table = state.workspaceUiState.selectedTableId
        val wallet = (state.snapshot as? RoundtableSnapshot.Wallet)?.identity?.walletId
        val review = state.walletUiState.reviewId
        SideEffect {
            markScreen(shown, table, wallet, review) { route ->
                val current = state.snapshot as? RoundtableSnapshot.Wallet
                val workspace = state.workspaceUiState
                if (table != null && current != null && current.identity.walletId == wallet && table == workspace.selectedTableId &&
                    workspace.activeMenu == null && workspace.tables.firstOrNull { it.id == table }?.snapshot == current) {
                    when (route) {
                        "switch" -> onAction(RoundtableAction.OpenTableMenu(org.roundtable.RoundtableTableMenu.Switch))
                        "members" -> onAction(RoundtableAction.ForTable(table, RoundtableAction.SelectTab(org.roundtable.WalletTab.TABLE)))
                    }
                }
            }
        }
        // With `?debug`, what the app tells the person is also written to the console, for a
        // tool that cannot read the canvas.
        if (debug) {
            val said = (listOfNotNull(state.message, state.walletUiState.sendError) +
                state.walletUiState.proposalOperations.values.mapNotNull { it.error }).joinToString(" | ")
            androidx.compose.runtime.LaunchedEffect(said) { if (said.isNotEmpty()) println("RoundTable page says: $said") }
            // Where the table's two published copies differ, if they do for long.
            val selected = state.workspaceUiState.selectedTableId
            val listed = state.workspaceUiState.tables.firstOrNull { it.id == selected }?.snapshot
            val root = state.snapshot
            androidx.compose.runtime.LaunchedEffect(listed, root) {
                if (listed == null || listed == root) return@LaunchedEffect
                kotlinx.coroutines.delay(3000)
                val a = listed.toString(); val b = root.toString()
                val at = a.indices.firstOrNull { it >= b.length || a[it] != b[it] } ?: minOf(a.length, b.length)
                println("RoundTable page: the table's two copies differ for 3 seconds at $at: listed=…${a.drop(maxOf(0, at - 120)).take(260)} | root=…${b.drop(maxOf(0, at - 120)).take(260)}")
            }
        }
        // An invitation in several QR codes shows each in turn, as the desktop does.
        val qrFrames = state.invitationQrFrames
        androidx.compose.runtime.LaunchedEffect(qrFrames) {
            while (qrFrames.size > 1) { kotlinx.coroutines.delay(INVITATION_QR_FRAME_MILLIS); state.nextInvitationQrFrame() }
        }
        val qrFrame = qrFrames.getOrNull(state.invitationQrIndex)
        // The window's own background: the native apps have one behind the screens; a page's
        // canvas is blank until something is drawn on it.
        Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        if (state.developerLogUiState.visible) navigationTrace()?.let { trace ->
            Text("Browser navigation · $trace", color = roundtableColors.ink, fontSize = 13.sp, modifier = Modifier.padding(12.dp))
        }
        if (state.developerLogUiState.visible) lastPageFailure()?.let { record ->
            Text("Last browser failure · $record", color = roundtableColors.ink, fontSize = 13.sp, modifier = Modifier.padding(12.dp))
        }
        RoundtableApp(
            wideWalletHeader = { net, notice, busy -> BrowserWalletHeader(net, notice, busy) },
            snapshot = state.snapshot,
            bitcoinNetwork = network,
            message = state.message,
            onAction = onAction,
            showWelcome = state.showWelcome,
            showCreate = state.showCreate,
            showJoin = state.showJoin,
            showRestore = state.restoreDraft != null,
            onBack = { onAction(RoundtableAction.BackToWelcome) },
            walletRelaySavePending = state.walletRelaySavePending,
            createForm = state.createForm,
            invitationNames = state.invitationNames,
            walletUiState = state.walletUiState,
            workspaceUiState = state.workspaceUiState,

            hostCapabilities = state.capabilities,
            invitationSource = state.invitationSource,
            invitationScannerUiState = state.invitationScannerUiState,
            invitationScannerPreview = { scanner.preview?.let { InvitationScannerPreview(it) } },
            // The host knows how many codes there are; which one is up is this page's own turn-taking.
            invitationQrUiState = state.invitationQrUiState?.let { shown ->
                if (qrFrame != null && state.invitationQrIndex < shown.frameCount) shown.copy(frameIndex = state.invitationQrIndex) else shown
            },
            invitationQrFrame = { qrFrame?.let { InvitationQrFrame(it) } },
            restoreDraft = state.restoreDraft,
            recoveryKit = state.recoveryKit,
            settingsSeed = state.settingsSeed,
            developerLogUiState = state.developerLogUiState,
        )
        }
    }
}

/** How long each of an invitation's QR codes stays up: the desktop's interval. */
private const val INVITATION_QR_FRAME_MILLIS = 700L

/** What the camera sees, filling the scanner screen behind its frame, as the desktop draws it. */
@Composable
private fun InvitationScannerPreview(picture: androidx.compose.ui.graphics.ImageBitmap) {
    androidx.compose.foundation.Image(bitmap = picture, contentDescription = null, modifier = Modifier.fillMaxSize(),
        contentScale = androidx.compose.ui.layout.ContentScale.Crop, filterQuality = androidx.compose.ui.graphics.FilterQuality.Medium)
}

/**
 * One QR code, drawn as the desktop draws it: whole dark squares on the screen's own light
 * ground. Every square starts on a whole pixel: one that started between two would be drawn
 * with soft edges, and a camera reading the code would see every square blurred into the next.
 */
@Composable
private fun InvitationQrFrame(code: QrCode) {
    androidx.compose.foundation.Canvas(Modifier.fillMaxSize()) {
        val cell = kotlin.math.floor(minOf(size.width, size.height) / code.size)
        if (cell <= 0f) return@Canvas
        val originX = kotlin.math.floor((size.width - cell * code.size) / 2f)
        val originY = kotlin.math.floor((size.height - cell * code.size) / 2f)
        for (y in 0 until code.size) for (x in 0 until code.size) {
            if (code[x, y]) drawRect(Color.Black, androidx.compose.ui.geometry.Offset(originX + x * cell, originY + y * cell),
                androidx.compose.ui.geometry.Size(cell, cell))
        }
    }
}

/**
 * Which screen the values add up to, in a few public words: the kind of screen, where a forming
 * table stands, how far the recovery kit has got, and for a wallet which page is open, whether it
 * holds anything, and how its payments stand. The screens are drawn on a canvas, so a tool
 * driving the page has nothing else to read. No names, keys, words, addresses or amounts.
 */
private fun screenName(state: PageState, cameraShown: Boolean): String {
    if (!state.opened) return "Opening"
    val snapshot = state.snapshot
    val kit = state.recoveryKit
    val progress = when (snapshot) {
        is RoundtableSnapshot.CreatorFormation -> snapshot.progress
        is RoundtableSnapshot.Joining -> snapshot.progress
        else -> null
    }
    val log = state.developerLogUiState
    // The developer log covers whatever is under it. How many records it shows and what it is
    // doing, never what a record says.
    if (log.visible) return "DeveloperLog entries=${log.entries.size} initialized=${log.initialized} capture=${log.capture.level.name}" +
        " capturePending=${log.capturePending} exportPending=${log.exportPending} inspecting=${log.inspectedKey != null} error=${log.error != null}"
    return buildString {
        append(when {
            state.showCreate -> "Create"
            state.restoreDraft != null -> "Restore"
            state.showJoin && snapshot !is RoundtableSnapshot.InvitationReview -> "Join"
            state.showWelcome -> "Welcome"
            else -> snapshot::class.simpleName
        })
        state.workspaceUiState.activeMenu?.let { append(" menu=${it::class.simpleName}") }
        state.restoreDraft?.let { append(" file=${it.hasFile} words=${it.wordCount} saving=${it.saving}") }
        state.invitationQrUiState?.let { append(" qr=${it.phase.name} frames=${it.frameCount} drawn=${state.invitationQrFrames.size} markedShared=${it.locallyMarkedShared}") }
        state.invitationScannerUiState?.let { append(" scan=${it.phase.name} collected=${it.framesCollected} of=${it.frameCount ?: 0} camera=$cameraShown") }
        if (state.showJoin && state.capabilities.canScanInvitationQr) append(" canScan")
        if (progress != null) append(" ${progress.stage.name} approvals=${progress.approvals ?: 0} canApprove=${progress.canApprove} ownApproval=${progress.ownApprovalSaved}")
        if (kit != null) append(" kit revealed=${kit.revealed} confirmed=${kit.wordsConfirmed} fileSaved=${kit.fileSaved} saving=${kit.saving} canOpen=${kit.canOpenWallet}")
        if (snapshot is RoundtableSnapshot.Wallet && kit == null) {
            val wallet = state.walletUiState
            append(" page=${wallet.page.name} funded=${snapshot.displayBalanceSats > 0} activity=${snapshot.recentTransactions.size}")
            append(" proposals=${snapshot.motions.joinToString(",") { "${it.status.phase.name}:${it.status.signaturesCollected}/${it.status.signaturesRequired}" }}")
            // What each proposal card says comes from these (TallyProgress, PaymentDetail): kept in
            // the marker so a tool can see the card change. Words of the app's own, no amounts.
            append(" cards=${snapshot.motions.joinToString(",") { motion ->
                motion.status.tally?.let { t -> "${t.work.name}/${t.draft?.name}/pending=${t.projectionPending}/offer=${t.canApprove}/approved=${t.approved}" }
                    ?: motion.status.musig2?.state ?: "-" }}")
            // While the table saves its progress the screens offer no action.
            if (snapshot.storagePending) append(" saving")
            // The table's own work has stopped and it says so (V3RoundtableRepository's notice).
            if (snapshot.requiresReopen) append(" stopped")
            if (wallet.preparingPayment) append(" preparing")
            if (wallet.reviewId != null) {
                val detail = snapshot.selectedMotion?.takeIf { it.summary.id == wallet.reviewId }
                // The approve button needs the review's authority and, on a Tally table, the
                // signing data to be ready (ProposalReviewLifecycle.kt).
                val tally = detail?.summary?.status?.tally
                // As the review screen decides it: an approval on offer stays pressable while its
                // reading is renewed, and goes once this review's own approval has been saved.
                val saved = tally?.approved == true || wallet.proposalOperations[wallet.reviewId]?.let { operation ->
                    operation.receipt?.motionId == wallet.reviewId || operation.commandReceipt?.let {
                        it.status == org.roundtable.RoundtableCommandStatus.COMPLETED &&
                            it.motionId == wallet.reviewId && it.approval?.motionId == wallet.reviewId
                    } == true
                } == true
                val ready = detail?.summary?.canApproveAndSign == true && (tally == null || (tally.canApprove && !saved))
                append(" review loading=${wallet.reviewLoading} canApprove=$ready canDecline=${detail?.canDecline} canDiscard=${detail?.canDiscard}")
                if (detail == null) append(" detail=none")
                wallet.proposalOperations[wallet.reviewId]?.let { operation ->
                    append(" operation pending=${operation.pending} uncertain=${operation.completionUncertain} error=${operation.error != null}")
                }
                if (wallet.commandRecoveryPending) append(" commandRecoveryPending")
                if (wallet.commandRecoveryUnavailable) append(" commandRecoveryUnavailable")
                if (tally != null) append(" tally=${tally.work.name} draft=${tally.draft?.name} tallyCanApprove=${tally.canApprove} projectionPending=${tally.projectionPending} approved=${tally.approved}")
            }
            if (wallet.sendError != null) append(" sendError")
        }
        if (snapshot is RoundtableSnapshot.Wallet) append(" tab=${snapshot.selectedTab.name}")
        // The screens act on a table only while its two published copies agree (RoundtableApp).
        val workspace = state.workspaceUiState
        workspace.selectedTableId?.let { selected ->
            append(" aligned=${workspace.tables.firstOrNull { it.id == selected }?.snapshot == snapshot}")
        }
    }
}

/** The shared screens from the preview fixtures, without a wallet: `?fixtures` lists them. */
@Composable
private fun FixtureList(network: String) = RoundtableTheme {
    val colors = roundtableColors
    LazyColumn(Modifier.fillMaxSize().background(colors.bg).padding(24.dp)) {
        item { Text("RoundTable preview fixtures", color = colors.ink, fontSize = 20.sp, modifier = Modifier.padding(bottom = 16.dp)) }
        items(RoundtablePreviewFixtures.names) { name ->
            Text(name, color = colors.ink(80), fontSize = 15.sp,
                modifier = Modifier.fillMaxWidth().clickable { openQuery("?fixture=$name&network=$network") }.padding(vertical = 6.dp))
        }
    }
}

@Composable
private fun Fixture(name: String, network: String) {
    val snapshot = RoundtablePreviewFixtures.snapshot(name, network)
    CompositionLocalProvider(LocalOpeningPausedIllustration provides openingPausedIllustration(snapshot)) {
    RoundtableTheme {
        RoundtableApp(
            wideWalletHeader = { net, notice, busy -> BrowserWalletHeader(net, notice, busy) },
            snapshot = snapshot,
            bitcoinNetwork = network,
            message = RoundtablePreviewFixtures.message(name),
            onAction = { action -> println("action: $action") },
            showWelcome = RoundtablePreviewFixtures.showWelcome(name),
            showCreate = RoundtablePreviewFixtures.showCreate(name),
            showJoin = RoundtablePreviewFixtures.showJoin(name),
            createForm = RoundtablePreviewFixtures.createForm(name),
            hostCapabilities = RoundtablePreviewFixtures.hostCapabilities(name).copy(canEditWalletRelays = false),
            recoveryKit = RoundtablePreviewFixtures.recoveryKit(name),
            walletUiState = RoundtablePreviewFixtures.walletUiState(name),
            workspaceUiState = RoundtablePreviewFixtures.workspaceUiState(name, network),

            restoreDraft = RoundtablePreviewFixtures.restoreDraft(name),
            invitationSource = RoundtablePreviewFixtures.invitationSource(name),
            invitationScannerUiState = RoundtablePreviewFixtures.invitationScannerUiState(name),
            invitationQrUiState = RoundtablePreviewFixtures.invitationQrUiState(name),
        )
    }
}
}
