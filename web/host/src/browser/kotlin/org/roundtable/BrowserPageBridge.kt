/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch
import org.roundtable.engine.engineCreateFile
import org.roundtable.engine.engineDepositFile
import org.roundtable.engine.engineRelease
import org.roundtable.engine.engineTakeFile

/**
 * The host's side of the page: what the Android and desktop screens read straight from the view
 * model is sent to the page as text here, each value when it changes, and what the person does
 * on the page comes back as actions (RoundtablePageWire.kt). [send] hands one message to the page.
 *
 * The view model's effects are this host's own work, as they are the Android and desktop hosts':
 * writing an invitation or a recovery file, reading a chosen invitation. Files are the engine's
 * host handles here. The page does only what a page alone can: show the file chooser, offer a
 * download, use the clipboard, draw an invitation's QR codes, and run the camera that reads them.
 */
/** How long a table and a table list that disagree are held back for the pair that agrees: a few frames. */
private const val TABLES_SETTLE_MILLIS = 80L

internal class BrowserPageBridge(
    private val host: BrowserHost,
    private val scope: CoroutineScope,
    private val send: (String) -> Unit,
    /** Also write the kind of each action taken and each effect performed to the worker's console. */
    private val debug: Boolean = false,
) {
    private val model = host.viewModel

    private fun <T> publish(values: Flow<T>, message: (T) -> RoundtableHostToPage) {
        scope.launch { values.collect { send(RoundtablePageWire.encode(message(it))) } }
    }

    /**
     * What this host can do, as the engine reports it, and whether its page can scan. Sent first,
     * and again when the page has found out whether it has a camera and a reader.
     */
    private fun tellCapabilities() = post(RoundtableHostToPage.Capabilities(RoundtableHostCapabilities(
        canDisplayInvitationQr = true,
        canEditWalletRelays = model.canEditWalletRelays,
        canScanInvitationQr = invitationScan.pageCanScan,
        canInspectDeveloperLog = true,
        canCreateFrost = org.roundtable.engine.browserTableFrostAvailable(),
        canCreatePostQuantum = host.twoNetworks || host.network == RoundtableBitcoinNetwork.Shrincsnet || host.network == RoundtableBitcoinNetwork.Regtest,
        tallyResearchPreview = org.roundtable.engine.browserTableTallyPreview(),
    )))

    fun start() {
        tellCapabilities()
        // The table on screen and the list of tables go together (see `Tables`). The view model
        // sets them one after the other, so for a moment the two disagree. A native screen draws
        // its next frame after both are set and never shows that moment; a page would be sent it.
        // So a pair that disagrees is held back for a moment and dropped if the agreeing pair
        // follows, as it normally does. One that goes on disagreeing is meant (a finished table
        // held back for its recovery kit, an invitation over a table) and is sent as it is. The
        // longer wait, a table's row refreshed before its screen, is the view model's to prevent
        // (RoundtableViewModel.rowsForScreens), on every platform.
        scope.launch {
            var announced: RoundtableHostToPage.Opening? = null
            var lastTables: RoundtableHostToPage.Tables? = null
            combine(model.presentedSnapshot, model.workspaceUiState, host.opening) { snapshot, workspace, opening ->
                val screen = snapshot.forPage()
                val rows = workspace.tables.map { row ->
                    val value = if (row.snapshot === snapshot) screen else row.snapshot.forPage()
                    if (value === row.snapshot) row else row.copy(snapshot = value)
                }
                RoundtableHostToPage.Tables(screen, workspace.copy(tables = rows)) to opening
            }
                .distinctUntilChanged()
                .collectLatest { (tables, opening) ->
                    // The view model receives the restored selection and checks its recovery
                    // record asynchronously. Its initial Welcome is meaningful only for an empty catalog.
                    if (opening.opened && announced?.opened != true) {
                        val selected = host.repository.selectedTableId.value
                        val awaitingTable = selected != null && tables.snapshot is RoundtableSnapshot.Welcome &&
                            host.repository.snapshots.value !is RoundtableSnapshot.Welcome
                        if (tables.workspace.selectedTableId != selected || awaitingTable) return@collectLatest
                    }
                    if (!tables.agree()) {
                        delay(TABLES_SETTLE_MILLIS)
                        // With `debug`: a disagreement the page is told of, by kind. Two of one kind
                        // would be a table's row ahead of its screen, which the view model prevents.
                        if (debug) println("RoundTable host: the page is sent a table and a list that disagree: shown=${tables.snapshot::class.simpleName} listed=${
                            tables.workspace.tables.firstOrNull { it.id == tables.workspace.selectedTableId }?.snapshot?.let { it::class.simpleName }}")
                    }
                    if (tables != lastTables) {
                        post(tables)
                        lastTables = tables
                    }
                    if (opening != announced) {
                        post(opening)
                        announced = opening
                        if (opening.opened || opening.failed) host.releaseInitialChainPoll()
                    }
                }
        }
        publish(model.message) { RoundtableHostToPage.Message(it) }
        publish(combine(model.welcomeVisible, model.createVisible, model.joinVisible) { welcome, create, join ->
            RoundtableHostToPage.Routes(welcome, create, join) }) { it }
        // What the page's text fields show (RoundtableTypedState): the create form, invitation
        // names, wallet state, restore draft and developer log. Each goes straight from its state
        // to the page, so a value an action changes is sent before that action's Applied, and the
        // page's copy is complete when it catches up (RoundtablePageRoundTrip). Never delay them.
        publish(model.createForm) { RoundtableHostToPage.CreateForm(it) }
        publish(model.invitationNames) { RoundtableHostToPage.InvitationNames(it) }
        publish(model.walletUiState) { RoundtableHostToPage.WalletState(it) }
        publish(model.walletRelaySavePending) { RoundtableHostToPage.WalletRelaySavePending(it) }
        publish(model.invitationSource) { RoundtableHostToPage.InvitationSource(it) }
        publish(model.invitationScannerUiState) { RoundtableHostToPage.InvitationScanner(it) }
        publish(model.invitationQrUiState) { RoundtableHostToPage.InvitationQr(it) }
        publish(model.restoreDraft) { RoundtableHostToPage.RestoreDraft(it) }
        publish(model.recoveryKit) { RoundtableHostToPage.RecoveryKit(it) }
        publish(model.settingsSeed) { RoundtableHostToPage.SettingsSeed(it) }
        publish(model.developerLogUiState) { RoundtableHostToPage.DeveloperLog(it) }
        scope.launch { model.effects.collect { effect -> scope.launch { perform(effect) } } }
        // A new Mutinynet table's founder asks the faucet for its first coins (MutinynetAirdrop.kt).
        // Only a Mutinynet table: on a two-network page a Post-quantum table lives on Shrincsnet.
        scope.launch { model.workspaceUiState.collect { workspace -> workspace.tables
            .filter { host.networkOf(it.id) == RoundtableBitcoinNetwork.Mutinynet }
            .forEach { host.airdrop.consider(it.id, it.snapshot) } } }
        // An invitation on screen is checked again whenever its table or the selected table changes.
        scope.launch {
            combine(model.presentedSnapshot, model.workspaceUiState) { snapshot, workspace -> snapshot to workspace.selectedTableId }
                .collect { invitationQr.revalidateVisible() }
        }
    }

    private fun post(message: RoundtableHostToPage) = send(RoundtablePageWire.encode(message))

    /** The host schedules the next retry. A formed wallet displays the work and its outcome,
     * while exact timer ticks are consumed only by the scheduler and the developer log. */
    private fun RoundtableSnapshot.forPage(): RoundtableSnapshot {
        if (this !is RoundtableSnapshot.Wallet) return this
        val work = nativePendingWork
        val scheduled = work?.retryAtSeconds != null || work?.execution?.nextWakeUnix != null
        // The page already has storagePending and the native action gates. This progress
        // string is never shown in the wallet. Real failure notices still reach the page.
        val saving = runtimeNotice == SAVING_WALLET_NOTICE
        if (!scheduled && !saving) return this
        return copy(runtimeNotice = if (saving) "" else runtimeNotice,
            nativePendingWork = if (scheduled) work?.copy(retryAtSeconds = null,
                execution = work.execution?.copy(nextWakeUnix = null)) else work)
    }

    /** The shared screens' own rule for acting on a table (RoundtableApp's aligned table). */
    private fun RoundtableHostToPage.Tables.agree(): Boolean {
        val selected = workspace.selectedTableId ?: return true
        return workspace.tables.firstOrNull { it.id == selected }?.snapshot == snapshot
    }

    private val invitationQr = BrowserInvitationQr(scope, model, ::written, ::post)
    private val invitationScan = BrowserInvitationScan(scope, model, ::post)

    private sealed interface Choice {
        data object Invitation : Choice
        class Restore(val request: Long) : Choice
        class Recovery(val effect: RoundtableEffect.SaveRecoveryArchive, val digest: String) : Choice
    }

    private var lastRequest = 0L
    private val choices = HashMap<Long, Choice>()

    private fun register(choice: Choice): Long = (++lastRequest).also { choices[it] = choice }

    private fun choose(purpose: RoundtableFilePurpose, choice: Choice) {
        post(RoundtableHostToPage.ChooseFile(register(choice), purpose))
    }

    private fun kind(action: RoundtableAction): String =
        if (action is RoundtableAction.ForTable) "ForTable(${kind(action.action)})" else action::class.simpleName ?: "?"

    private suspend fun perform(effect: RoundtableEffect) {
        if (debug) println("RoundTable host performs: ${effect::class.simpleName}")
        when (effect) {
            is RoundtableEffect.CopyPlainText -> post(RoundtableHostToPage.CopyText(effect.text))
            RoundtableEffect.OpenInvitationPicker -> choose(RoundtableFilePurpose.INVITATION, Choice.Invitation)
            is RoundtableEffect.OpenRestorePicker -> choose(RoundtableFilePurpose.RESTORE, Choice.Restore(effect.requestId))
            is RoundtableEffect.ShareInvitation -> shareInvitation(effect)
            is RoundtableEffect.SaveRecoveryArchive -> saveRecovery(effect)
            is RoundtableEffect.SaveWatchOnly -> saveWatchOnly(effect)
            is RoundtableEffect.SaveDeveloperLog -> saveDeveloperLog(effect)
            is RoundtableEffect.OpenInvitationQr ->
                invitationQr.open(BrowserInvitationQr.Request(effect.seatNumber, effect.contextToken, effect.tableId))
            RoundtableEffect.CloseInvitationQr -> invitationQr.close()
            is RoundtableEffect.MarkInvitationQrShared ->
                invitationQr.markShared(BrowserInvitationQr.Request(effect.seatNumber, effect.contextToken, effect.tableId))
            RoundtableEffect.OpenInvitationScanner -> invitationScan.open()
            RoundtableEffect.CloseInvitationScanner -> invitationScan.close()
            else -> Unit
        }
    }

    /** What the engine writes into a fresh file handle. */
    private suspend fun written(write: suspend (Int) -> Unit): ByteArray {
        val handle = engineCreateFile()
        try { write(handle); return engineTakeFile(handle) } finally { engineRelease(handle) }
    }

    /** "Share" on a seat: the invitation file, offered to the person as a download. */
    private suspend fun shareInvitation(effect: RoundtableEffect.ShareInvitation) {
        var fileWritten = false
        try {
            model.validateInvitationShareContext(effect.contextToken, effect.seatNumber, effect.tableId)
            val bytes = written { model.writeInvitationToFileDescriptor(effect.seatNumber, it, effect.tableId) }
            // Again before the file leaves: the table may have changed while it was written.
            model.validateInvitationShareContext(effect.contextToken, effect.seatNumber, effect.tableId)
            fileWritten = true
            post(RoundtableHostToPage.SaveFile(invitationShareFileName(effect.tableName, effect.seatNumber), bytes))
            model.invitationShareSheetOpened(effect.seatNumber, effect.tableId)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            println("RoundTable host: invitation export failed after fileWritten=$fileWritten (${failure::class.simpleName})")
            model.invitationShareFailed(effect.tableId, fileWritten = fileWritten)
        }
    }

    /** A Post-quantum table's watch-only file, offered as a download. Nothing reads it back. */
    private suspend fun saveWatchOnly(effect: RoundtableEffect.SaveWatchOnly) {
        try {
            val bytes = written { model.writeWatchOnlyToFileDescriptor(it, effect.tableId) }
            post(RoundtableHostToPage.SaveFile(effect.fileName, bytes))
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            println("RoundTable host: watch-only export failed (${failure::class.simpleName})")
            model.watchOnlyExportFailed()
        }
    }

    /** The browser can confirm the saved file only after the person selects it. */
    private suspend fun saveRecovery(effect: RoundtableEffect.SaveRecoveryArchive) {
        if (!model.isRecoveryExportCurrent(effect.tableId, effect.requestId)) return
        var request: Long? = null
        try {
            val bytes = written { model.writeRecoveryToFileDescriptor(it, effect.tableId, requestId = effect.requestId) }
            if (!model.isRecoveryExportCurrent(effect.tableId, effect.requestId)) return
            if (effect.selfCheck) {
                readBackRecovery(effect, bytes)
                return
            }
            val digest = hostSha256(bytes).toHexString()
            request = register(Choice.Recovery(effect, digest))
            post(RoundtableHostToPage.SaveFile(
                withFileSuffix(effect.fileName, ROUNDTABLE_TABLE_FILE_SUFFIX, ROUNDTABLE_INVITATION_FILE_SUFFIX),
                bytes, recoveryRequest = request))
        } catch (cancelled: CancellationException) {
            request?.let(choices::remove)
            model.recoveryExportCanceled(effect.tableId, requestId = effect.requestId)
            throw cancelled
        } catch (failure: Exception) {
            request?.let(choices::remove)
            model.recoveryExportFinished(false, effect.tableId, requestId = effect.requestId)
        }
    }

    /**
     * A FROST wallet activates once its recovery data reads back. The engine wrote [bytes] a moment
     * ago; hand the same bytes straight back to it. Nothing is offered to the person or the page.
     */
    private suspend fun readBackRecovery(effect: RoundtableEffect.SaveRecoveryArchive, bytes: ByteArray) {
        val handle = engineDepositFile(bytes)
        try {
            model.verifyRecoveryFromFileDescriptor(handle, effect.tableId, requestId = effect.requestId)
        } finally {
            engineRelease(handle)
        }
        model.recoveryExportFinished(true, effect.tableId, requestId = effect.requestId)
    }

    private suspend fun verifySavedRecovery(choice: Choice.Recovery, selected: ByteArray) {
        val effect = choice.effect
        if (!model.isRecoveryExportCurrent(effect.tableId, effect.requestId)) return
        if (hostSha256(selected).toHexString() != choice.digest) {
            model.recoveryExportFinished(false, effect.tableId, requestId = effect.requestId,
                notice = "That file does not match this download. Choose the saved copy or download a new one.")
            return
        }
        try {
            val handle = engineDepositFile(selected)
            try {
                model.verifyRecoveryFromFileDescriptor(handle, effect.tableId, requestId = effect.requestId)
            } finally {
                engineRelease(handle)
            }
            model.recoveryExportFinished(true, effect.tableId, requestId = effect.requestId)
        } catch (cancelled: CancellationException) {
            model.recoveryExportCanceled(effect.tableId, requestId = effect.requestId)
            throw cancelled
        } catch (failure: Exception) {
            model.recoveryExportFinished(false, effect.tableId, fileWritten = true, requestId = effect.requestId)
        }
    }

    /**
     * The developer log's matched history, offered as a download. The view model deletes the
     * engine's copies once this is finished, saved or not.
     */
    private fun saveDeveloperLog(effect: RoundtableEffect.SaveDeveloperLog) {
        var saved = false
        try {
            val bytes = developerLogExportBytes(effect.export, effect.format)
            post(RoundtableHostToPage.SaveFile("roundtable-log-${effect.export.highWater}.${effect.format.extension}", bytes))
            saved = true
        } catch (failure: Exception) {
            // A diagnostic export failure never changes wallet authority.
            println("RoundTable host: dev logs could not be offered for download (${failure::class.simpleName})")
        } finally {
            model.developerLogExportFinished(effect, saved)
        }
    }

    /**
     * The recovery file a person chose for a restore, as the desktop host treats a picked file:
     * checked by name and size, kept as a private copy until the words are typed.
     */
    private fun restoreChosen(name: String, bytes: ByteArray, request: Long) {
        when (openFileNameKind(name)) {
            OpenFileNameKind.Seat -> { model.invitationOpenedAsRestore(request); return }
            OpenFileNameKind.Other -> { model.restoreArchiveReadFailed(request); return }
            OpenFileNameKind.Table, OpenFileNameKind.Bin -> Unit
        }
        if (bytes.isEmpty()) { model.restoreArchiveReadFailed(request); return }
        if (bytes.size > ROUNDTABLE_TABLE_MAX_BYTES) { model.restoreArchiveTooLarge(request); return }
        var copy: java.io.File? = null
        try {
            val file = java.io.File(host.restoreStaging, "restore-${java.util.UUID.randomUUID()}$ROUNDTABLE_TABLE_FILE_SUFFIX").also { copy = it }
            java.nio.channels.FileChannel.open(file.toPath(), setOf(java.nio.file.StandardOpenOption.CREATE_NEW,
                java.nio.file.StandardOpenOption.WRITE)).use { channel ->
                val buffer = java.nio.ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
            // The view model owns the copy from here, and deletes it if the request is no longer wanted.
            model.attachRestoreArchive(file, name, bytes.size.toLong(), request)
        } catch (failure: Exception) {
            println("RoundTable host: the chosen recovery file could not be kept (${failure::class.simpleName})")
            copy?.let { runCatching { java.nio.file.Files.deleteIfExists(it.toPath()) } }
            model.restoreArchiveReadFailed(request)
        }
    }

    /** The invitation file a person chose, as the desktop host treats a picked file. */
    private suspend fun invitationChosen(name: String, bytes: ByteArray) {
        when (openFileNameKind(name)) {
            OpenFileNameKind.Table -> { model.tableFileOpenedAsInvitation(); return }
            OpenFileNameKind.Other -> { model.invitationReadFailed(); return }
            OpenFileNameKind.Bin -> if (looksLikeTableFilePrefix(bytes)) { model.tableFileOpenedAsInvitation(); return }
            OpenFileNameKind.Seat -> Unit
        }
        if (!model.tryStartInvitationImport(RoundtableInvitationSource.FILE)) return
        model.clearMessage()
        try {
            if (!InvitationImportPolicy.acceptsPickerMetadata(reportedMimeType = null, displayName = name, size = bytes.size.toLong())) {
                model.invitationReadFailed()
                return
            }
            val handle = engineDepositFile(bytes)
            try { model.importInvitationFromFileDescriptor(handle) } finally { engineRelease(handle) }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            println("RoundTable host: invitation import failed (${failure::class.simpleName})")
            model.invitationReadFailed()
        } finally {
            model.finishInvitationImport()
        }
    }

    /** How many of the page's actions have been applied (RoundtablePageRoundTrip). */
    private var applied = 0L

    /** One message from the page. */
    fun receive(text: String) {
        when (val message = RoundtablePageWire.decodeFromPage(text)) {
            is RoundtablePageToHost.Act -> {
                if (debug) println("RoundTable host takes: ${kind(message.action)}")
                try {
                    model.onAction(message.action)
                } finally {
                    // Said after the values this action changed: their senders were woken as the
                    // action set them, so they send first, and the page shows them all at once.
                    val count = ++applied
                    scope.launch { post(RoundtableHostToPage.Applied(count)) }
                }
            }
            RoundtablePageToHost.ProposalReturnFinished -> host.finishProposalReturn()
            is RoundtablePageToHost.FilePickerOpened -> {
                if (message.request >= 0 || message.request in choices) return
                choices[message.request] = when (message.purpose) {
                    RoundtableFilePurpose.INVITATION -> if (model.joinVisible.value) Choice.Invitation else return
                    RoundtableFilePurpose.RESTORE -> Choice.Restore(model.beginRestoreFileSelection() ?: return)
                }
            }
            is RoundtablePageToHost.Visible -> {
                // An invitation on screen admits whoever sees it: it leaves a page nobody is looking at.
                // So does the camera: a scanner nobody can see closes, as a minimized desktop window's does.
                if (!message.visible) {
                    model.maskRecoverySecrets()
                    invitationQr.close()
                    if (model.invitationScannerUiState.value != null) model.onAction(RoundtableAction.CloseInvitationScanner)
                }
                host.pageVisible(message.visible)
            }
            RoundtablePageToHost.NetworkRestored -> if (host.opening.value.opened) host.repository.onNetworkChanged()
            is RoundtablePageToHost.CanScanInvitation -> if (invitationScan.pageCanScan != message.available) {
                invitationScan.pageCanScan = message.available
                tellCapabilities()
            }
            is RoundtablePageToHost.InvitationScanState -> invitationScan.said(message.value)
            is RoundtablePageToHost.InvitationScanned -> invitationScan.scanned(message.bytes)
            is RoundtablePageToHost.InvitationQrShown -> invitationQr.shown(message.seatNumber, message.frameCount)
            is RoundtablePageToHost.InvitationQrFailed -> invitationQr.failed(message.seatNumber)
            is RoundtablePageToHost.RecoveryFileFailed -> {
                val choice = choices[message.request] as? Choice.Recovery ?: return
                choices.remove(message.request)
                val effect = choice.effect
                model.recoveryExportFinished(false, effect.tableId, requestId = effect.requestId)
            }
            is RoundtablePageToHost.FileChosen -> when (val choice = choices.remove(message.request)) {
                Choice.Invitation -> scope.launch { invitationChosen(message.name, message.bytes) }
                is Choice.Restore -> restoreChosen(message.name, message.bytes, choice.request)
                is Choice.Recovery -> scope.launch { verifySavedRecovery(choice, message.bytes) }
                null -> Unit
            }
            is RoundtablePageToHost.FileChoiceCanceled -> when (val choice = choices.remove(message.request)) {
                is Choice.Restore -> model.restoreArchivePickerCanceled(choice.request)
                is Choice.Recovery -> model.recoveryExportCanceled(choice.effect.tableId, requestId = choice.effect.requestId)
                else -> Unit
            }
        }
    }
}
