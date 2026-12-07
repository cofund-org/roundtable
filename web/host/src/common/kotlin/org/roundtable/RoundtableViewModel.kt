/*
 * Copyright 2026 Bitcoin MDK contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package org.roundtable

import kotlin.time.Duration.Companion.minutes
import kotlin.time.TimeMark
import kotlin.time.TimeSource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.yield
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

internal class RoundtableViewModel(
    private val repository: RoundtableRepository,
    private val activeCeremonyCoordinator: RoundtableActiveCeremonyCoordinator,
    private val mintSoftwareCustody: (() -> RoundtableSoftwareCustodyMint)? = null,
    private val softwareCustodyFromWords: ((List<String>) -> ByteArray)? = null,
    val canEditWalletRelays: Boolean = true,

) : ViewModel() {
    private val invitationImportRunning = AtomicBoolean(false)
    private val invitationSourceLedger = InvitationImportSourceLedger()
    @Volatile private var activeInvitationImport: InvitationImportSourceLedger.Ticket? = null
    val snapshot: StateFlow<RoundtableSnapshot> = repository.snapshots
    private val _presentedSnapshot = MutableStateFlow(repository.snapshots.value)
    /** Formation stays on screen until the recovery kit is ready; the live wallet is not shown first. */
    val presentedSnapshot: StateFlow<RoundtableSnapshot> = _presentedSnapshot.asStateFlow()
    private val workspace = (repository as? MultiTableRoundtableRepository)?.takeIf { it.supportsMultipleTables }
    private val _workspaceUiState = MutableStateFlow(RoundtableWorkspaceUiState(
        supportsMultipleTables = workspace?.supportsMultipleTables == true, memberLimit = workspace?.memberLimit ?: ROUNDTABLE_LOADED_TABLE_LIMIT))
    val workspaceUiState: StateFlow<RoundtableWorkspaceUiState> = _workspaceUiState.asStateFlow()
    private var routeInitialized = false
    private var createReturnTables = false
    private var joinReturnTables = false
    private var restoreReturnTables = false
    private var invitationReturnTables = false
    private var invitationOriginTable: String? = null
    private var reviewWasVisible = false
    private var routeGeneration = 0L
    private var recoveryGateGeneration = 0L
    private var recoveryCompletion: Any? = null
    private data class RecoveryGateOwner(val id: String, val engine: RoundtableRepository, val walletId: String)
    private var recoveryGateLoading: Pair<RecoveryGateOwner, Long>? = null
    private var recoveryGateWaiting: Pair<RecoveryGateOwner, Long>? = null
    private var confirmedRecoveryGate: Pair<RecoveryGateOwner, Long>? = null
    private var unreadableRecoveryGate: Pair<RecoveryGateOwner, Long>? = null
    private data class ProposalShortcut(val owner: RecoveryGateOwner, val route: Long, val motionId: String,
        val navigation: Long?)
    private var proposalShortcut: ProposalShortcut? = null
    private val tableMessages = mutableMapOf<String, String>()
    private val inFlightCommands = mutableSetOf<Pair<RoundtableRepository, String>>()

    private val _effects = MutableSharedFlow<RoundtableEffect>(extraBufferCapacity = 1)
    val effects: SharedFlow<RoundtableEffect> = _effects.asSharedFlow()

    private val _developerLogUiState = MutableStateFlow(RoundtableDeveloperLogUiState())
    val developerLogUiState: StateFlow<RoundtableDeveloperLogUiState> = _developerLogUiState.asStateFlow()
    private var developerLogJob: Job? = null
    private var developerLogResumed = true

    private val _message = MutableStateFlow<String?>(null)
    val message: StateFlow<String?> = _message.asStateFlow()

    private val _welcomeVisible = MutableStateFlow(false)
    val welcomeVisible: StateFlow<Boolean> = _welcomeVisible.asStateFlow()
    /** The founder is choosing a name and a quorum; nothing has been created yet. */
    private val _createVisible = MutableStateFlow(false)
    val createVisible: StateFlow<Boolean> = _createVisible.asStateFlow()
    /** The join screen is up: a file is about to be chosen, and none has been read. */
    private val _joinVisible = MutableStateFlow(false)
    val joinVisible: StateFlow<Boolean> = _joinVisible.asStateFlow()
    private val _restoreDraft = MutableStateFlow<RoundtableRestoreDraft?>(null)
    val restoreDraft: StateFlow<RoundtableRestoreDraft?> = _restoreDraft.asStateFlow()
    private var restoreArchiveFile: java.io.File? = null
    private var identifyingRestoreFile: Job? = null
    private val _recoveryKit = MutableStateFlow<RoundtableRecoveryKit?>(null)
    val recoveryKit: StateFlow<RoundtableRecoveryKit?> = _recoveryKit.asStateFlow()
    private val _settingsSeed = MutableStateFlow<RoundtableSettingsSeed?>(null)
    val settingsSeed: StateFlow<RoundtableSettingsSeed?> = _settingsSeed.asStateFlow()
    private val expectKitTables = mutableSetOf<String>()
    private var heldFormation: Pair<String, RoundtableSnapshot>? = null
    private var cachedKitTable: String? = null
    private var cachedKitEngine: RoundtableRepository? = null
    private var cachedKitWords: List<String>? = null
    private var cachedKitWordsReady = false
    private var externalRequestSequence = java.security.SecureRandom().nextLong().ushr(1)
    private fun nextExternalRequestId(): Long {
        externalRequestSequence = Math.addExact(externalRequestSequence, 1L)
        return externalRequestSequence
    }
    private data class RecoveryExportRequest(
        val id: Long,
        val engine: RoundtableRepository,
        val tableId: String?,
        val route: Long,
        val kit: Boolean,
        val previousBackupState: RoundtableFrostBackupState?,
        val unloadTarget: RoundtableTableMenu.Unload?,
    ) {
        // Set on the main dispatcher once the engine has checked this request's exact bytes.
        var verified = false
    }
    @Volatile private var pendingRecoveryExport: RecoveryExportRequest? = null
    private data class RestorePickerRequest(val id: Long, val workflow: Long)
    private var restoreWorkflow = 0L
    private var pendingRestorePicker: RestorePickerRequest? = null
    private var seedReadGeneration = 0L
    private val _invitationSource = MutableStateFlow(RoundtableInvitationSource.UNKNOWN)
    val invitationSource: StateFlow<RoundtableInvitationSource> = _invitationSource.asStateFlow()
    private val _invitationScannerUiState =
        MutableStateFlow<RoundtableInvitationScannerUiState?>(null)
    val invitationScannerUiState: StateFlow<RoundtableInvitationScannerUiState?> =
        _invitationScannerUiState.asStateFlow()
    private val _invitationQrUiState = MutableStateFlow<RoundtableInvitationQrUiState?>(null)
    val invitationQrUiState: StateFlow<RoundtableInvitationQrUiState?> =
        _invitationQrUiState.asStateFlow()
    private val _createForm = MutableStateFlow(RoundtableCreateForm())
    val createForm: StateFlow<RoundtableCreateForm> = _createForm.asStateFlow()

    private val _invitationNames = MutableStateFlow<Map<String, String>>(emptyMap())
    val invitationNames: StateFlow<Map<String, String>> = _invitationNames.asStateFlow()
    private val _walletRelaySavePending = MutableStateFlow(false)
    val walletRelaySavePending: StateFlow<Boolean> = _walletRelaySavePending.asStateFlow()

    private val _walletUiState = MutableStateFlow(RoundtableWalletUiState(
        walletId = (snapshot.value as? RoundtableSnapshot.Wallet)?.identity?.walletId))
    val walletUiState: StateFlow<RoundtableWalletUiState> = _walletUiState.asStateFlow()
    private class WalletOwner(val key: String, val walletId: String, val engine: RoundtableRepository,
        val durableCommandReceipts: Boolean, val durablePreparationReceipts: Boolean) {
        var ui = RoundtableWalletUiState(walletId = walletId)
        var navigation = 0L
            set(value) {
                field = value
                if (ui.leaveRequest != null) ui = ui.copy(leaveRequest = null)
            }
        var revision = 0L
        var preparation: PreparationRequest? = null
        var proposalQuery = 0L
        var observedProposalCollection: Long? = null
        var proposalJob: Job? = null
        var leaveDestination: RoundtableAction? = null
        var reviewJob: Job? = null
        var signatureCheckJob: Job? = null
        val nextSignatureChecks = mutableMapOf<String, TimeMark>()
        val overlapQueries = mutableMapOf<String, Long>()
        val overlapJobs = mutableMapOf<String, Job>()
        val operationIds = linkedMapOf<String, String>()
        val runningProposalIds = mutableSetOf<String>()
        var commandRecovery: Job? = null
        var commandHistoryRead = false
        var recoveryRetry: Job? = null
        var recoveryRetryIndex = 0
        var preparationRecovery: Job? = null
        var preparationOperationId: String? = null
        var preparationDraftRevision: Long? = null
        var interruptedForm: RoundtableSendDraft? = null
        @Volatile var attached = true
    }
    private val walletOwners = mutableMapOf<String, WalletOwner>()
    // The displayed wallet can outlive its permission to issue native commands during a tab return.
    private var displayedOwner: WalletOwner? = null
    private var visibleOwner: WalletOwner? = null

    private val unavailableSelectedEngine = UnavailableRoundtableRepository()

    /**
     * The one notice a poll does not clear: it says whose job this panel is showing, which stays
     * true for as long as that job is attached. Everything else a poll re-establishes.
     */

    private data class PreparationRequest(
        val id: String,
        val owner: WalletOwner,
        val draftRevision: Long,
        val navigationGeneration: Long,
        val routeGeneration: Long,
    )

    init {
        // A device job outlives the window that asked for it: the native owner is process-wide and
        // the device keeps working across a relaunch. Attaching it is a read — nothing here starts
        // or re-issues an operation — so the chip is back on screen without the device being asked
        // for anything. A job that already finished is left where it is.

        viewModelScope.launch {
            val contexts = workspace?.invitationContexts ?: kotlinx.coroutines.flow.flowOf(null)
            snapshot.combine(contexts) { current, context -> current to context }.collect { (it, context) ->
                if (_workspaceUiState.value.openInvitationContext != context)
                    _workspaceUiState.value = _workspaceUiState.value.copy(openInvitationContext = context)
                reconcileWalletUi()
                bindInvitationSource(it)
                if (workspace != null) {
                    val reviewVisible = it is RoundtableSnapshot.InvitationReview ||
                        (it is RoundtableSnapshot.Canceled && independentCancellation() != null)
                    if (reviewVisible && !reviewWasVisible) {
                        invitationReturnTables = _workspaceUiState.value.showTables
                        invitationOriginTable = workspace.selectedTableId.value
                        showTables(false)
                        routeGeneration++
                    } else if (!reviewVisible && reviewWasVisible) {
                        returnWhereInvitationOpened()
                    }
                    reviewWasVisible = reviewVisible
                }
                if (it is RoundtableSnapshot.InvitationReview ||
                    (it is RoundtableSnapshot.Canceled && independentCancellation() != null) || (workspace == null &&
                    (it is RoundtableSnapshot.Unavailable || it is RoundtableSnapshot.Canceled))) {
                    if (_invitationScannerUiState.value != null) {
                        _invitationScannerUiState.value = null
                        _effects.tryEmit(RoundtableEffect.CloseInvitationScanner)
                    }
                    _welcomeVisible.value = false
                    _createVisible.value = false
                    // The file the join screen asked for has been read; the decision it produced
                    // must never arrive behind that screen.
                    _joinVisible.value = false
                    cancelRestore()
                    dismissRecoveryOverlays()
                }
                updateDisplayedTable()
                recoveryKitAttempt { considerRecoveryKit(it) }
                // Storage may have yielded while selection or the snapshot changed.
                publishPresented()
            }
        }
        workspace?.let { owner ->
            viewModelScope.launch {
                owner.readyTableIds.collect { ready ->
                    recoveryGateWaiting?.let { (wallet, route) ->
                        if (wallet.id in ready) {
                            recoveryGateWaiting = null
                            if (ownsRecoveryView(wallet.id, wallet.engine, route)) restoreSelectedRecoveryGate()
                        }
                    }
                    reconcileWalletUi()
                    openSelectedShortcut()
                }
            }
            viewModelScope.launch {
                owner.tables.collect { tables ->
                    val selected = owner.selectedTableId.value
                    _workspaceUiState.value = _workspaceUiState.value.copy(tables = rowsForScreens(tables, selected),
                        selectedTableId = selected)
                    updateDisplayedTable()
                    routeOnFirstTables(owner)
                }
            }
            viewModelScope.launch {
                owner.selectedTableId.collect { id ->
                    _workspaceUiState.value = _workspaceUiState.value.copy(selectedTableId = id,
                        tables = rowsForScreens(owner.tables.value, id))
                    reconcileWalletUi()
                    routeOnFirstTables(owner)
                }
            }
        }
    }

    /**
     * The first screen, once the workspace has tables and has picked one (it publishes rows while
     * it opens them, before it restores the selection), unless the person has already gone
     * somewhere: the table opened last, as a tap on its row opens it but without closing an open
     * invitation, or the list if no table was opened last or it is gone.
     */
    private fun routeOnFirstTables(owner: MultiTableRoundtableRepository) {
        if (routeInitialized || owner.tables.value.isEmpty()) return
        val selected = owner.selectedTableId.value ?: return
        routeInitialized = true
        val reopen = selected == owner.lastOpenedTableId
        showTables(!reopen)
        if (reopen) restoreSelectedRecoveryGate()
    }

    private fun showTables(visible: Boolean) {
        _workspaceUiState.value = _workspaceUiState.value.copy(showTables = visible && workspace != null)
        updateDisplayedTable()
    }

    @Synchronized
    private fun bindInvitationSource(current: RoundtableSnapshot) {
        val review = current as? RoundtableSnapshot.InvitationReview
        _invitationSource.value =
            invitationSourceLedger.sourceFor(review?.facts?.attachmentDigest)
    }

    private fun selectedEngine(): RoundtableRepository {
        val owner = workspace ?: return repository
        val id = owner.selectedTableId.value ?: return repository
        // Catalog changes and its selection/projection flows are published separately. A pending
        // row can disappear between them; keep collectors alive without retargeting its commands.
        return owner.tableRepositoryOrNull(id) ?: unavailableSelectedEngine
    }

    /** OS menus use this too: callbacks are stamped before any coroutine or modal picker runs. */
    fun onTableAction(action: RoundtableAction) {
        val id = workspace?.selectedTableId?.value
        onAction(if (id == null || !action.tableScoped()) action else RoundtableAction.ForTable(id, action))
    }

    fun onAction(incoming: RoundtableAction) {
        try { performAction(incoming) } finally {
            // A selection can be equal to the current StateFlow value. Navigation still has
            // to restore that table's durable recovery gate before exposing wallet actions.
            if (incoming is RoundtableAction.SelectTable ||
                incoming == RoundtableAction.BackToWelcome || incoming == RoundtableAction.CancelRestore) {
                restoreSelectedRecoveryGate(retryUnreadable = incoming is RoundtableAction.SelectTable)
            }
            updateDisplayedTable()
        }
    }

    /**
     * A declined invitation stays open in the workspace and is shown over whichever table is
     * selected, until it is closed. The workspace says when it holds one open; the row check covers
     * the moment before that is published. A canceled row that is the selection, with no invitation
     * open, is that table's own screen. The two can look identical: a re-opened declined invitation
     * shows exactly what its saved canceled row shows.
     */
    private fun independentCancellation(): RoundtableSnapshot.Canceled? {
        val owner = workspace ?: return null
        val current = snapshot.value as? RoundtableSnapshot.Canceled ?: return null
        return current.takeIf { owner.openInvitationContext == it.cancellation.contextFingerprint ||
            owner.tables.value.firstOrNull { row -> row.id == owner.selectedTableId.value }?.snapshot != it }
    }

    /**
     * Closing an invitation returns to the route it was opened from, once. The snapshot collector
     * does it when it sees the close. A navigation that closed the invitation does it too, just
     * before its own route: a quick close can finish before the collector sees it, and a late
     * return would otherwise undo the route the person chose. Whichever runs first takes it.
     */
    private fun returnWhereInvitationOpened() {
        val owner = workspace ?: return
        val origin = invitationOriginTable ?: return
        invitationOriginTable = null
        if (owner.selectedTableId.value == origin && snapshot.value !is RoundtableSnapshot.Canceled) showTables(invitationReturnTables)
    }

    private fun updateDisplayedTable() {
        val owner = workspace ?: return
        val id = owner.selectedTableId.value
        val current = snapshot.value
        val independentDecision = current is RoundtableSnapshot.InvitationReview || independentCancellation() != null
        owner.setDisplayedTable(id.takeUnless {
            _developerLogUiState.value.visible || _workspaceUiState.value.showTables || _createVisible.value || _joinVisible.value ||
                _restoreDraft.value != null || _welcomeVisible.value || independentDecision
        })
        owner.setWalletOverviewVisible((_workspaceUiState.value.showTables || _workspaceUiState.value.activeMenu == RoundtableTableMenu.Switch) && !_developerLogUiState.value.visible &&
            !_createVisible.value && !_joinVisible.value && _restoreDraft.value == null && !_welcomeVisible.value && !independentDecision)
    }

    var pendingDeveloperLogExport: RoundtableEffect.SaveDeveloperLog? = null
        private set

    fun developerLogExportFinished(effect: RoundtableEffect.SaveDeveloperLog, saved: Boolean) {
        // A late chooser completion owns only its original export, never a newer chooser's state.
        if (pendingDeveloperLogExport === effect) {
            pendingDeveloperLogExport = null
            _developerLogUiState.value = _developerLogUiState.value.copy(exportPending = false,
                notice = if (saved) "Matched history exported with metadata." else "Export canceled or could not be saved.")
        }
        viewModelScope.launch(Dispatchers.IO) { deleteDeveloperLogExport(effect.export) }
    }

    private fun developerLogAction(command: RoundtableDeveloperLogCommand) {
        val current = _developerLogUiState.value
        if (command !is RoundtableDeveloperLogCommand.Open && !current.visible) return
        fun filter(query: RoundtableDeveloperLogQuery, debounce: Boolean = false) {
            _developerLogUiState.value = current.reset(query)
            readDeveloperLog(debounceMs = if (debounce) 250 else 0)
        }
        when (command) {
            RoundtableDeveloperLogCommand.Open -> {
                _developerLogUiState.value = current.reset()
                readDeveloperLog()
            }
            RoundtableDeveloperLogCommand.Close -> {
                developerLogJob?.cancel()
                _developerLogUiState.value = current.close()
            }
            is RoundtableDeveloperLogCommand.Filter -> filter(command.query, debounce = true)
            is RoundtableDeveloperLogCommand.Search -> filter(current.filter.copy(search = command.text.take(200).takeIf(String::isNotBlank)), debounce = true)
            is RoundtableDeveloperLogCommand.TimeRange -> {
                try {
                    require(command.since.length <= MAX_DEVELOPER_LOG_DATE_CHARS && command.until.length <= MAX_DEVELOPER_LOG_DATE_CHARS)
                    val since = command.since.trim().takeIf(String::isNotEmpty)?.let { input ->
                        parseDeveloperLogTime(input) { utc ->
                            val instant = java.time.Instant.parse(utc)
                            require(instant.epochSecond >= 0)
                            developerLogEpochMillis(instant.epochSecond.toULong(), instant.nano.toUInt())
                        }
                    }
                    val until = command.until.trim().takeIf(String::isNotEmpty)?.let { input ->
                        parseDeveloperLogTime(input) { utc ->
                            val instant = java.time.Instant.parse(utc)
                            require(instant.epochSecond >= 0)
                            developerLogEpochMillis(instant.epochSecond.toULong(), instant.nano.toUInt())
                        }
                    }
                    require(since == null || until == null || since <= until)
                    filter(current.filter.copy(sinceUnixMs = since, untilUnixMs = until))
                } catch (_: Exception) {
                    _developerLogUiState.value = current.copy(error = "Use UTC timestamps such as 2026-09-18T20:00:00Z or nonnegative Unix milliseconds, with the start before the end.")
                }
            }
            is RoundtableDeveloperLogCommand.Inspect ->
                _developerLogUiState.value = current.copy(inspectedKey = command.key?.takeIf { key -> current.entries.any { it.key == key } })
            is RoundtableDeveloperLogCommand.Related -> current.entries.firstOrNull { it.key == command.key }?.let { entry ->
                filter(RoundtableDeveloperLogQuery(tableContext = entry.tableContext,
                    operationId = (entry.rootOperationId ?: entry.operationId).takeIf { entry.txid == null },
                    txid = entry.txid))
            }
            is RoundtableDeveloperLogCommand.Pause -> {
                developerLogJob?.cancel()
                _developerLogUiState.value = if (command.value) current.copy(paused = true, loading = false, generation = current.generation + 1)
                else current.reset().copy(paused = false)
                if (!command.value) readDeveloperLog()
            }
            is RoundtableDeveloperLogCommand.Resumed -> {
                developerLogResumed = command.value
                if (!command.value) {
                    developerLogJob?.cancel()
                    _developerLogUiState.value = current.copy(loading = false, generation = current.generation + 1)
                } else if (!current.paused) readDeveloperLog()
            }
            RoundtableDeveloperLogCommand.Older -> {
                if (current.loading || current.nextBefore == null) return
                _developerLogUiState.value = current.copy(paused = true)
                readDeveloperLog(older = true)
            }
            RoundtableDeveloperLogCommand.Refresh -> {
                _developerLogUiState.value = current.reset()
                readDeveloperLog()
            }
            RoundtableDeveloperLogCommand.CopyVisible -> _effects.tryEmit(RoundtableEffect.CopyPlainText(
                "Dev logs", developerLogCopyText(current.entries)))
            is RoundtableDeveloperLogCommand.CopyEntry -> current.entries.firstOrNull { it.key == command.key }?.let {
                _effects.tryEmit(RoundtableEffect.CopyPlainText("Dev log entry", developerLogCopyText(listOf(it))))
            }
            is RoundtableDeveloperLogCommand.Capture -> {
                if (current.capturePending) return
                _developerLogUiState.value = current.copy(capturePending = true, error = null)
                viewModelScope.launch {
                    try {
                        val capture = repository.developerLogCapture(command.level, current.filter.tableContext, current.filter.categories)
                        _developerLogUiState.value = _developerLogUiState.value.copy(capture = capture, capturePending = false,
                            notice = if (capture.level == RoundtableDeveloperLogLevel.INFO) "Extra capture stopped. INFO and above remain enabled."
                            else "${capture.level.label} capture enabled for 10 minutes. Display filters have not changed.")
                        if (_developerLogUiState.value.visible) readDeveloperLog()
                    } catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) { _developerLogUiState.value = _developerLogUiState.value.copy(capturePending = false, error = "Diagnostic capture could not be changed.") }
                }
            }
            is RoundtableDeveloperLogCommand.Export -> {
                if (current.exportPending) return
                _developerLogUiState.value = current.copy(exportPending = true, error = null)
                viewModelScope.launch {
                    var owned: RoundtableDeveloperLogExport? = null
                    try {
                        owned = repository.developerLogExport(current.filter.withoutCursors())
                        if (command.format == RoundtableDeveloperLogFormat.BUNDLE) {
                            val snapshot = owned
                            owned = withContext(Dispatchers.IO) { bundleDeveloperLogExport(snapshot) }
                        }
                        val effect = RoundtableEffect.SaveDeveloperLog(owned, command.format)
                        pendingDeveloperLogExport = effect
                        _effects.emit(effect)
                    } catch (cancelled: CancellationException) {
                        owned?.let { withContext(NonCancellable + Dispatchers.IO) { deleteDeveloperLogExport(it) } }
                        throw cancelled
                    } catch (_: Exception) {
                        owned?.let { withContext(Dispatchers.IO) { deleteDeveloperLogExport(it) } }
                        _developerLogUiState.value = _developerLogUiState.value.copy(exportPending = false, error = "Matched history could not be exported.")
                    }
                }
            }
        }
    }

    /** Queries only the retained diagnostic journal; never a wallet projection or custody owner. */
    private fun readDeveloperLog(older: Boolean = false, debounceMs: Long = 0) {
        developerLogJob?.cancel()
        val previous = _developerLogUiState.value
        _developerLogUiState.value = previous.copy(loading = false, generation = previous.generation + 1)
        if (!developerLogResumed) return
        developerLogJob = viewModelScope.launch {
            if (debounceMs > 0) delay(debounceMs)
            do {
                val request = _developerLogUiState.value.request(older) ?: return@launch
                // A background read does not dismiss errors from newer user input.
                // Explicit filter changes and refresh already clear them through reset().
                _developerLogUiState.value = _developerLogUiState.value.copy(loading = true)
                try {
                    val page = withContext(Dispatchers.IO) { repository.developerLogPage(request.query) }
                    _developerLogUiState.value = _developerLogUiState.value.receive(request, page)
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) {
                    val current = _developerLogUiState.value
                    if (current.accepts(request)) _developerLogUiState.value = current.copy(loading = false, paused = true,
                        error = current.error ?: "Dev logs could not be read. Your wallet can continue running.")
                    return@launch
                }
                if (older || _developerLogUiState.value.paused) return@launch
                delay(1_000)
            } while (isActive && developerLogResumed && _developerLogUiState.value.visible)
        }
    }

    private var invitationNavigationPending = false

    private fun enterTableForm() {
        val state = _workspaceUiState.value
        _workspaceUiState.value = state.copy(entryOrigin = state.menus.ifEmpty { listOfNotNull(state.activeMenu) },
            menus = emptyList(), menuMessage = null)
    }

    private fun returnFromTableForm(collection: Boolean) {
        val state = _workspaceUiState.value
        _workspaceUiState.value = state.copy(menus = state.entryOrigin, entryOrigin = emptyList(), menuMessage = null)
        showTables(collection)
    }

    private fun handleWorkspaceMenu(action: RoundtableAction): Boolean {
        val state = _workspaceUiState.value
        val owner = workspace ?: return false
        if (state.unloading && (action is RoundtableAction.OpenTableMenu || action == RoundtableAction.CloseTableMenu ||
                action is RoundtableAction.ConfirmUnload || action is RoundtableAction.SelectTable || action is RoundtableAction.OpenTableMotion ||
                action == RoundtableAction.ShowTables || action == RoundtableAction.BackToWelcome || action == RoundtableAction.StartTable ||
                action == RoundtableAction.JoinTable || action == RoundtableAction.OpenRestore)) return true
        when (action) {
            is RoundtableAction.OpenTableMenu -> {
                if (_createForm.value.saving || _restoreDraft.value?.saving == true || _recoveryKit.value?.saving == true) return true
                _workspaceUiState.value = state.openMenu(action.menu)
            }
            RoundtableAction.CloseTableMenu -> {
                _workspaceUiState.value = state.closeMenu()
                if (state.showTables && !_workspaceUiState.value.showTables) restoreSelectedRecoveryGate()
            }
            is RoundtableAction.SaveRecoveryForUnload -> {
                val target = RoundtableTableMenu.Unload(action.tableId, action.revision)
                if (state.unloading || state.activeMenu != target ||
                    state.tables.none { it.id == action.tableId && it.loadRevision == action.revision && !it.recoveryFileVerified }) return true
                val engine = owner.tableRepositoryOrNull(action.tableId) ?: return true
                val wallet = engine.snapshots.value as? RoundtableSnapshot.Wallet ?: return true
                _workspaceUiState.value = state.copy(menuMessage = null)
                startRecoveryExport(engine, action.tableId, recoveryArchiveFileName(wallet.tableName, wallet.mySeatNumber, wallet.walletType),
                    null, unloadTarget = target)
            }
            is RoundtableAction.ConfirmUnload -> {
                val target = RoundtableTableMenu.Unload(action.tableId, action.revision)
                if (state.activeMenu != target || state.tables.none { it.id == action.tableId && it.loadRevision == action.revision }) return true
                _workspaceUiState.value = state.copy(unloading = true, menuMessage = null)
                viewModelScope.launch {
                    try {
                        owner.unloadTable(action.tableId, action.revision)
                        walletOwners.remove(action.tableId)?.let { old -> old.attached = false; cancelReviewQueries(old); cancelProposalQuery(old) }
                        val add = RoundtableTableMenu.MakeRoom in state.menus && _restoreDraft.value == null &&
                            !_createVisible.value && !_joinVisible.value && snapshot.value !is RoundtableSnapshot.InvitationReview
                        _workspaceUiState.value = _workspaceUiState.value.copy(unloading = false, menus = emptyList(),
                            menuMessage = null, showTables = false).let { if (add) it.openMenu(RoundtableTableMenu.Add) else it }
                        restoreSelectedRecoveryGate()
                    } catch (cancelled: CancellationException) { throw cancelled }
                    catch (failure: Exception) {
                        _workspaceUiState.value = _workspaceUiState.value.copy(
                            menuMessage = (failure as? RoundtableUnloadUnavailable)?.message ?: "The table could not be unloaded.")
                    } finally {
                        _workspaceUiState.value = _workspaceUiState.value.copy(unloading = false)
                        updateDisplayedTable()
                    }
                }
            }
            else -> return false
        }
        return true
    }

    private fun performAction(incoming: RoundtableAction) {
        if (handleWorkspaceMenu(incoming)) return
        if (_workspaceUiState.value.menus.isNotEmpty() && (incoming is RoundtableAction.SelectTable ||
                incoming is RoundtableAction.OpenTableMotion || incoming is RoundtableAction.DeveloperLog || incoming == RoundtableAction.ReexportRecoveryKit)) {
            _workspaceUiState.value = _workspaceUiState.value.copy(menus = emptyList(), menuMessage = null)
        }
        if (incoming is RoundtableAction.DeveloperLog) {
            developerLogAction(incoming.command)
            return
        }
        if (_developerLogUiState.value.visible) {
            if (incoming == RoundtableAction.BackToWelcome) {
                developerLogAction(if (_developerLogUiState.value.inspectedKey != null) RoundtableDeveloperLogCommand.Inspect(null) else RoundtableDeveloperLogCommand.Close)
                return
            }
            if (incoming == RoundtableAction.ShowTables || incoming is RoundtableAction.SelectTable ||
                incoming is RoundtableAction.OpenTableMotion || incoming == RoundtableAction.StartTable ||
                incoming == RoundtableAction.JoinTable || incoming == RoundtableAction.OpenRestore) {
                developerLogAction(RoundtableDeveloperLogCommand.Close)
            } else return // A callback from a covered table cannot issue a wallet command.
        }
        routeInitialized = true
        if (invitationNavigationPending) return
        val invitation = snapshot.value as? RoundtableSnapshot.InvitationReview
        val declined = independentCancellation()
        if (workspace != null && (invitation != null || declined != null) && (incoming == RoundtableAction.ShowTables ||
                incoming is RoundtableAction.SelectTable || incoming is RoundtableAction.OpenTableMotion ||
                incoming == RoundtableAction.StartTable ||
                incoming == RoundtableAction.JoinTable || incoming == RoundtableAction.OpenRestore)) {
            if (invitation?.saving == true) return
            invitationNavigationPending = true
            // Navigation dismisses review only; it never accepts or rejects an invitation.
            // Close first, since invitation review otherwise outranks workspace navigation. A
            // declined invitation is still open in the workspace, so it outranks it the same way.
            launchCommand("The invitation could not be closed. Try again.", ownsTableMessage = false,
                onFinished = { invitationNavigationPending = false },
                onSuccess = {
                    invitationNavigationPending = false
                    if (snapshot.value !is RoundtableSnapshot.InvitationReview && independentCancellation() == null) {
                        returnWhereInvitationOpened()
                        onAction(incoming)
                    }
                }) {
                if (invitation != null) repository.closeInvitation(invitation.facts.reviewId)
                else repository.dismissCancellation(checkNotNull(declined).cancellation.contextFingerprint)
            }
            return
        }
        val action: RoundtableAction
        val engine: RoundtableRepository
        val targetTableId: String?
        if (incoming is RoundtableAction.ForTable) {
            if (workspace == null || workspace.selectedTableId.value != incoming.tableId ||
                _workspaceUiState.value.showTables || _createVisible.value || _joinVisible.value ||
                _restoreDraft.value != null ||
                snapshot.value is RoundtableSnapshot.InvitationReview || incoming.action is RoundtableAction.ForTable) return
            action = incoming.action
            targetTableId = incoming.tableId
            engine = workspace.tableRepository(incoming.tableId)
        } else {
            action = incoming
            targetTableId = workspace?.selectedTableId?.value
            engine = selectedEngine()
        }
        val opening = snapshot.value as? RoundtableSnapshot.Opening
        if (opening != null && action.tableScoped() && action != RoundtableAction.BackToWelcome) {
            if (action == RoundtableAction.RetryOpenTable && !opening.waiting) {
                _message.value = null
                launchCommand("The saved table could not be opened. Try again.",
                    coalesce = engine to "saved-table-open", command = engine::resume)
            }
            return
        }
        if (snapshot.value is RoundtableSnapshot.SetupPending && action.tableScoped() &&
            action != RoundtableAction.BackToWelcome && action != RoundtableAction.ResumeTable) return
        if (action == RoundtableAction.RetryOpenTable && unreadableRecoveryGate?.let { (owner, route) ->
                ownsRecoveryView(owner.id, owner.engine, route) && owner.engine === engine &&
                    (engine.snapshots.value as? RoundtableSnapshot.Wallet)?.identity?.walletId == owner.walletId
            } == true) {
            if (recoveryGateLoading == null) restoreSelectedRecoveryGate(retryUnreadable = true)
            return
        }
        if ((_recoveryKit.value != null || _presentedSnapshot.value !is RoundtableSnapshot.Wallet) &&
            engine.snapshots.value is RoundtableSnapshot.Wallet &&
            action.tableScoped() && action != RoundtableAction.BackToWelcome) return
        if (confirmDraftDeparture(action, engine)) return
        if (handleRestore(action)) return
        if (handleRecoveryKit(action, engine, targetTableId)) return
        when (action) {
            RoundtableAction.ShowTables -> {
                if (workspace == null || _createForm.value.saving || _restoreDraft.value?.saving == true ||
                    _recoveryKit.value?.saving == true) return
                displayedOwner?.let { it.navigation++; cancelReviewQueries(it) }
                routeGeneration++
                _welcomeVisible.value = false
                _createVisible.value = false
                _joinVisible.value = false
                cancelRestore()
                dismissRecoveryOverlays()
                _message.value = null
                showTables(true)
                return
            }
            is RoundtableAction.SelectTable -> {
                if (workspace == null || _createForm.value.saving || _restoreDraft.value?.saving == true ||
                    _recoveryKit.value?.saving == true ||
                    workspace.tables.value.none { it.id == action.tableId }) return
                displayedOwner?.let { it.navigation++; cancelReviewQueries(it) }
                routeGeneration++
                workspace.selectTable(action.tableId)
                showTables(false)
                _welcomeVisible.value = false
                _createVisible.value = false
                _joinVisible.value = false
                cancelRestore()
                if (_recoveryKit.value?.tableId != action.tableId) dismissRecoveryOverlays()
                _message.value = tableMessages[action.tableId]
                reconcileWalletUi()
                return
            }
            is RoundtableAction.OpenTableMotion -> {
                if (workspace == null) return
                val wallet = workspace.tables.value.firstOrNull { it.id == action.tableId }?.snapshot as? RoundtableSnapshot.Wallet ?: return
                onAction(RoundtableAction.SelectTable(action.tableId))
                if (workspace.selectedTableId.value != action.tableId || _workspaceUiState.value.showTables) return
                val owner = RecoveryGateOwner(action.tableId, selectedEngine(), wallet.identity.walletId)
                val navigation = visibleOwner?.takeIf { it.engine === owner.engine && it.walletId == owner.walletId }?.navigation
                proposalShortcut = ProposalShortcut(owner, routeGeneration, action.motionId, navigation)
                openSelectedShortcut()
                return
            }
            else -> Unit
        }
        reconcileWalletUi()
        // Admit callbacks before the general Welcome handling: hidden wallet callbacks must
        // neither dismiss the overlay nor act on a replacement wallet.
        when (action) {
            is RoundtableAction.SelectProposalPreview -> {
                if (visibleWallet(action.walletId) == null || _walletUiState.value.page != RoundtableWalletPage.NONE ||
                    _walletUiState.value.browseProposals || action.index !in 0..7) return
                updateWalletUi { it.copy(proposalAnchorId = action.motionId, proposalAnchorIndex = action.index) }
                return
            }
            is RoundtableAction.ReviewReplacement -> {
                val wallet = visibleWallet(action.walletId) ?: return
                val owner = visibleOwner ?: return
                val next = owner.ui.openReplacement(wallet, action) ?: return
                cancelReviewQueries(owner)
                owner.navigation++
                owner.revision++
                owner.ui = next
                publishOwner(owner)
                recoverPreparations(owner)
                return
            }
            is RoundtableAction.OpenWalletPage -> {
                val wallet = visibleWallet(action.walletId) ?: return
                if (wallet.selectedTab != WalletTab.WALLET || _walletUiState.value.page !in setOf(RoundtableWalletPage.NONE, RoundtableWalletPage.REVIEW) ||
                    action.page !in setOf(RoundtableWalletPage.SEND, RoundtableWalletPage.RECEIVE)) return
                closeExpandedProposal()
                visibleOwner?.let {
                    it.navigation++
                    if (it.ui.replacementDraft != null) it.revision++
                }
                updateWalletUi { it.copy(page = action.page, activityId = null, replacementDraft = null) }
                if (action.page == RoundtableWalletPage.SEND) visibleOwner?.let(::recoverPreparations)
                return
            }
            RoundtableAction.RetryPreparationRecovery -> {
                visibleOwner?.let(::recoverPreparations)
                return
            }
            is RoundtableAction.OpenActivity -> {
                val wallet = visibleWallet(action.walletId) ?: return
                if (wallet.selectedTab != WalletTab.WALLET || _walletUiState.value.browseProposals) return
                if (_walletUiState.value.page !in setOf(RoundtableWalletPage.NONE, RoundtableWalletPage.REVIEW, RoundtableWalletPage.ACTIVITY)) return
                if (wallet.recentTransactions.none { it.transactionId == action.transactionId }) return
                closeExpandedProposal()
                visibleOwner?.let { it.navigation++ }
                updateWalletUi { it.copy(page = RoundtableWalletPage.ACTIVITY, activityId = action.transactionId,
                    openingActivity = wallet.transactions?.firstOrNull { tx -> tx.transactionId == action.transactionId }) }
                return
            }
            is RoundtableAction.BackToWallet -> {
                if (presentedWallet(action.walletId) == null || _walletUiState.value.page == RoundtableWalletPage.NONE) return
                if (_walletUiState.value.page == RoundtableWalletPage.REVIEW) engine.closeMotion()
                dismissWalletPage()
                engine.selectTab(WalletTab.WALLET)
                return
            }
            is RoundtableAction.EditSendDraft -> {
                if (visibleWallet(action.walletId) == null || _walletUiState.value.page != RoundtableWalletPage.SEND ||
                    visibleOwner?.preparation != null) return
                val current = _walletUiState.value
                val restoreId = action.restoreOperationId
                if (restoreId != null) {
                    val owner = visibleOwner ?: return
                    if (!restoreId.matches(Regex("[0-9a-f]{64}")) || !owner.durablePreparationReceipts ||
                        current.activeSendDraft != RoundtableSendDraft() || current.preparingPayment ||
                        current.preparationRecoveryPending || current.recoveredPreparationId != null ||
                        owner.preparationOperationId?.let { it != restoreId } == true) return
                    owner.preparationOperationId = restoreId
                    owner.preparationDraftRevision = owner.revision
                    owner.interruptedForm = action.draft
                    recoverPreparations(owner)
                    return
                }
                visibleOwner?.let { it.revision++ }
                updateWalletUi { it.editActiveSendDraft(action.draft) }
                return
            }
            is RoundtableAction.PreparePayment -> { preparePayment(action); return }
            else -> Unit
        }
        if (_createForm.value.saving && action in listOf(RoundtableAction.StartTable, RoundtableAction.JoinTable,
                RoundtableAction.OpenRestore, RoundtableAction.SubmitCreateTable,
                RoundtableAction.BackToWelcome, RoundtableAction.SelectInvitation)) return
        if (_createForm.value.saving && (action is RoundtableAction.CreateTable || action is RoundtableAction.EditCreateDraft)) return
        if (_walletRelaySavePending.value && (action is RoundtableAction.CreateTable ||
                action == RoundtableAction.StartTable || action == RoundtableAction.JoinTable ||
                action == RoundtableAction.OpenRestore ||
                action == RoundtableAction.SelectInvitation || action is RoundtableAction.ConfigureWalletRelays)) return
        val unavailable = snapshot.value as? RoundtableSnapshot.Unavailable
        if (unavailable != null && !(workspace != null && (action == RoundtableAction.StartTable ||
                action == RoundtableAction.JoinTable || action == RoundtableAction.OpenRestore ||
                action == RoundtableAction.SelectInvitation || _createVisible.value || _joinVisible.value ||
                _restoreDraft.value != null))) {
            _welcomeVisible.value = false
            _createVisible.value = false
            _joinVisible.value = false
            cancelRestore()
            _message.value = null
            if (action == RoundtableAction.RetryOpenTable && unavailable.retryAvailable) {
                launchCommand("The saved table could not be opened", command = engine::resume)
            }
            return
        }
        if (action == RoundtableAction.BackToWelcome) {
            seedReadGeneration++
            if (_settingsSeed.value != null) {
                _settingsSeed.value = null
                return
            }
            if (_recoveryKit.value != null) {
                if (_recoveryKit.value?.saving == true) return
                if (workspace != null) {
                    routeGeneration++
                    dismissRecoveryOverlays()
                    showTables(_workspaceUiState.value.tables.isNotEmpty())
                    return
                }
                if (_recoveryKit.value?.canOpenWallet == true) {
                    openFormedWallet(engine)
                    return
                }
                return
            }
            if (workspace != null) {
                routeGeneration++
                _message.value = null
                if (_joinVisible.value) {
                    _joinVisible.value = false
                    returnFromTableForm(joinReturnTables)
                } else if (_restoreDraft.value != null) {
                    if (_restoreDraft.value?.saving == true) return
                    cancelRestore()
                    returnFromTableForm(restoreReturnTables)
                } else if (_createVisible.value) {
                    _createVisible.value = false
                    returnFromTableForm(createReturnTables)
                } else if (snapshot.value is RoundtableSnapshot.InvitationReview) {
                    val review = snapshot.value as RoundtableSnapshot.InvitationReview
                    if (!review.saving) onAction(RoundtableAction.CloseInvitation(review.facts.reviewId))
                } else {
                    onAction(RoundtableAction.ShowTables)
                }
                return
            }
            dismissWalletPage(returnHome = true)
            _message.value = null
            _createVisible.value = false
            _joinVisible.value = false
            if (_restoreDraft.value != null) {
                if (_restoreDraft.value?.saving == true) return
                cancelRestore()
                _welcomeVisible.value = true
                return
            }
            when (val current = snapshot.value) {
                is RoundtableSnapshot.InvitationReview -> {
                    if (!current.saving) onAction(RoundtableAction.CloseInvitation(current.facts.reviewId))
                    return
                }
                is RoundtableSnapshot.Canceled -> {
                    onAction(RoundtableAction.DismissCancellation(current.cancellation.contextFingerprint))
                    return
                }
                else -> Unit
            }
            _welcomeVisible.value = true
            return
        }
        if (action == RoundtableAction.ResumeTable) {
            dismissWalletPage(returnHome = true)
            _welcomeVisible.value = false
            _message.value = null
            return
        }
        if (_welcomeVisible.value) {
            // A stale creation callback cannot replace or masquerade as the saved table.
            if (action is RoundtableAction.CreateTable) {
                return
            }
            _welcomeVisible.value = false
        }
        _message.value = null
        when (action) {

            RoundtableAction.BackToWelcome -> Unit
            RoundtableAction.ResumeTable -> Unit
            RoundtableAction.RetryOpenTable -> launchCommand("The saved table could not be opened", command = engine::resume)
            is RoundtableAction.ApproveFormation -> launchCommand("Wallet setup could not be approved",
                coalesce = engine to "setup-approval:${action.candidateId}", keepsAutomaticWorkActive = true) {
                engine.approveFormation(action.candidateId)
            }
            RoundtableAction.RejectFormation -> launchCommand("Wallet setup could not be refused", keepsAutomaticWorkActive = true) {
                engine.rejectFormation()
            }
            RoundtableAction.RetryFormation -> launchCommand(
                "Table updates could not be retried",
                command = engine::retryFormation,
                keepsAutomaticWorkActive = true,
            )
            RoundtableAction.StartTable -> {
                enterTableForm()
                createReturnTables = _workspaceUiState.value.showTables
                routeGeneration++
                _createVisible.value = true
                _joinVisible.value = false
                cancelRestore()
                dismissRecoveryOverlays()
                _welcomeVisible.value = false
                showTables(false)
            }
            // UI-local routing, exactly like StartTable: it opens a screen and calls no engine.
            // `joinReturnTables` is what sends the Tables entry point back to Tables.
            RoundtableAction.JoinTable -> {
                enterTableForm()
                joinReturnTables = _workspaceUiState.value.showTables
                routeGeneration++
                _joinVisible.value = true
                _createVisible.value = false
                cancelRestore()
                dismissRecoveryOverlays()
                _welcomeVisible.value = false
                showTables(false)
            }
            is RoundtableAction.EditCreateDraft -> {
                _createForm.value = _createForm.value.edited(action.draft)

            }
            RoundtableAction.SubmitCreateTable -> {
                val previous = _createForm.value
                _createForm.value = previous.submitted()
                if (previous.canCreate) onAction(RoundtableAction.CreateTable(previous.draft.copy(
                    initialMemberName = optionalInitialMemberName(previous.draft.initialMemberName))))
            }
            is RoundtableAction.EditInvitationName -> {
                val review = snapshot.value as? RoundtableSnapshot.InvitationReview
                if (review != null && !review.saving && review.facts.localDecision == RoundtableInvitationLocalDecision.UNDECIDED &&
                    action.draftKey == review.facts.draftKey) {
                    // Keep a small process-local draft set. No invitation capabilities are stored here.
                    _invitationNames.value = (_invitationNames.value - action.draftKey).entries.toList().takeLast(31)
                        .associate { it.toPair() } + (action.draftKey to action.name)
                }
            }
            is RoundtableAction.CreateTable -> {
                if (tableNameProblem(action.draft.name) != null || initialMemberNameProblem(action.draft.initialMemberName) != null) return
                if (mintSoftwareCustody != null && !offerMintedSoftwareCustody()) return

                commitCreateTable(action.draft)
            }
            is RoundtableAction.ConfigureWalletRelays -> {
                if (!canEditWalletRelays) {
                    _message.value = "This app uses fixed relays."
                    return
                }
                _walletRelaySavePending.value = true
                launchCommand(
                    fallbackMessage = "Relays could not be changed",
                    ownsTableMessage = incoming is RoundtableAction.ForTable,
                    onFinished = { _walletRelaySavePending.value = false },
                ) { (if (incoming is RoundtableAction.ForTable) engine else repository).configureWalletRelays(action.relayUrls) }
            }
            RoundtableAction.SelectInvitation -> _effects.tryEmit(RoundtableEffect.OpenInvitationPicker)
            RoundtableAction.OpenInvitationScanner -> {
                if (!_joinVisible.value || _workspaceUiState.value.hasInvitationDecision(snapshot.value)) return
                _invitationScannerUiState.value = RoundtableInvitationScannerUiState()
                _effects.tryEmit(RoundtableEffect.OpenInvitationScanner)
            }
            RoundtableAction.CloseInvitationScanner -> {
                _invitationScannerUiState.value = null
                _effects.tryEmit(RoundtableEffect.CloseInvitationScanner)
            }
            is RoundtableAction.AcceptInvitation -> {
                if ((repository to "accept-invitation:${action.reviewId}") in inFlightCommands ||
                    (snapshot.value as? RoundtableSnapshot.InvitationReview)?.facts?.reviewId != action.reviewId) return
                if (mintSoftwareCustody != null && !offerMintedSoftwareCustody()) return

                commitAcceptInvitation(action)
            }
            is RoundtableAction.RejectInvitation -> launchCommand(
                "The invitation decision could not be saved. Open the review again to reconcile it.",
                ownsTableMessage = false,
                keepsAutomaticWorkActive = true,
            ) { repository.rejectInvitation(action.reviewId) }
            is RoundtableAction.CloseInvitation -> launchCommand("The invitation review could not be closed", ownsTableMessage = false) {
                repository.closeInvitation(action.reviewId)
            }
            // Canceled-invitation commands run on the invitation owner (the workspace when there is
            // one), never on whichever wallet happens to be selected underneath.
            // Done is navigation, not deletion: with several tables it then goes to Tables exactly as
            // All tables does, which also clears a recovery gate the wallet underneath brought back.
            is RoundtableAction.DismissCancellation -> launchCommand("The canceled table could not be dismissed",
                ownsTableMessage = false, onSuccess = {
                    if (workspace != null) {
                        returnWhereInvitationOpened()
                        onAction(RoundtableAction.ShowTables)
                    }
                }) { repository.dismissCancellation(action.contextFingerprint) }
            is RoundtableAction.StartNewTable -> {
                val canceled = when (val current = snapshot.value) {
                    is RoundtableSnapshot.Canceled -> current.cancellation
                    is RoundtableSnapshot.Welcome -> current.canceledAttempts.firstOrNull { it.contextFingerprint == action.contextFingerprint }
                    else -> null
                }
                // With several tables this closes the declined invitation, then takes the New table
                // route with the canceled table's shape. A single table retires its attempt natively.
                launchCommand("A new table could not be started", ownsTableMessage = false, onSuccess = {
                    _createForm.value = RoundtableCreateForm(RoundtableTableDraft(
                        canceled?.tableName.orEmpty(),
                        canceled?.let { RoundtableQuorum.from(it.participantCount ?: 0, it.threshold ?: 0) } ?: RoundtableQuorum.DEFAULT,
                        canceled?.initialMemberName))
                    if (workspace != null) {
                        // Back from Create then returns where the invitation was opened.
                        returnWhereInvitationOpened()
                        onAction(RoundtableAction.StartTable)
                    } else {
                        _welcomeVisible.value = false
                        _createVisible.value = true
                        _joinVisible.value = false
                        cancelRestore()
                    }
                }) { repository.startNewTable(action.contextFingerprint) }
            }
            is RoundtableAction.ViewCancellation -> launchCommand("The canceled table could not be opened", ownsTableMessage = false) {
                repository.viewCancellation(action.contextFingerprint)
            }
            is RoundtableAction.RetryCancellation -> launchCommand("Cancellation delivery could not be retried",
                keepsAutomaticWorkActive = true, ownsTableMessage = false) {
                repository.retryCancellation(action.contextFingerprint)
            }
            is RoundtableAction.ShareInvitation ->
                _effects.tryEmit(invitationShareRequest(action.seatNumber, targetTableId, engine))
            is RoundtableAction.OpenInvitationQr -> {
                _invitationQrUiState.value = RoundtableInvitationQrUiState(action.seatNumber)
                _effects.tryEmit(
                    RoundtableEffect.OpenInvitationQr(
                        action.seatNumber,
                        engine.invitationShareContext(),
                        targetTableId,
                    ),
                )
            }
            RoundtableAction.CloseInvitationQr -> {
                _invitationQrUiState.value = null
                _effects.tryEmit(RoundtableEffect.CloseInvitationQr)
            }
            is RoundtableAction.MarkInvitationQrShared -> {
                _effects.tryEmit(
                    RoundtableEffect.MarkInvitationQrShared(
                        action.seatNumber,
                        engine.invitationShareContext(),
                        targetTableId,
                    ),
                )
            }
            is RoundtableAction.SelectTab -> {
                val owner = displayedOwner
                val members = (engine.snapshots.value as? RoundtableSnapshot.Wallet)?.selectedTab == WalletTab.TABLE
                val tab = if (action.tab == WalletTab.MOTIONS) WalletTab.WALLET else action.tab
                if (owner?.ui?.page == RoundtableWalletPage.REVIEW) {
                    if (engine is RoundtableReviewNavigation) engine.selectTabKeepingReview(tab) else engine.selectTab(tab)
                }
                else {
                    if (!(members && owner?.ui?.page == RoundtableWalletPage.ACTIVITY)) dismissWalletPage()
                    engine.selectTab(tab)
                }
            }
            is RoundtableAction.DeveloperLog, is RoundtableAction.SelectProposalPreview,
            is RoundtableAction.OpenWalletPage, is RoundtableAction.OpenActivity, is RoundtableAction.BackToWallet,
            is RoundtableAction.EditSendDraft, is RoundtableAction.PreparePayment, is RoundtableAction.ReviewReplacement,
            RoundtableAction.ShowTables, is RoundtableAction.SelectTable,
            is RoundtableAction.OpenTableMenu, RoundtableAction.CloseTableMenu, is RoundtableAction.ConfirmUnload, is RoundtableAction.SaveRecoveryForUnload,
            is RoundtableAction.OpenTableMotion, is RoundtableAction.ForTable -> Unit
            RoundtableAction.SyncWallet -> launchCommand(
                fallbackMessage = "The wallet could not be synced",
                command = engine::refreshWallet,
                coalesce = engine to "wallet-refresh",
            )
            RoundtableAction.RetryWalletUpdates -> launchCommand(
                fallbackMessage = "Wallet updates could not be resumed",
                command = engine::retryWalletUpdates,
                coalesce = engine to "wallet-refresh",
            )
            is RoundtableAction.OpenMotion -> openProposal(action.motionId)
            RoundtableAction.CloseMotion -> {
                engine.closeMotion()
                dismissWalletPage()
                engine.selectTab(WalletTab.WALLET)
            }
            is RoundtableAction.ResolveLeavePayment -> {
                val owner = displayedOwner ?: return
                if (action.remove && (owner !== visibleOwner || action.leaveWithDraft)) return
                val request = owner.ui.leaveRequest?.takeIf { it.requestId == action.requestId } ?: return
                owner.ui = owner.ui.copy(leaveRequest = null)
                publishOwner(owner)
                val detail = visibleWallet(owner.walletId)?.selectedMotion
                if (action.remove && (detail?.summary?.id != request.motionId || detail.incarnation != request.incarnation || !detail.canDiscard)) return
                val destination = owner.leaveDestination
                owner.leaveDestination = null
                if (!action.remove) {
                    if (action.leaveWithDraft) {
                        owner.engine.closeMotion()
                        dismissWalletPage()
                        if (destination != null && destination != RoundtableAction.CloseMotion) performAction(destination)
                    }
                    return
                }
                if (detail == null || detail.summary.id != request.motionId || detail.incarnation != request.incarnation) return
                if (!detail.summary.isPrivateDraft || !detail.canDiscard) {
                    _message.value = "This payment cannot be removed in its current state."
                    return
                }
                // An ordinary refresh can renew review authority while the person reads the dialog.
                // The native discard is conditional on this exact preparation and its incarnation.
                proposalOperation(request.motionId, detail.authorityFingerprint,
                    "This payment could not be removed. It may have been approved or shared.", "leave", destination) { repository, _, _ ->
                    repository.discardPreparation(request.motionId, request.incarnation)
                }
            }
            is RoundtableAction.ApproveAndSignMotion -> proposalOperation(action.motionId, action.authorityFingerprint,
                "The proposal could not be signed. Reopen its review and try again.", "sign") { owner, operation, tracked ->
                owner.runProposalCommand(operation, RoundtableProposalCommand(RoundtableProposalCommandKind.APPROVE, action.motionId, action.authorityFingerprint, action.acknowledgement), tracked)
            }
            is RoundtableAction.DeclineMotion -> proposalOperation(action.motionId, action.authorityFingerprint,
                "The decline could not be saved. Reopen the proposal to check its state.", "decline") { owner, operation, _ ->
                owner.runProposalCommand(operation, RoundtableProposalCommand(RoundtableProposalCommandKind.DECLINE, action.motionId, action.authorityFingerprint))
            }
            is RoundtableAction.ScanRecoveryWallet -> scanRecoveryWallet(action.stopGap)
            is RoundtableAction.ResumeMotion -> proposalOperation(action.motionId, action.authorityFingerprint,
                "Sending could not be resumed. Reopen its review and try again.", "resume") { owner, operation, _ ->
                owner.runProposalCommand(operation, RoundtableProposalCommand(RoundtableProposalCommandKind.RESUME, action.motionId, action.authorityFingerprint, action.acknowledgement))
            }
            is RoundtableAction.DiscardPreparation -> proposalOperation(action.motionId,
                (engine.snapshots.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.authorityFingerprint,
                "This draft could not be discarded. It may have been approved or shared.", "discard") { owner, _, _ ->
                owner.discardPreparation(action.motionId, action.incarnation)
            }
            is RoundtableAction.StopPaymentWork -> proposalOperation(action.motionId,
                (engine.snapshots.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.authorityFingerprint,
                "This device could not stop working on the payment. Reopen it to check its state.", "stop") { owner, _, _ ->
                owner.stopPaymentWork(action.motionId)
            }
            is RoundtableAction.AcknowledgeProposalClosures -> launchCommand("The notice could not be dismissed") {
                engine.acknowledgeProposalClosures(action.highWater)
            }
            is RoundtableAction.LoadProposalOverlaps -> loadProposalOverlaps(action.motionId, action.reset)
            RoundtableAction.OpenRestore, RoundtableAction.PickRestoreFile, is RoundtableAction.EditRestoreWords, RoundtableAction.SubmitRestore, RoundtableAction.CancelRestore, is RoundtableAction.ClearMatchedRestoreFile, RoundtableAction.RevealRecoveryWords, RoundtableAction.ConfirmRecoveryWords, RoundtableAction.SaveRecoveryFile, RoundtableAction.CopyRecoveryDescriptor, RoundtableAction.OpenFormedWallet, RoundtableAction.ReexportRecoveryKit, RoundtableAction.RevealSettingsSeed, RoundtableAction.ConfirmSettingsSeedReveal, RoundtableAction.CloseSettingsSeed, RoundtableAction.CopyCoinEscapeDescriptor -> Unit
            RoundtableAction.BrowseProposals -> {
                dismissWalletPage()
                updateWalletUi { it.copy(browseProposals = true, browseDismissedProposals = false) }
                loadProposalPage(reset = true)
            }
            RoundtableAction.ShowDismissedProposals -> {
                closeExpandedProposal()
                visibleOwner?.let(::cancelProposalQuery)
                updateWalletUi { it.copy(browseProposals = true, browseDismissedProposals = true,
                    proposalRows = emptyList(), proposalRowCursors = emptyMap(), browserAnchorCursor = null,
                    previousProposalCursor = null, nextProposalCursor = null) }
                loadProposalPage(reset = true)
            }
            RoundtableAction.ShowCurrentProposals -> {
                closeExpandedProposal()
                visibleOwner?.let(::cancelProposalQuery)
                updateWalletUi { it.copy(browseProposals = true, browseDismissedProposals = false,
                    proposalRows = emptyList(), proposalRowCursors = emptyMap(), browserAnchorCursor = null,
                    previousProposalCursor = null, nextProposalCursor = null) }
                loadProposalPage(reset = true)
            }
            is RoundtableAction.HideProposal -> launchCommand("This payment could not be hidden") {
                engine.hideProposal(action.motionId)
            }
            is RoundtableAction.RestoreProposal -> launchCommand("This payment could not be restored") {
                engine.restoreProposal(action.motionId)
            }
            RoundtableAction.CloseProposalBrowser -> {
                closeExpandedProposal()
                visibleOwner?.let { cancelProposalQuery(it) }
                updateWalletUi { it.copy(browseProposals = false) }
            }
            RoundtableAction.LoadMoreProposals -> loadProposalPage(reset = false)
            RoundtableAction.LoadPreviousProposals -> loadProposalPage(reset = false, direction = RoundtablePageDirection.BEFORE)
            is RoundtableAction.ProposalBrowserAnchor -> visibleOwner?.takeIf { it.ui.walletId == action.walletId }?.let { owner ->
                owner.ui.proposalRowCursors[action.motionId]?.let { cursor ->
                    owner.ui = owner.ui.copy(browserAnchorId = action.motionId, browserAnchorCursor = cursor)
                }
            }
            RoundtableAction.RefreshProposalPage -> loadProposalPage(reset = true)
            is RoundtableAction.CheckSavedSignatures -> launchCommand(
                fallbackMessage = "Saved signatures could not be checked",
                coalesce = engine to "tally-check:${action.motionId}",
                command = { engine.checkSavedSignatures(action.motionId) },
                keepsAutomaticWorkActive = true,
            )
            RoundtableAction.CheckProposalCommandResult -> visibleOwner?.let(::recoverProposalCommands)
            RoundtableAction.RefreshMotions -> launchCommand(
                fallbackMessage = "Payments could not be refreshed",
                command = engine::driveMotions,
                keepsAutomaticWorkActive = true,
            )
        }
    }

    private fun reconcileWalletUi() {
        // Selected-ID and projected-snapshot flows can emit in either order. The fixed engine
        // is authoritative for its UI owner; never associate A's preceding snapshot with B.
        val engine = if (workspace != null) selectedEngine() else repository
        // A collection row can be published before its native engine has finished reopening.
        // Facade properties such as durableCommandReceipts bind the engine and must not be read
        // from the UI collector during that gap; doing so used to throw on the AWT thread.
        val wallet = engine.snapshots.value as? RoundtableSnapshot.Wallet
        val tableId = workspace?.selectedTableId?.value
        val key = tableId ?: wallet?.identity?.walletId
        val existing = if (workspace == null) walletOwners.values.singleOrNull() else key?.let(walletOwners::get)
        val retained = existing?.takeIf { it.attached && it.engine === engine && it.walletId == wallet?.identity?.walletId }
        if (existing != null && retained == null) {
            existing.attached = false
            walletOwners.remove(existing.key)
        }
        val next = if (wallet == null || key == null || (workspace != null && key !in workspace.readyTableIds.value)) null else runCatching {
            val commands = engine.durableCommandReceipts
            val preparations = engine.durablePreparationReceipts
            retained ?: WalletOwner(key, wallet.identity.walletId, engine, commands, preparations)
        }.getOrNull()
        if (next != null && next !== retained) {
            walletOwners[next.key] = next
            recoverProposalCommands(next)
            recoverPreparations(next)
        }
        val display = next ?: retained
        if (displayedOwner !== display) {
            displayedOwner?.let { previous ->
                previous.navigation++
                cancelProposalQuery(previous)
                cancelReviewQueries(previous)
            }
            displayedOwner = display
        }
        val returning = visibleOwner !== next
        visibleOwner = next
        if (returning && next != null && next.commandRecovery?.isActive != true) scheduleRecoveryCheck(next)
        if (next != null && wallet != null) {
            wallet.selectedMotion?.summary?.takeIf { it.id == next.ui.reviewId && it.paymentDetailsAvailable }?.let {
                next.ui = next.ui.copy(reviewPreview = it.copy(canApproveAndSign = false))
            }
            if (next.ui.openingActivity != null && (next.ui.page != RoundtableWalletPage.ACTIVITY ||
                    !wallet.hasObservedPayment(next.ui.activityId))) next.ui = next.ui.copy(openingActivity = null)
            val motions = (wallet.motions + listOfNotNull(wallet.selectedMotion?.summary)).associateBy { it.id }
            next.ui = next.ui.copy(proposalRows = next.ui.proposalRows.map { row -> motions[row.id] ?: row },
                proposalOperations = next.ui.proposalOperations.mapValues { (id, operation) ->
                val status = motions[id]?.status
                val approvalObserved = status?.let {
                    it.signedByThisDevice || it.frost?.approved == true || it.musig2?.approved == true
                } == true
                if (!approvalObserved || operation.pending || operation.completionUncertain) operation
                else operation.copy(
                    receipt = operation.receipt?.copy(refreshPending = false),
                    commandReceipt = operation.commandReceipt?.let { receipt ->
                        if (receipt.status == RoundtableCommandStatus.COMPLETED && receipt.approval != null)
                            receipt.copy(refreshPending = false, approval = receipt.approval?.copy(refreshPending = false))
                        else receipt
                    },
                )
            })
        }
        if (next != null && next.ui.page == RoundtableWalletPage.REVIEW) {
            val detail = wallet?.selectedMotion
            val activity = wallet?.recentTransactions?.firstOrNull { it.transactionId == next.ui.reviewId }
            if (activity != null && (wallet.hasObservedPayment(activity.transactionId) ||
                    (!next.ui.reviewLoading && (detail == null || !detail.visible)))) {
                cancelReviewQueries(next)
                next.navigation++
                next.ui = next.ui.copy(page = RoundtableWalletPage.ACTIVITY, activityId = activity.transactionId, openingActivity = activity,
                    reviewId = null, reviewPreview = null, reviewLoading = false, browseProposals = false)
            } else if (wallet?.awaitingReviewActivity(next.ui) == true) {
                next.ui = next.ui.copy(reviewLoading = false)
            } else if (!next.ui.reviewLoading && next.ui.proposalOperations[next.ui.reviewId]?.pending != true && ((detail == null && next.ui.reviewPreview == null && next.ui.proposalOperations[next.ui.reviewId]?.error == null) ||
                (detail?.visible == false && !detail.dismissed))) {
                next.navigation++
                next.ui = next.ui.copy(page = RoundtableWalletPage.NONE, reviewId = null)
            }
        }
        if (next != null && wallet != null && next.ui.page == RoundtableWalletPage.REVIEW && !next.ui.reviewLoading &&
            !_workspaceUiState.value.showTables && !wallet.requiresReopen) {
            wallet.selectedMotion?.takeIf { it.summary.id == next.ui.reviewId && it.visible }?.let {
                checkMissingSignatures(next, it)
            }
        }
        // A hidden browser tab can still display its validated wallet. Keep its
        // draft and route in memory while new commands have no admitted owner.
        _walletUiState.value = display?.ui ?: RoundtableWalletUiState()
        if (next != null && next.ui.browseProposals && !next.ui.loadingProposals && next.ui.proposalPageError == null &&
            wallet?.proposalOverview?.revision?.let { it != next.observedProposalCollection } == true) {
            loadProposalPage(reset = true, checkMembershipOnly = true)
        }
    }

    private fun checkMissingSignatures(owner: WalletOwner, detail: RoundtableMotionDetail) {
        val id = detail.summary.id
        fun needsCheck(review: RoundtableMotionDetail): Boolean {
            val tally = review.summary.status.tally ?: return false
            return tally.canCheckSavedSignatures && !tally.completionKnown && tally.signatures < tally.threshold &&
                tally.repair.state in setOf(RoundtableTallyRepairState.NOT_REQUESTED, RoundtableTallyRepairState.INCOMPLETE)
        }
        fun waitingForChain(review: RoundtableMotionDetail): Boolean {
            val motion = review.summary
            val tally = motion.status.tally ?: return false
            if (!motion.needsReview || motion.status.signedByThisDevice || tally.approved || tally.approvalAvailable) return false
            return when (tally.work) {
                RoundtableTallyWorkState.PENDING, RoundtableTallyWorkState.VERIFYING -> true
                RoundtableTallyWorkState.UNKNOWN -> {
                    val reasons = tally.sessions.flatMap { session -> session.authors.flatMap { it.reasons } }
                    // Let a missing signature or conflicting evidence go to the public read immediately.
                    // A pending display can temporarily have no author reasons while its first sample arrives.
                    reasons.all { it == RoundtableTallyReason.CHAIN_UNAVAILABLE } &&
                        (reasons.isNotEmpty() || tally.projectionPending)
                }
                else -> false
            }
        }
        if (!needsCheck(detail) || owner.signatureCheckJob?.isActive == true ||
            owner.nextSignatureChecks[id]?.hasNotPassedNow() == true) return
        val navigation = owner.navigation
        owner.signatureCheckJob = viewModelScope.launch {
            // A public repair owns the relay read until it ends. Give the evidence requested
            // by View one active-payment polling interval to make the first offer visible.
            if (waitingForChain(detail)) withTimeoutOrNull(10_000L) {
                owner.engine.snapshots.first { snapshot ->
                    val selected = (snapshot as? RoundtableSnapshot.Wallet)?.selectedMotion
                    selected?.summary?.id != id || !needsCheck(selected) || !waitingForChain(selected)
                }
            }
            if (!owner.attached || owner !== visibleOwner || navigation != owner.navigation ||
                owner.ui.page != RoundtableWalletPage.REVIEW || owner.ui.reviewId != id) return@launch
            val current = visibleWallet(owner.walletId)?.selectedMotion ?: return@launch
            if (current.summary.id != id || !needsCheck(current)) return@launch
            owner.nextSignatureChecks.entries.removeAll { it.value.hasPassedNow() }
            owner.nextSignatureChecks[id] = TimeSource.Monotonic.markNow() + 1.minutes
            launchCommand(fallbackMessage = "Saved signatures could not be checked",
                coalesce = owner.engine to "tally-check:$id", keepsAutomaticWorkActive = true, quiet = true,
                command = { owner.engine.checkSavedSignatures(id) })
        }
    }

    private fun updateWalletUi(change: (RoundtableWalletUiState) -> RoundtableWalletUiState) {
        val owner = visibleOwner ?: return
        owner.ui = change(owner.ui)
        _walletUiState.value = owner.ui
    }

    private fun publishOwner(owner: WalletOwner) {
        if (displayedOwner === owner) _walletUiState.value = owner.ui
    }

    private fun visibleWallet(walletId: String): RoundtableSnapshot.Wallet? =
        presentedWallet(walletId)?.takeIf { visibleOwner?.walletId == walletId }

    private fun presentedWallet(walletId: String): RoundtableSnapshot.Wallet? =
        (_presentedSnapshot.value as? RoundtableSnapshot.Wallet)?.takeIf {
            !_welcomeVisible.value && !_createVisible.value && !_joinVisible.value &&
                _restoreDraft.value == null && !_workspaceUiState.value.showTables &&
                _recoveryKit.value == null &&
                it.identity.walletId == walletId && displayedOwner?.walletId == walletId && _walletUiState.value.walletId == walletId
        }

    private fun confirmDraftDeparture(action: RoundtableAction, engine: RoundtableRepository): Boolean {
        val owner = displayedOwner ?: return false
        if (owner.ui.page != RoundtableWalletPage.REVIEW || presentedWallet(owner.walletId) == null) return false
        val leaves = when (action) {
            RoundtableAction.CloseMotion, RoundtableAction.CloseProposalBrowser, RoundtableAction.BrowseProposals,
            RoundtableAction.ShowTables, RoundtableAction.StartTable, RoundtableAction.JoinTable, RoundtableAction.OpenRestore,
            RoundtableAction.ShowDismissedProposals, RoundtableAction.ShowCurrentProposals -> true
            is RoundtableAction.SelectTab -> false
            is RoundtableAction.SelectTable -> workspace?.tables?.value?.any { it.id == action.tableId } == true
            is RoundtableAction.OpenTableMotion -> action.tableId != owner.key || action.motionId != owner.ui.reviewId
            is RoundtableAction.OpenMotion -> action.motionId != owner.ui.reviewId
            is RoundtableAction.OpenWalletPage -> action.walletId == owner.walletId && action.page != RoundtableWalletPage.REVIEW
            is RoundtableAction.BackToWallet -> action.walletId == owner.walletId
            is RoundtableAction.OpenActivity -> action.walletId == owner.walletId
            else -> false
        }
        if (!leaves) return false
        val id = owner.ui.reviewId ?: return false
        val wallet = engine.snapshots.value as? RoundtableSnapshot.Wallet ?: return false
        if (wallet.identity.walletId != owner.walletId) return false
        val detail = wallet.selectedMotion?.takeIf { it.summary.id == id }
        val summary = detail?.summary ?: wallet.motions.firstOrNull { it.id == id } ?: owner.ui.reviewPreview ?: return false
        if (summary.id != id || !summary.isPrivateDraft || summary.status.signedByThisDevice ||
            summary.status.tally?.approved == true || wallet.hasObservedPayment(id)) return false
        if (owner.ui.leaveRequest == null) {
            owner.leaveDestination = action
            owner.ui = owner.ui.copy(leaveRequest = RoundtableLeaveRequest(nextExternalRequestId(), id, detail?.incarnation ?: summary.incarnation))
            publishOwner(owner)
        }
        return true
    }

    private fun closeExpandedProposal() {
        if (_walletUiState.value.page == RoundtableWalletPage.REVIEW) {
            displayedOwner?.engine?.closeMotion()
            dismissWalletPage()
        }
    }

    private fun dismissWalletPage(returnHome: Boolean = false) {
        displayedOwner?.let { owner ->
            owner.navigation++
            cancelReviewQueries(owner)
            owner.ui = owner.ui.copy(page = RoundtableWalletPage.NONE, reviewId = null, reviewLoading = false, reviewPreview = null, activityId = null)
            publishOwner(owner)
        }
        if (returnHome && snapshot.value is RoundtableSnapshot.Wallet) selectedEngine().selectTab(WalletTab.WALLET)
    }

    private fun scanRecoveryWallet(stopGap: Int) {
        val owner = visibleOwner ?: return
        if (stopGap !in setOf(20, 1000, 10000) || owner.ui.recoveryScan.phase == RoundtableRecoveryScanPhase.RUNNING ||
            visibleWallet(owner.walletId)?.walletType != RoundtableWalletType.FROST) return
        owner.ui = owner.ui.copy(recoveryScan = RoundtableRecoveryScanState(RoundtableRecoveryScanPhase.RUNNING, stopGap))
        publishOwner(owner)
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { owner.engine.scanRecoveryWallet(stopGap) }
                if (owner.attached) owner.ui = owner.ui.copy(recoveryScan = RoundtableRecoveryScanState(RoundtableRecoveryScanPhase.COMPLETE, stopGap))
            } catch (cancelled: CancellationException) {
                if (owner.attached) owner.ui = owner.ui.copy(recoveryScan = RoundtableRecoveryScanState(RoundtableRecoveryScanPhase.FAILED, stopGap))
                throw cancelled
            } catch (_: Exception) {
                if (owner.attached) owner.ui = owner.ui.copy(recoveryScan = RoundtableRecoveryScanState(RoundtableRecoveryScanPhase.FAILED, stopGap))
            } finally {
                if (owner.attached) publishOwner(owner)
            }
        }
    }

    private fun preparePayment(action: RoundtableAction.PreparePayment) {
        val owner = visibleOwner ?: return
        if (visibleWallet(action.walletId) == null || owner.ui.page != RoundtableWalletPage.SEND ||
            owner.preparation != null || owner.ui.preparationRecoveryPending || owner.ui.preparationUncertain || owner.ui.preparationRecoveryUnavailable) return
        val draft = owner.ui.activeSendDraft
        if (action.recoveryParent != draft.recoveryParent || action.recipient.isBlank() || action.recipient != draft.recipient.trim() ||
            action.amountSats != parsePaymentInteger(draft.amount, MAX_PAYMENT_SATS) ||
            action.feeRateSatsPerVbyte != parsePaymentInteger(draft.feeRate, MAX_PAYMENT_FEE_RATE)) return
        val request = PreparationRequest(RoundtableOperationIntentStore.executionId(), owner, owner.revision, owner.navigation, routeGeneration)
        owner.preparation = request
        owner.preparationOperationId = request.id
        owner.preparationDraftRevision = request.draftRevision
        owner.ui = owner.ui.copy(preparingPayment = true, preparingOperationId = request.id, preparedOperationId = null, sendError = null, recoveredPreparationId = null)
        publishOwner(owner)
        viewModelScope.launch {
            var receipt: RoundtablePreparationReceipt? = null
            var committedMotionId: String? = null
            var reviewOpened = false
            try {
                withContext(Dispatchers.IO) {
                    check(owner.attached)
                    receipt = owner.engine.runPreparation(request.id, RoundtablePreparationCommand(action.recipient, action.amountSats, action.feeRateSatsPerVbyte, action.recoveryParent))
                }
                var completed = checkNotNull(receipt)
                if (completed.status == RoundtableCommandStatus.NOT_INVOKED) {
                    if (owner.durablePreparationReceipts)
                        withContext(Dispatchers.IO) { owner.engine.acknowledgePreparations(listOf(request.id)) }
                    if (owner.attached && owner.preparation == request) {
                        owner.preparationOperationId = null
                        owner.preparationDraftRevision = null
                        owner.ui = owner.ui.copy(preparationUncertain = false,
                            sendError = preparationFailureMessage(completed.failure))
                    }
                    return@launch
                }
                if (completed.status != RoundtableCommandStatus.COMPLETED) error("Payment preparation needs checking")
                val motionId = checkNotNull(completed.motionId)
                committedMotionId = motionId
                reconcileWalletUi()
                if (!owner.attached || owner.preparation != request) return@launch
                // The saved payment owns these inputs even if opening its review fails.
                if (owner.revision == request.draftRevision && owner.ui.activeSendDraft == draft) {
                    owner.revision++
                    owner.ui = owner.ui.consumeSendDraft(motionId).copy(sendError = null, preparedOperationId = request.id)
                    publishOwner(owner)
                }
                if (visibleOwner === owner && visibleWallet(owner.walletId) != null &&
                    owner.navigation == request.navigationGeneration && routeGeneration == request.routeGeneration &&
                    owner.ui.page == RoundtableWalletPage.SEND) {
                    val reviewNavigation = ++owner.navigation
                    owner.ui = owner.ui.copy(page = RoundtableWalletPage.REVIEW, reviewId = motionId,
                        reviewLoading = true, reviewPreview = null)
                    publishOwner(owner)
                    var waits = 0
                    while (!completed.reviewReady && owner.attached && visibleOwner === owner &&
                        owner.navigation == reviewNavigation && waits++ < 10) {
                        delay(250)
                        completed = withContext(Dispatchers.IO) { checkNotNull(owner.engine.preparationOutcome(request.id)) }
                    }
                    if (completed.reviewReady && owner.attached && visibleOwner === owner && owner.navigation == reviewNavigation) {
                        owner.engine.selectPreparedPayment(motionId)
                        reviewOpened = true
                        owner.ui = owner.ui.copy(reviewLoading = false)
                        publishOwner(owner)
                    } else if (owner.attached && visibleOwner === owner && owner.navigation == reviewNavigation) {
                        // The exact saved transaction can still be inspected while its original
                        // association is unavailable. This path only reads and verifies it.
                        owner.ui = owner.ui.copy(reviewLoading = false)
                        publishOwner(owner)
                        openProposal(motionId)
                    }
                }
                owner.preparationOperationId = null
                owner.preparationDraftRevision = null
                owner.ui = owner.ui.copy(recoveredPreparationId = motionId.takeUnless { reviewOpened }, preparationUncertain = false)
                if (owner.durablePreparationReceipts && completed.reviewReady) withContext(Dispatchers.IO) { owner.engine.acknowledgePreparations(listOf(request.id)) }
            } catch (cancelled: CancellationException) {
                if (owner.attached && owner.durablePreparationReceipts) owner.ui = owner.ui.copy(preparationUncertain = true)
                throw cancelled
            } catch (failure: Exception) {
                reconcileWalletUi()
                if (owner.attached && owner.preparation == request) {
                    val prepared = committedMotionId
                    if (prepared != null) {
                        // Native already committed the preparation. A local selection or receipt
                        // acknowledgement failure must not erase that durable success from the UI.
                        owner.ui = owner.ui.copy(
                            sendError = if (reviewOpened) null else "Payment prepared. Select Review payment to open it.",
                            recoveredPreparationId = prepared.takeUnless { reviewOpened },
                            preparationUncertain = false,
                        )
                        if (!reviewOpened && visibleOwner === owner && owner.ui.page == RoundtableWalletPage.REVIEW &&
                            owner.ui.reviewId == prepared) {
                            owner.ui = owner.ui.copy(reviewLoading = false, sendError = null)
                            publishOwner(owner)
                            openProposal(prepared)
                        }
                    } else {
                        val error = executionOutcomeMessage(failure) ?: if (failure is WalletServerUnreachable || failure.cause is WalletServerUnreachable) {
                            "The wallet server is unreachable. Try again shortly."
                        } else {
                            "The payment could not be prepared"
                        }
                        owner.ui = owner.ui.copy(sendError = error, preparationUncertain = owner.durablePreparationReceipts)
                    }
                    publishOwner(owner)
                }
            } finally {
                if (owner.preparation == request) {
                    owner.preparation = null
                    owner.ui = owner.ui.copy(preparingPayment = false)
                    publishOwner(owner)
                    if (owner.preparationOperationId != null) recoverPreparations(owner)
                }
            }
        }
    }

    private fun recoverPreparations(owner: WalletOwner) {
        if (!owner.durablePreparationReceipts || owner.preparation != null || owner.preparationRecovery?.isActive == true) return
        owner.ui = owner.ui.copy(preparationRecoveryPending = true)
        publishOwner(owner)
        val localId = owner.preparationOperationId
        val draftRevision = owner.preparationDraftRevision
        owner.preparationRecovery = viewModelScope.launch {
            try {
                val receipts = withContext(Dispatchers.IO) {
                    val durable = owner.engine.recoveredPreparations()
                    if (localId == null || durable.any { it.operationId == localId }) durable
                    else {
                        val original = owner.engine.preparationOutcome(localId)
                        check(original != null || owner.interruptedForm == null) { "Preparation result unavailable" }
                        durable + listOfNotNull(original)
                    }
                }
                if (!owner.attached) return@launch
                val uncertain = receipts.any { it.status == RoundtableCommandStatus.NEEDS_RECONCILE }
                val completed = receipts.lastOrNull { it.status == RoundtableCommandStatus.COMPLETED }
                val originalResult = receipts.firstOrNull {
                    it.operationId == localId && it.status == RoundtableCommandStatus.COMPLETED
                }?.motionId
                if (owner.revision == draftRevision && originalResult != null) {
                    owner.revision++
                    owner.ui = owner.ui.consumeSendDraft(originalResult)
                }
                owner.ui = owner.ui.copy(preparationRecoveryUnavailable = false, preparationUncertain = uncertain,
                    recoveredPreparationId = completed?.motionId ?: owner.ui.recoveredPreparationId,
                    sendError = when {
                        uncertain -> "Checking whether this payment was prepared…"
                        completed != null -> "Your prepared payment is ready to review."
                        receipts.any { it.status == RoundtableCommandStatus.NOT_INVOKED } -> preparationFailureMessage(receipts.first { it.status == RoundtableCommandStatus.NOT_INVOKED }.failure)
                        else -> owner.ui.sendError
                    })
                val original = receipts.firstOrNull { it.operationId == localId }
                val form = owner.interruptedForm
                if (form != null && original?.status == RoundtableCommandStatus.NOT_INVOKED &&
                    owner.revision == draftRevision && owner.ui.activeSendDraft == RoundtableSendDraft()) {
                    owner.ui = if (form.recoveryParent == null) owner.ui.copy(sendDraft = form)
                        else owner.ui.copy(replacementDraft = form)
                    owner.revision++
                }
                if (completed != null) owner.ui = owner.ui.copy(preparedOperationId = completed.operationId)
                if (!uncertain) {
                    owner.interruptedForm = null
                    owner.preparationOperationId = null
                    owner.preparationDraftRevision = null
                }
                publishOwner(owner)
                val adopted = receipts.filter { it.status == RoundtableCommandStatus.NOT_INVOKED || it.status == RoundtableCommandStatus.COMPLETED && it.reviewReady }
                if (adopted.isNotEmpty()) withContext(Dispatchers.IO) { owner.engine.acknowledgePreparations(adopted.map { it.operationId }) }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) {
                if (owner.attached) owner.ui = owner.ui.copy(preparationRecoveryUnavailable = true,
                    sendError = "Saved payment history is unavailable. RoundTable will check again automatically.")
            } finally {
                owner.ui = owner.ui.copy(preparationRecoveryPending = false)
                publishOwner(owner)
            }
        }
    }

    private fun openProposal(motionId: String) {
        val owner = displayedOwner ?: return
        val wallet = presentedWallet(owner.walletId) ?: return
        if (wallet.hasObservedPayment(motionId)) {
            cancelReviewQueries(owner)
            owner.navigation++
            owner.ui = owner.ui.copy(page = RoundtableWalletPage.ACTIVITY, activityId = motionId,
                openingActivity = wallet.transactions?.firstOrNull { it.transactionId == motionId },
                reviewId = null, reviewPreview = null, reviewLoading = false, browseProposals = false)
            publishOwner(owner)
            return
        }
        val route = routeGeneration
        if (owner.ui.reviewId == motionId && owner.reviewJob?.isActive == true) return
        if (visibleOwner === owner && (owner.ui.commandRecoveryUnavailable ||
                owner.ui.proposalOperations[motionId]?.completionUncertain == true)) recoverProposalCommands(owner)
        cancelReviewQueries(owner)
        val navigation = ++owner.navigation
        val previousError = owner.ui.proposalOperations[motionId]?.error
        val preview = wallet.selectedMotion?.summary?.takeIf { it.id == motionId }
            ?: (wallet.motions + owner.ui.proposalRows).firstOrNull { it.id == motionId }
        owner.ui = owner.ui.copy(page = RoundtableWalletPage.REVIEW, reviewId = motionId, reviewLoading = true,
            reviewPreview = preview?.copy(canApproveAndSign = false))
        publishOwner(owner)
        owner.reviewJob = viewModelScope.launch {
            try {
                // Busy local reads get their own bounded retry; the underlying action never signs.
                var attempts = 0
                while (true) {
                    // A tap selects this read-only review immediately. The native read waits for
                    // this same member to finish authentication, even if its snapshot never changes.
                    workspace?.readyTableIds?.first { owner.key in it }
                    if (!owner.attached || owner.navigation != navigation || routeGeneration != route ||
                        displayedOwner !== owner || selectedEngine() !== owner.engine || presentedWallet(owner.walletId) == null) return@launch
                    try {
                        withContext(Dispatchers.IO) { owner.engine.openMotion(motionId) }
                        if (!owner.attached || owner.navigation != navigation) return@launch
                        val observed = owner.engine.snapshots.value
                        val detail = (observed as? RoundtableSnapshot.Wallet)?.selectedMotion?.takeIf { it.summary.id == motionId }
                        val awaitingEvidence = detail != null && detail.review == null && !detail.summary.canApproveAndSign && detail.authorityFingerprint == null &&
                            (detail.summary.needsReview || detail.summary.needsResume || detail.summary.isPrivateDraft)
                        if (!awaitingEvidence) break
                        // Wait for an actual wallet/relay update, not a repeated network command.
                        if (++attempts >= 15) error("Payment verification is unavailable")
                        withTimeoutOrNull(2_000L) { owner.engine.snapshots.first { it != observed } }
                    }
                    catch (interrupted: Exception) {
                        currentCoroutineContext().ensureActive()
                        // The browser can hide again between admission and the read completing.
                        if (workspace != null && owner.key !in workspace.readyTableIds.value) continue
                        val interruptedRead = interrupted is CancellationException && workspace != null
                        if ((!interruptedRead && !isTemporaryRoundtableReadFailure(interrupted)) || ++attempts >= 3) throw interrupted
                        delay(250)
                    }
                }
                if (owner.attached && owner.navigation == navigation && owner.ui.reviewId == motionId) {
                    val operation = owner.ui.proposalOperations[motionId]
                    if (operation != null && !operation.pending && !operation.completionUncertain) {
                        setProposalOperation(owner, motionId, operation.copy(
                            error = operation.error.takeUnless { it == previousError && operation.commandReceipt == null },
                            receipt = operation.receipt?.copy(refreshPending = false),
                            commandReceipt = operation.commandReceipt?.let {
                                if (it.status == RoundtableCommandStatus.COMPLETED) it.copy(refreshPending = false,
                                    approval = it.approval?.copy(refreshPending = false)) else it
                            },
                        ))
                    }
                    if (owner.ui.recoveredPreparationId == motionId) {
                        owner.ui = owner.ui.copy(recoveredPreparationId = null, sendError = null)
                    }
                }
            } catch (cancelled: CancellationException) { throw cancelled
            } catch (failure: Exception) {
                if (owner.attached && owner.navigation == navigation && owner.ui.reviewId == motionId) {
                    setProposalOperation(owner, motionId, (owner.ui.proposalOperations[motionId] ?: RoundtableProposalOperation())
                        .copy(error = proposalOpenFailureMessage(failure)))
                }
            } finally {
                if (owner.attached && owner.navigation == navigation && owner.ui.reviewId == motionId) {
                    owner.ui = owner.ui.copy(reviewLoading = false)
                    publishOwner(owner)
                    reconcileWalletUi()
                }
            }
        }
    }

    private fun setProposalOperation(owner: WalletOwner, id: String, operation: RoundtableProposalOperation) {
        val entries = (owner.ui.proposalOperations - id) + (id to operation)
        val retained = entries.filterValues { it.pending || it.completionUncertain } + entries.filterValues { !it.pending && !it.completionUncertain }.entries.toList().takeLast(8).associate { it.toPair() }
        owner.ui = owner.ui.copy(proposalOperations = retained)
        publishOwner(owner)
    }

    private fun recoverProposalCommands(owner: WalletOwner) {
        if (!owner.durableCommandReceipts || owner.commandRecovery?.isActive == true) return
        // Only the first read can discover an unknown command for another payment.
        // Later checks affect the identified payments without disabling unrelated reviews.
        owner.ui = owner.ui.copy(commandRecoveryPending = owner.ui.commandRecoveryUnavailable || !owner.commandHistoryRead)
        publishOwner(owner)
        val local = owner.operationIds.toMap()
        owner.commandRecovery = viewModelScope.launch {
            try {
                val receipts = withContext(Dispatchers.IO) {
                    val durable = owner.engine.recoveredProposalCommands()
                    durable + local.filterValues { id -> durable.none { it.operationId == id } }.mapNotNull { (key, id) ->
                        owner.engine.proposalCommandOutcome(id, key.substringBefore(':'))
                    }
                }
                if (!owner.attached) return@launch
                owner.commandHistoryRead = true
                owner.ui = owner.ui.copy(commandRecoveryUnavailable = false)
                receipts.forEach { result ->
                    val prior = owner.ui.proposalOperations[result.motionId] ?: RoundtableProposalOperation()
                    if (!prior.pending && result.motionId !in owner.runningProposalIds) {
                        setProposalOperation(owner, result.motionId, prior.copy(
                            declining = result.declining || prior.declining,
                            completionUncertain = result.status == RoundtableCommandStatus.NEEDS_RECONCILE,
                            commandReceipt = result,
                            recoveryDelayed = owner.recoveryRetryIndex >= 3,
                            error = when (result.status) {
                                RoundtableCommandStatus.NOT_INVOKED -> if (result.approving) "Your approval did not start. Review the payment before approving again." else "The operation was not started. Review the proposal before trying again."
                                RoundtableCommandStatus.APPROVAL_NOT_SAVED -> "Your approval was not saved. Review the payment before approving again."
                                RoundtableCommandStatus.DECLINE_NOT_SAVED -> "Your decline was not saved. You can decline again."
                                else -> null
                            }))
                        if (result.status != RoundtableCommandStatus.NEEDS_RECONCILE) owner.operationIds.entries.removeAll { it.value == result.operationId }
                    }
                }
                val adopted = receipts.filter { it.status != RoundtableCommandStatus.NEEDS_RECONCILE && it.motionId !in owner.runningProposalIds && owner.ui.proposalOperations[it.motionId]?.pending != true }
                if (adopted.isNotEmpty()) acknowledgeKnownProposalCommands(owner, adopted.map { it.operationId })
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { if (owner.attached) owner.ui = owner.ui.copy(commandRecoveryUnavailable = true) }
            finally {
                owner.ui = owner.ui.copy(commandRecoveryPending = false)
                publishOwner(owner)
                if (owner.attached && visibleOwner === owner) {
                    reconcileWalletUi()
                    scheduleRecoveryCheck(owner)
                }
            }
        }
    }

    // A cold open can read the command journal before the wallet has loaded
    // the exact payment history. Recheck that history without invoking the command.
    private fun scheduleRecoveryCheck(owner: WalletOwner) {
        if (!owner.ui.commandRecoveryUnavailable && owner.ui.proposalOperations.values.none { it.completionUncertain }) {
            owner.recoveryRetry?.cancel()
            owner.recoveryRetryIndex = 0
            return
        }
        if (owner.recoveryRetry?.isActive == true) return
        val waitMillis = when (owner.recoveryRetryIndex) {
            0 -> 1_000L
            1 -> 3_000L
            2 -> 8_000L
            3 -> 20_000L
            else -> 45_000L
        }
        owner.recoveryRetryIndex = (owner.recoveryRetryIndex + 1).coerceAtMost(4)
        owner.recoveryRetry = viewModelScope.launch {
            delay(waitMillis)
            owner.recoveryRetry = null
            if (owner.attached && visibleOwner === owner) recoverProposalCommands(owner)
        }
    }

    private suspend fun acknowledgeKnownProposalCommands(owner: WalletOwner, ids: List<String>) {
        try { withContext(Dispatchers.IO) { owner.engine.acknowledgeProposalCommands(ids) } }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (_: Exception) {
            // The durable results have already been adopted. Keep them authoritative;
            // the retained metadata will be read and acknowledged on the next recovery pass.
        }
    }

    private fun proposalOperation(id: String, fingerprint: String?, failureMessage: String, kind: String,
        leaveDestination: RoundtableAction? = null,
        operation: suspend (RoundtableRepository, String, suspend () -> Unit) -> Any?) {
        val owner = visibleOwner ?: return
        val wallet = visibleWallet(owner.walletId) ?: return
        if (wallet.hasObservedPayment(id) || id in wallet.sentAwaitingActivity) return
        val detail = wallet.selectedMotion ?: return
        if (owner.ui.reviewLoading || owner.ui.commandRecoveryPending || owner.ui.commandRecoveryUnavailable) return
        if (owner.ui.page != RoundtableWalletPage.REVIEW || owner.ui.reviewId != id || detail.summary.id != id ||
            detail.authorityFingerprint != fingerprint || owner.ui.proposalOperations[id]?.let { it.pending || it.completionUncertain } == true) return
        if (id in owner.runningProposalIds) return
        if (owner.runningProposalIds.size >= 2) {
            setProposalOperation(owner, id, RoundtableProposalOperation(error = "Another proposal operation is finishing. Try again shortly."))
            return
        }
        val navigationAtStart = owner.navigation
        val key = "$id:$kind:${fingerprint.orEmpty()}"
        val operationId = owner.operationIds.getOrPut(key) { RoundtableOperationIntentStore.executionId() }
        owner.runningProposalIds.add(id)
        val trackFirst = owner.durableCommandReceipts && kind == "sign"
        val pending = RoundtableProposalOperation(pending = true, declining = kind == "decline")
        if (!trackFirst) setProposalOperation(owner, id, pending)
        activeCeremonyCoordinator.onAutomaticCommandStarted()
        val commandLease = runCatching { owner.engine.holdUserCommand() }.getOrDefault(AutoCloseable {})
        viewModelScope.launch {
            var invoked = false
            var committedReceipt: RoundtableApprovalReceipt? = null
            var commandReceipt: RoundtableCommandReceipt? = null
            try {
                withContext(Dispatchers.IO) {
                    currentCoroutineContext().ensureActive()
                    invoked = true
                    val result = operation(owner.engine, operationId) {
                        if (trackFirst) withContext(Dispatchers.Main.immediate) {
                            if (!owner.attached || visibleOwner !== owner || owner.navigation != navigationAtStart)
                                throw CancellationException("The payment review was left")
                            setProposalOperation(owner, id, pending)
                        }
                    }
                    commandReceipt = result as? RoundtableCommandReceipt
                    committedReceipt = (result as? RoundtableApprovalReceipt) ?: commandReceipt?.approval
                        // An approval the engine saved without yet saying whether it signed is
                        // still a saved approval. Without this the open page went on offering
                        // Approve and Discard, as for a payment nobody had approved.
                        ?: commandReceipt?.takeIf { kind == "sign" && it.status == RoundtableCommandStatus.COMPLETED }
                            ?.let { RoundtableApprovalReceipt(id, RoundtableApprovalProof.Member(false, true), true) }
                }
                owner.operationIds.remove(key)
                if (kind == "decline" && commandReceipt?.status == RoundtableCommandStatus.COMPLETED) {
                    owner.ui = owner.ui.copy(lastDecline = RoundtableDeclineNotice(id,
                        detail.declineEndsPayment(wallet.participantCount, wallet.threshold)))
                }
                if ((kind == "discard" || kind == "leave") && owner.attached && visibleOwner === owner &&
                    owner.navigation == navigationAtStart && owner.ui.page == RoundtableWalletPage.REVIEW && owner.ui.reviewId == id &&
                    (commandReceipt == null || commandReceipt?.status == RoundtableCommandStatus.COMPLETED)) {
                    owner.navigation++
                    owner.ui = owner.ui.copy(page = RoundtableWalletPage.NONE, reviewId = null, reviewPreview = null)
                    // Preparing the payment emptied the Send form. A person who only left the
                    // review gets what they typed back; one who pressed Discard does not.
                    if (kind == "leave" && owner.ui.activeSendDraft == RoundtableSendDraft()) {
                        owner.revision++
                        owner.ui = owner.ui.editActiveSendDraft(RoundtableSendDraft(
                            recipient = detail.summary.recipientAddress, amount = detail.summary.destinationSats?.toString().orEmpty()))
                    }
                    owner.engine.closeMotion()
                    publishOwner(owner)
                    if (leaveDestination != null && leaveDestination != RoundtableAction.CloseMotion) performAction(leaveDestination)
                }
                setProposalOperation(owner, id, (owner.ui.proposalOperations[id] ?: RoundtableProposalOperation())
                    .copy(pending = false, error = when (commandReceipt?.status) {
                        RoundtableCommandStatus.NOT_INVOKED -> proposalRefusalMessage(commandReceipt?.failure)
                        RoundtableCommandStatus.APPROVAL_NOT_SAVED -> "Your approval was not saved. Review the payment before approving again."
                        RoundtableCommandStatus.DECLINE_NOT_SAVED -> "Your decline was not saved. You can decline again."
                        else -> null
                    },
                        receipt = committedReceipt, commandReceipt = commandReceipt))
                if (commandReceipt != null) acknowledgeKnownProposalCommands(owner, listOf(operationId))
            } catch (cancelled: CancellationException) {
                setProposalOperation(owner, id, (owner.ui.proposalOperations[id] ?: RoundtableProposalOperation())
                    .copy(pending = false, receipt = committedReceipt, commandReceipt = commandReceipt, completionUncertain = invoked && committedReceipt == null && commandReceipt == null))
                throw cancelled
            } catch (failure: Exception) {
                val error = executionOutcomeMessage(failure) ?: if (failure is WalletServerUnreachable || failure.cause is WalletServerUnreachable) {
                    "The wallet server is unreachable. Try again shortly."
                } else {
                    failureMessage
                }
                setProposalOperation(owner, id, RoundtableProposalOperation(error = error, declining = kind == "decline", receipt = committedReceipt, commandReceipt = commandReceipt,
                    completionUncertain = invoked && owner.durableCommandReceipts && commandReceipt == null ||
                        roundtableExecutionStatus(failure) == RoundtableExecutionStatus.NEEDS_RECONCILE))
            } finally {
                owner.runningProposalIds.remove(id)
                if (owner.ui.proposalOperations[id]?.pending == true) setProposalOperation(owner, id, RoundtableProposalOperation())
                if (owner.attached && owner.durableCommandReceipts) recoverProposalCommands(owner)
                reconcileWalletUi()
                if (owner.ui.browseProposals && visibleOwner === owner) loadProposalPage(reset = true)
                commandLease.close()
                activeCeremonyCoordinator.onAutomaticCommandFinished()
            }
        }
    }

    private fun recordedProposalAction(id: String, kind: RoundtableProposalCommandKind) {
        val fingerprint = (visibleOwner?.engine?.snapshots?.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.authorityFingerprint
        proposalOperation(id, fingerprint, "The proposal operation could not be completed. Reopen the review to check its result.", kind.name) { owner, operation, _ ->
            owner.runProposalCommand(operation, RoundtableProposalCommand(kind, id))
        }
    }

    private fun loadProposalOverlaps(id: String, reset: Boolean) {
        val owner = visibleOwner ?: return
        if (owner.ui.page != RoundtableWalletPage.REVIEW || owner.ui.reviewId != id) return
        val current = owner.ui.proposalOperations[id] ?: RoundtableProposalOperation()
        if (current.overlapsLoading) return
        val fingerprint = (owner.engine.snapshots.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.takeIf { it.summary.id == id }?.authorityFingerprint
        val navigation = owner.navigation
        val query = (owner.overlapQueries[id] ?: 0L) + 1
        owner.overlapQueries[id] = query
        fun isCurrent(): Boolean = owner.attached && owner.navigation == navigation && owner.ui.reviewId == id &&
            owner.overlapQueries[id] == query &&
            (owner.engine.snapshots.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.takeIf { it.summary.id == id }?.authorityFingerprint == fingerprint
        val cursor = if (reset || current.overlaps == null || current.overlapAuthority != fingerprint) null else current.overlapCursor ?: return
        setProposalOperation(owner, id, current.copy(overlapsLoading = true, overlapError = null, overlapAuthority = fingerprint))
        owner.overlapJobs[id] = viewModelScope.launch {
            try {
                val page = withContext(Dispatchers.IO) { owner.engine.proposalOverlaps(id, cursor) }
                if (!isCurrent()) return@launch
                setProposalOperation(owner, id, (owner.ui.proposalOperations[id] ?: current).copy(
                    overlaps = (if (cursor == null) page.motions else current.overlaps.orEmpty() + page.motions).distinctBy { it.id },
                    overlapCursor = page.nextCursor, overlapsLoading = false, overlapAuthority = fingerprint))
            } catch (cancelled: CancellationException) { throw cancelled
            } catch (_: Exception) {
                if (isCurrent()) setProposalOperation(owner, id, (owner.ui.proposalOperations[id] ?: current)
                    .copy(overlapError = "Overlapping proposals could not be loaded"))
            } finally {
                if (owner.overlapQueries[id] == query) {
                    owner.overlapJobs.remove(id)
                    owner.ui.proposalOperations[id]?.let { setProposalOperation(owner, id, it.copy(overlapsLoading = false)) }
                }
            }
        }
    }

    private fun cancelReviewQueries(owner: WalletOwner) {
        owner.reviewJob?.cancel()
        owner.reviewJob = null
        owner.signatureCheckJob?.cancel()
        owner.signatureCheckJob = null
        owner.overlapJobs.values.forEach { it.cancel() }
        owner.overlapJobs.clear()
        owner.overlapQueries.replaceAll { _, revision -> revision + 1 }
        if (owner.ui.reviewLoading) {
            owner.ui = owner.ui.copy(page = RoundtableWalletPage.NONE, reviewId = null, reviewPreview = null, reviewLoading = false)
        }
        owner.ui = owner.ui.copy(proposalOperations = owner.ui.proposalOperations.mapValues { (_, operation) -> operation.copy(overlapsLoading = false) })
    }

    private fun cancelProposalQuery(owner: WalletOwner) {
        owner.proposalQuery++
        owner.proposalJob?.cancel()
        owner.proposalJob = null
        owner.ui = owner.ui.copy(loadingProposals = false)
    }

    private class ProposalCollectionChanged : Exception()

    private fun loadProposalPage(reset: Boolean, direction: RoundtablePageDirection = RoundtablePageDirection.AFTER,
                                 retryCollectionChange: Boolean = true, checkMembershipOnly: Boolean = false) {
        val owner = visibleOwner ?: return
        if (owner.ui.loadingProposals || !owner.ui.browseProposals) return
        val anchor = if (reset) owner.ui.browserAnchorCursor else
            (if (direction == RoundtablePageDirection.AFTER) owner.ui.nextProposalCursor else owner.ui.previousProposalCursor) ?: return
        val query = ++owner.proposalQuery
        owner.observedProposalCollection = (owner.engine.snapshots.value as? RoundtableSnapshot.Wallet)?.proposalOverview?.revision
        val dismissed = owner.ui.browseDismissedProposals
        owner.ui = owner.ui.copy(loadingProposals = true, proposalPageError = null)
        publishOwner(owner)
        owner.proposalJob = viewModelScope.launch {
            try {
                val page = withContext(Dispatchers.IO) {
                    if (reset && anchor != null) {
                        // Refresh the visible anchor with at most two bounded reads, regardless of history depth.
                        val before = (if (dismissed) owner.engine.dismissedProposalWindow(anchor, RoundtablePageDirection.BEFORE)
                            else owner.engine.proposalWindow(anchor, RoundtablePageDirection.BEFORE)).validate()
                        currentCoroutineContext().ensureActive()
                        val after = (if (dismissed) owner.engine.dismissedProposalWindow(before.lastCursor, RoundtablePageDirection.AFTER)
                            else owner.engine.proposalWindow(before.lastCursor, RoundtablePageDirection.AFTER)).validate()
                        if (before.revision != after.revision) throw ProposalCollectionChanged()
                        after.copy(motions = before.motions + after.motions, rowCursors = before.rowCursors + after.rowCursors,
                            firstCursor = before.firstCursor ?: after.firstCursor, hasPrevious = before.hasPrevious).validate()
                    } else (if (dismissed) owner.engine.dismissedProposalWindow(anchor, direction)
                        else owner.engine.proposalWindow(anchor, direction)).validate()
                }
                if (owner.attached && owner.proposalQuery == query) {
                    if (checkMembershipOnly && page.revision == owner.ui.proposalQueryRevision) return@launch
                    if (!reset && owner.ui.proposalRows.isNotEmpty() && page.revision != owner.ui.proposalQueryRevision) throw ProposalCollectionChanged()
                    val existing = owner.ui.proposalRows.map { it to owner.ui.proposalRowCursors.getValue(it.id) }
                    val latestWallet = owner.engine.snapshots.value as? RoundtableSnapshot.Wallet
                    val latest = (latestWallet?.motions.orEmpty() + listOfNotNull(latestWallet?.selectedMotion?.summary)).associateBy { it.id }
                    val incoming = page.motions.map { latest[it.id] ?: it }.zip(page.rowCursors)
                    val combined = (if (reset) incoming else if (direction == RoundtablePageDirection.AFTER) existing + incoming else incoming + existing)
                        .distinctBy { it.first.id }
                    val evicted = combined.size > 320
                    val retained = if (!reset && direction == RoundtablePageDirection.BEFORE) combined.take(320) else combined.takeLast(320)
                    val previous = if (reset || direction == RoundtablePageDirection.BEFORE) page.hasPrevious else evicted || owner.ui.previousProposalCursor != null
                    val next = if (reset || direction == RoundtablePageDirection.AFTER) page.hasNext else evicted || owner.ui.nextProposalCursor != null
                    owner.ui = owner.ui.copy(proposalRows = retained.map { it.first }, proposalRowCursors = retained.associate { it.first.id to it.second },
                        previousProposalCursor = retained.firstOrNull()?.second?.takeIf { previous },
                        nextProposalCursor = retained.lastOrNull()?.second?.takeIf { next }, proposalQueryRevision = page.revision)
                }
            } catch (cancelled: CancellationException) { throw cancelled
            } catch (_: ProposalCollectionChanged) {
                if (owner.attached && visibleOwner === owner && owner.proposalQuery == query) {
                    if (retryCollectionChange) {
                        owner.ui = owner.ui.copy(loadingProposals = false)
                        loadProposalPage(reset = true, retryCollectionChange = false)
                    } else owner.ui = owner.ui.copy(proposalPageError = "Proposals changed. Refresh this view.")
                }
            } catch (_: Exception) {
                if (owner.proposalQuery == query) owner.ui = owner.ui.copy(proposalPageError = "Proposals changed or could not be read. Refresh this view.")
            } finally {
                if (owner.proposalQuery == query) {
                    owner.ui = owner.ui.copy(loadingProposals = false)
                    owner.proposalJob = null
                    publishOwner(owner)
                    val revision = (owner.engine.snapshots.value as? RoundtableSnapshot.Wallet)?.proposalOverview?.revision
                    if (retryCollectionChange && revision != owner.observedProposalCollection && owner.attached &&
                        visibleOwner === owner && owner.ui.proposalPageError == null) {
                        loadProposalPage(reset = true, retryCollectionChange = false, checkMembershipOnly = true)
                    }
                }
            }
        }
    }

    private fun invitationShareRequest(
        seatNumber: Int, tableId: String?, engine: RoundtableRepository,
    ): RoundtableEffect.ShareInvitation {
        val name = when (val current = engine.snapshots.value) {
            is RoundtableSnapshot.CreatorFormation -> current.tableName
            is RoundtableSnapshot.Joining -> current.tableName
            is RoundtableSnapshot.Wallet -> current.tableName
            else -> null
        }
        return RoundtableEffect.ShareInvitation(seatNumber, engine.invitationShareContext(), tableId, name)
    }

    /** Capture the same table and context as the UI before a bridge starts file I/O. */
    internal fun invitationShareForBridge(seatNumber: Int): RoundtableEffect.ShareInvitation {
        val tableId = workspace?.selectedTableId?.value
        check(workspace == null || tableId != null) { "Choose the table for this action" }
        return invitationShareRequest(seatNumber, tableId, shareEngine(tableId))
    }

    private fun shareEngine(tableId: String?): RoundtableRepository =
        if (tableId != null) requireNotNull(workspace).tableRepository(tableId) else repository

    fun invitationShareSheetOpened(seatNumber: Int, tableId: String? = null) {
        shareEngine(tableId).markShareSheetOpened(seatNumber)
    }

    suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int, tableId: String? = null) {
        shareEngine(tableId).writeInvitationToFileDescriptor(seatNumber, fileDescriptor)
    }

    fun isRecoveryExportCurrent(tableId: String?, requestId: Long): Boolean =
        pendingRecoveryExport?.let { it.id == requestId && it.tableId == tableId } == true

    private fun recoveryExportRequest(tableId: String?, requestId: Long): RecoveryExportRequest =
        checkNotNull(pendingRecoveryExport?.takeIf { it.id == requestId && it.tableId == tableId }) {
            "This recovery export is no longer active"
        }

    suspend fun writeRecoveryToFileDescriptor(fileDescriptor: Int, tableId: String? = null, requestId: Long) {
        recoveryExportRequest(tableId, requestId).engine.exportRecoveryToFileDescriptor(fileDescriptor)
    }

    suspend fun verifyRecoveryFromFileDescriptor(fileDescriptor: Int, tableId: String? = null, requestId: Long) {
        val request = recoveryExportRequest(tableId, requestId)
        withContext(Dispatchers.Main.immediate) {
            exportKit(request)?.takeIf { it.walletType == RoundtableWalletType.FROST }?.let {
                _recoveryKit.value = it.copy(frostBackupState = RoundtableFrostBackupState.VERIFYING)
            }
        }
        request.engine.verifyRecoveryFromFileDescriptor(fileDescriptor)
        withContext(Dispatchers.Main.immediate) {
            request.verified = true
            exportKit(request)?.takeIf { it.walletType == RoundtableWalletType.FROST }?.let {
                _recoveryKit.value = it.copy(frostBackupState = RoundtableFrostBackupState.VERIFIED, frostActivated = true)
            }
        }
    }

    private fun exportKit(request: RecoveryExportRequest): RoundtableRecoveryKit? =
        _recoveryKit.value?.takeIf { pendingRecoveryExport === request && request.kit &&
            request.route == routeGeneration && it.tableId == request.tableId }

    private fun exportNotice(request: RecoveryExportRequest, message: String?) {
        if (request.unloadTarget != null) {
            val state = _workspaceUiState.value
            if (state.activeMenu == request.unloadTarget && request.route == routeGeneration)
                _workspaceUiState.value = state.copy(menuMessage = message)
            return
        }
        request.tableId?.let { if (message == null) tableMessages.remove(it) else tableMessages[it] = message }
        if (request.route == routeGeneration && (request.tableId == null ||
                (workspace?.selectedTableId?.value == request.tableId && !_workspaceUiState.value.showTables))) {
            _message.value = message
        }
    }

    fun recoveryExportCanceled(tableId: String? = null, requestId: Long) {
        val request = pendingRecoveryExport?.takeIf { it.id == requestId && it.tableId == tableId } ?: return
        exportKit(request)?.let { kit ->
            _recoveryKit.value = canceledRecoveryExportKit(kit, request.previousBackupState)
        }
        pendingRecoveryExport = null
        exportNotice(request, null)
    }

    fun recoveryExportFinished(
        ok: Boolean,
        tableId: String? = null,
        fileWritten: Boolean = false,
        requestId: Long,
        notice: String? = null,
    ) {
        val request = pendingRecoveryExport?.takeIf { it.id == requestId && it.tableId == tableId } ?: return
        exportKit(request)?.let { kit ->
            _recoveryKit.value = finishedRecoveryExportKit(kit, ok, request.previousBackupState, request.verified)
        }
        pendingRecoveryExport = null
        exportNotice(request, notice ?: recoveryExportMessage(ok, fileWritten))
    }

    private fun startRecoveryExport(
        engine: RoundtableRepository,
        tableId: String?,
        fileName: String,
        kit: RoundtableRecoveryKit?,
        emitEffect: Boolean = true,
        unloadTarget: RoundtableTableMenu.Unload? = null,
    ) {
        if (pendingRecoveryExport != null) return
        val request = RecoveryExportRequest(nextExternalRequestId(), engine, tableId, routeGeneration,
            kit != null, kit?.frostBackupState, unloadTarget)
        pendingRecoveryExport = request
        _message.value = null
        if (kit != null) _recoveryKit.value = kit.copy(saving = true,
            frostBackupState = if (kit.walletType == RoundtableWalletType.FROST) RoundtableFrostBackupState.EXPORTING else kit.frostBackupState)
        if (emitEffect && !_effects.tryEmit(RoundtableEffect.SaveRecoveryArchive(tableId, fileName, request.id))) {
            recoveryExportCanceled(tableId, request.id)
        }
    }

    /** Bind the next selected file to the current restore workflow. */
    internal fun beginRestoreFileSelection(): Long? {
        val draft = _restoreDraft.value ?: return null
        if (draft.saving || pendingRestorePicker != null) return null
        val request = RestorePickerRequest(nextExternalRequestId(), restoreWorkflow)
        pendingRestorePicker = request
        _message.value = null
        return request.id
    }

    /** Desktop command-bridge hook for disposable real-UI qualification. */
    internal fun beginRecoveryExportForBridge(fileName: String): Long? {
        val kit = _recoveryKit.value ?: return null
        if (kit.saving || kit.fileSaved) return null
        val engine = selectedEngine()
        startRecoveryExport(engine, kit.tableId, fileName, kit, emitEffect = false)
        return pendingRecoveryExport?.id
    }

    private fun recoveryExportMessage(ok: Boolean, fileWritten: Boolean): String? = when {
        ok -> null
        fileWritten -> "The recovery file was saved, but verification could not finish. Try again."
        else -> "The recovery file could not be saved"
    }

    suspend fun validateInvitationShareContext(contextToken: String?, seatNumber: Int, tableId: String? = null) {
        shareEngine(tableId).validateInvitationShareContext(contextToken, seatNumber)
    }

    suspend fun markInvitationQrShared(
        contextToken: String?,
        seatNumber: Int,
        tableId: String? = null,
    ) {
        val engine = shareEngine(tableId)
        engine.validateInvitationShareContext(contextToken, seatNumber)
        engine.markShareSheetOpened(seatNumber)
        _invitationQrUiState.value = _invitationQrUiState.value
            ?.takeIf { it.seatNumber == seatNumber }
            ?.copy(locallyMarkedShared = true)
    }

    fun updateInvitationScannerUiState(state: RoundtableInvitationScannerUiState?) {
        if (state == null || _invitationScannerUiState.value != null) {
            _invitationScannerUiState.value = state
        }
    }

    fun updateInvitationQrUiState(state: RoundtableInvitationQrUiState?) {
        if (state == null || _invitationQrUiState.value?.seatNumber == state.seatNumber) {
            _invitationQrUiState.value = state
        }
    }

    suspend fun importInvitationFromFileDescriptor(fileDescriptor: Int): Boolean {
        val ticket = activeInvitationImport
        (snapshot.value as? RoundtableSnapshot.Unavailable)?.takeIf { workspace == null }?.let {
            _welcomeVisible.value = false
            _message.value = it.runtimeNotice
            return false
        }
        val startsAutomaticWork = !repository.invitationReviewAvailable
        if (startsAutomaticWork) activeCeremonyCoordinator.onAutomaticCommandStarted()
        return try {
            when (val admission = repository.admitInvitationFromFileDescriptor(fileDescriptor)) {
                InvitationAdmission.Valid -> {
                    invitationSourceLedger.complete(ticket)
                    bindInvitationSource(snapshot.value)
                    true
                }
                is InvitationAdmission.Invalid -> {
                    invitationSourceLedger.reject(ticket)
                    _message.value = admission.message
                    false
                }
            }
        } finally {
            if (startsAutomaticWork) activeCeremonyCoordinator.onAutomaticCommandFinished()
        }
    }

    fun tryStartInvitationImport(
        source: RoundtableInvitationSource = RoundtableInvitationSource.UNKNOWN,
    ): Boolean {
        if (workspace == null && snapshot.value is RoundtableSnapshot.Unavailable) return false
        val started = invitationImportRunning.compareAndSet(false, true)
        if (started) {
            activeInvitationImport = invitationSourceLedger.start(source)
        } else {
            _message.value = "An invitation is already being opened"
        }
        return started
    }

    fun finishInvitationImport() {
        activeInvitationImport = null
        invitationImportRunning.set(false)
    }

    /** Exported-intent admission happened before this Activity/ViewModel existed. */
    @Synchronized
    fun noteCurrentInvitationSource(source: RoundtableInvitationSource) {
        val review = snapshot.value as? RoundtableSnapshot.InvitationReview ?: return
        _invitationSource.value = invitationSourceLedger.noteCurrent(
            attachmentDigest = review.facts.attachmentDigest,
            source = source,
        )
    }

    fun invitationReadFailed() {
        _message.value = "The invitation could not be read"
    }

    fun tableFileOpenedAsInvitation() {
        _message.value = "This is a table file, not an invitation."
    }

    fun invitationScannerPermissionDenied(permanently: Boolean) {
        _message.value = if (permanently) {
            "Camera access is off. Enable it in Android Settings, or choose an invitation file."
        } else {
            "Camera access was not granted. You can try again or choose an invitation file."
        }
    }

    fun invitationScannerUnavailable(hasCamera: Boolean) {
        _message.value = if (hasCamera) {
            "The camera could not be started. Choose an invitation file instead."
        } else {
            "This device has no camera. Choose an invitation file instead."
        }
    }

    fun invitationShareFailed(tableId: String? = null, fileWritten: Boolean = false) {
        val message = if (fileWritten) "The invitation was prepared, but its sharing status could not be updated."
            else "The invitation could not be prepared for sharing"
        if (tableId != null) tableMessages[tableId] = message
        if (tableId == null || (workspace?.selectedTableId?.value == tableId && !_workspaceUiState.value.showTables)) {
            _message.value = message
        }
    }

    fun showMessage(text: String) {
        _message.value = text
    }

    fun clearMessage() {
        _message.value = null
    }

    fun attachRestoreArchive(file: java.io.File, displayName: String, byteCount: Long, requestId: Long) {
        val request = pendingRestorePicker?.takeIf { it.id == requestId }
        if (request != null) pendingRestorePicker = null
        val draft = _restoreDraft.value
        if (request == null || request.workflow != restoreWorkflow || draft == null || draft.saving) {
            file.delete()
            return
        }
        identifyingRestoreFile?.cancel()
        val previous = restoreArchiveFile
        if (previous != null && previous != file) previous.delete()
        restoreArchiveFile = file
        val owner = workspace
        _restoreDraft.value = draft.copy(fileName = displayName.ifBlank { "recovery.table" },
            fileMeta = formatRestoreArchiveSize(byteCount), attempted = false, savedTable = null, identifyingFile = owner != null)
        if (owner != null) identifyingRestoreFile = viewModelScope.launch {
            try {
                val saved = owner.identifyRecoveryFile(file)
                if (restoreWorkflow == request.workflow && restoreArchiveFile == file)
                    _restoreDraft.value = _restoreDraft.value?.copy(savedTable = saved, identifyingFile = false,
                        words = if (saved != null) "" else _restoreDraft.value?.words.orEmpty())
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) {
                if (restoreWorkflow == request.workflow && restoreArchiveFile == file) {
                    restoreArchiveFile = null
                    file.delete()
                    _restoreDraft.value = _restoreDraft.value?.copy(fileName = null, fileMeta = null, savedTable = null, identifyingFile = false)
                    _message.value = "This browser could not verify its saved seat. Check that you chose its recovery file. Full recovery in a fresh profile also requires your recovery phrase or signing device."
                }
            }
        }
    }

    fun restoreArchivePickerCanceled(requestId: Long) {
        if (pendingRestorePicker?.id == requestId) pendingRestorePicker = null
    }

    fun restoreArchiveReadFailed(requestId: Long) {
        val request = pendingRestorePicker?.takeIf { it.id == requestId } ?: return
        pendingRestorePicker = null
        if (request.workflow == restoreWorkflow && _restoreDraft.value != null) {
            _message.value = "The recovery file could not be read"
        }
    }

    fun restoreArchiveTooLarge(requestId: Long) {
        val request = pendingRestorePicker?.takeIf { it.id == requestId } ?: return
        pendingRestorePicker = null
        if (request.workflow == restoreWorkflow && _restoreDraft.value != null) {
            _message.value = "The recovery file is too large (maximum 128 KiB)."
        }
    }

    fun invitationOpenedAsRestore(requestId: Long) {
        val request = pendingRestorePicker?.takeIf { it.id == requestId } ?: return
        pendingRestorePicker = null
        if (request.workflow == restoreWorkflow && _restoreDraft.value != null) {
            _message.value = "This is an invitation, not a table file."
        }
    }

    private fun kitTableKey(): String = workspace?.selectedTableId?.value ?: "standalone"

    private fun ownsRecoveryView(id: String, engine: RoundtableRepository, route: Long): Boolean =
        route == routeGeneration && id == kitTableKey() && selectedEngine() === engine

    private suspend fun <T> recoveryKitAttempt(block: suspend () -> T): Result<T> = try {
        Result.success(block())
    } catch (canceled: CancellationException) {
        currentCoroutineContext().ensureActive()
        // A retired table request may refuse while this UI observer remains alive.
        Result.failure(canceled)
    } catch (failure: Exception) { Result.failure(failure) }

    private fun restoreSelectedRecoveryGate(retryUnreadable: Boolean = false) {
        if (_recoveryKit.value != null || _workspaceUiState.value.showTables ||
            _createVisible.value || _joinVisible.value || _welcomeVisible.value || _restoreDraft.value != null ||
            snapshot.value is RoundtableSnapshot.InvitationReview || invitationNavigationPending) return
        val id = kitTableKey()
        val engine = selectedEngine()
        val route = routeGeneration
        val original = engine.snapshots.value
        viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                considerRecoveryKit(original, retryUnreadable)
                publishPresented()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (ownsRecoveryView(id, engine, route)) {
                    if (original is RoundtableSnapshot.Wallet &&
                        (engine.snapshots.value as? RoundtableSnapshot.Wallet)?.identity == original.identity) {
                        unreadableRecoveryGate = RecoveryGateOwner(id, engine, original.identity.walletId) to route
                    }
                    _message.value = RECOVERY_UNREADABLE
                    publishPresented()
                }
            }
        }
    }

    private fun dismissRecoveryOverlays() {
        if (_recoveryKit.value?.saving == true) return
        _recoveryKit.value = null
        seedReadGeneration++
        _settingsSeed.value = null
        publishPresented()
    }

    private fun publishPresented(live: RoundtableSnapshot = snapshot.value) {
        val id = kitTableKey()
        val unreadable = live is RoundtableSnapshot.Wallet && unreadableRecoveryGate?.let { (owner, route) ->
            owner.walletId == live.identity.walletId && ownsRecoveryView(owner.id, owner.engine, route)
        } == true
        val shown = when {
            _recoveryKit.value != null -> live
            live is RoundtableSnapshot.Wallet && (recoveryGateLoading ?: recoveryGateWaiting)?.let { (owner, route) ->
                owner != confirmedRecoveryGate?.first && owner.walletId == live.identity.walletId &&
                    ownsRecoveryView(owner.id, owner.engine, route)
            } == true -> heldFormation?.takeIf { it.first == id }?.second
                ?: RoundtableSnapshot.Opening(true, live.tableName, live.threshold, live.participantCount)
            live is RoundtableSnapshot.Wallet && unreadable ->
                RoundtableSnapshot.Opening(false, live.tableName, live.threshold, live.participantCount, recoveryStatusUnreadable = true)
            live is RoundtableSnapshot.Wallet && id in expectKitTables ->
                heldFormation?.takeIf { it.first == id }?.second ?: live
            else -> live
        }
        _presentedSnapshot.value = shown
        // Something other than the table's own state is shown on purpose: held back for a recovery kit.
        shownOnPurpose = shown !== live
        // What is shown has moved; the selected table's row in the list goes with it.
        workspace?.let { owner ->
            val state = _workspaceUiState.value
            _workspaceUiState.value = state.copy(tables = rowsForScreens(owner.tables.value, state.selectedTableId))
        }
        openSelectedShortcut()
    }

    /** A collection card may select a different wallet whose recovery check is still in flight. */
    private fun openSelectedShortcut() {
        val shortcut = proposalShortcut ?: return
        val (owner, route, motionId, navigation) = shortcut
        val wallet = owner.engine.snapshots.value as? RoundtableSnapshot.Wallet
        if (!ownsRecoveryView(owner.id, owner.engine, route) || _workspaceUiState.value.showTables || _recoveryKit.value != null ||
            (wallet != null && wallet.identity.walletId != owner.walletId) ||
            (navigation != null && visibleOwner != null && visibleOwner?.navigation != navigation)) {
            proposalShortcut = null
            return
        }
        if (confirmedRecoveryGate != (owner to route) || visibleWallet(owner.walletId) == null) return
        proposalShortcut = null
        onAction(RoundtableAction.ForTable(owner.id, RoundtableAction.SelectTab(WalletTab.WALLET)))
        onAction(RoundtableAction.ForTable(owner.id, RoundtableAction.OpenMotion(motionId)))
    }

    /** The selected table and what is shown for it, from when its row in the list was last seen to equal that. */
    private var shownRow: Pair<String, RoundtableSnapshot>? = null
    /** True while what is shown was chosen in place of the table's own state (see [publishPresented]). */
    private var shownOnPurpose = false

    /**
     * The list of tables as the screens get it. The screens act on a table (a tap, an invitation's
     * QR view) only while the selected table's row equals what is shown, so that nothing is ever
     * sent to a table other than the one on screen. But a row is refreshed the moment its table
     * changes, and what is shown follows only once the recovery gate has been consulted, which
     * waits its turn behind the table's other work. While it waits, the row would be ahead of the
     * screen and every tap on the table would be dropped: for an instant on a phone, for half a
     * second at a time in a browser.
     *
     * So the selected table's row is kept at what is shown, from the moment the two are seen
     * equal until what is shown or the selection changes. What is shown is then still that
     * table's own, only a refresh behind, and the row catches up with it. A screen that shows
     * something else on purpose (a finished table still drawn as forming until its recovery kit
     * is ready, an invitation over a table) is left to differ from the row as before: the
     * screens then hold their taps, which is what that difference is for.
     */
    private fun rowsForScreens(tables: List<RoundtableTableSummary>, selected: String?): List<RoundtableTableSummary> {
        val shown = _presentedSnapshot.value
        val row = tables.firstOrNull { it.id == selected }
        val rowWallet = row?.snapshot as? RoundtableSnapshot.Wallet
        // The retry button is scoped to the table whose marker failed. Align that row only
        // while its underlying wallet still matches the one the button will recheck.
        if (shown is RoundtableSnapshot.Opening && !shown.waiting && rowWallet != null &&
            unreadableRecoveryGate?.let { (owner, route) ->
                owner.id == selected && ownsRecoveryView(owner.id, owner.engine, route) &&
                    owner.walletId == rowWallet.identity.walletId
            } == true) {
            shownRow = null
            return tables.map { if (it.id == selected) it.copy(snapshot = shown) else it }
        }
        if (selected == null || row == null || shownOnPurpose) { shownRow = null; return tables }
        if (row.snapshot == shown) { shownRow = selected to shown; return tables }
        if (shownRow?.let { it.first == selected && it.second == shown } == true) {
            return tables.map { if (it.id == selected) it.copy(snapshot = shown) else it }
        }
        shownRow = null
        return tables
    }

    private suspend fun considerRecoveryKit(current: RoundtableSnapshot, retryUnreadable: Boolean = false) {
        if (recoveryCompletion != null) return
        if (current !is RoundtableSnapshot.Wallet) {
            confirmedRecoveryGate = null
            unreadableRecoveryGate = null
            recoveryGateWaiting = null
        }
        if (current is RoundtableSnapshot.Opening) {
            dismissRecoveryOverlays()
            return
        }
        // A saved acceptance may install directly into Wallet before Joining is observed.
        // Remember the recovery journey even while another route is visible, without
        // borrowing an engine, reading words, or writing markers on the pending facade.
        if (current is RoundtableSnapshot.SetupPending) {
            val id = kitTableKey()
            if (workspace == null || current.context.localId == id) {
                expectKitTables.add(id)
                heldFormation = id to current
            }
            return
        }
        if (_restoreDraft.value != null ||
            _joinVisible.value || _welcomeVisible.value) return
        val id = kitTableKey()
        if (workspace != null && workspace.selectedTableId.value == null) return
        val engine = selectedEngine()
        val route = routeGeneration
        when (current) {
            is RoundtableSnapshot.CreatorFormation, is RoundtableSnapshot.Joining -> {
                val ticket = ++recoveryGateGeneration
                expectKitTables.add(id)
                heldFormation = id to current
                recoveryKitAttempt { engine.markRecoveryKit(RecoveryKitRecord.PENDING) }
                if (ticket != recoveryGateGeneration || !ownsRecoveryView(id, engine, route) || snapshot.value != current) return
                val frostRecovery = current.frostRecoveryRequirement()
                if (frostRecovery != null) beginFrostFormationRecoveryKit(id, current, frostRecovery, engine)
                else viewModelScope.launch { loadKitWords(engine, id) }
            }
            is RoundtableSnapshot.Wallet -> {
                // Not over a route the person chose; selecting the wallet again restores its gate.
                if (_workspaceUiState.value.showTables || _createVisible.value) return
                // An unreadable marker cannot be interpreted as legacy consent to skip setup.
                val owner = RecoveryGateOwner(id, engine, current.identity.walletId)
                val loading = owner to route
                // A completed checklist belongs to this opened wallet. Balance, relay and
                // proposal updates need no further disk read until the route or owner changes.
                if (confirmedRecoveryGate == loading && id !in expectKitTables && _recoveryKit.value == null) return
                if (recoveryGateLoading == loading || (unreadableRecoveryGate == loading && !retryUnreadable)) return
                // A cold workspace can publish the wallet while its foreground owner is still
                // being admitted. Read the backup record once that owner can serve the read.
                if (workspace != null && id !in workspace.readyTableIds.value) {
                    recoveryGateWaiting = loading
                    publishPresented()
                    return
                }
                recoveryGateWaiting = null
                val ticket = ++recoveryGateGeneration
                recoveryGateLoading = loading
                publishPresented()
                // The mark is the wallet's, not one reading of the wallet's state. That state
                // changes while the mark is read: on a busy table, more often than a reading
                // takes. An answer thrown away because the state had moved would be thrown away
                // every time, and the screen would stay on what is held in front of the wallet
                // (its setup, or an opening notice) for as long as the table was busy. So the
                // answer stands while this is still the wallet it was asked about.
                fun walletNow() = (snapshot.value as? RoundtableSnapshot.Wallet)?.takeIf {
                    ticket == recoveryGateGeneration && ownsRecoveryView(id, engine, route) &&
                        it.identity.walletId == current.identity.walletId
                }
                try {
                    var read = recoveryKitAttempt { engine.recoveryKitRecord() }
                    val failure = read.exceptionOrNull()
                    if (failure != null && (failure is CancellationException || isTemporaryRoundtableReadFailure(failure))) {
                        // Starting the verified member's execution can retire the read that
                        // was queued during opening. Re-read the marker for that same wallet.
                        yield()
                        if (walletNow() == null) return
                        read = recoveryKitAttempt { engine.recoveryKitRecord() }
                    }
                    val wallet = walletNow() ?: return
                    // A transient read failure does not revoke a DONE read from this
                    // wallet owner. Otherwise keep the gate closed until a read succeeds.
                    val record = read.getOrElse {
                        if (confirmedRecoveryGate?.first == owner) {
                            confirmedRecoveryGate = loading
                            return
                        }
                        unreadableRecoveryGate = loading
                        _message.value = RECOVERY_UNREADABLE
                        return
                    }
                    unreadableRecoveryGate = null
                    if (_message.value == RECOVERY_UNREADABLE) _message.value = null
                    when (record) {
                        RecoveryKitRecord.DONE -> {
                            confirmedRecoveryGate = loading
                            expectKitTables.remove(id)
                            if (heldFormation?.first == id) heldFormation = null
                            // A failed earlier read may have installed a conservative gate.
                            // Only the current owner's successful DONE read can clear it;
                            // dismissRecoveryOverlays retains an in-flight recovery export.
                            if (_recoveryKit.value?.let { it.tableId == id.takeUnless { workspace == null } } == true) {
                                dismissRecoveryOverlays()
                            }
                        }
                        RecoveryKitRecord.PENDING -> {
                            confirmedRecoveryGate = null
                            beginRecoveryKit(id, wallet, engine)
                        }
                        RecoveryKitRecord.NONE -> if (id in expectKitTables || wallet.walletType == RoundtableWalletType.FROST) {
                            recoveryKitAttempt { engine.markRecoveryKit(RecoveryKitRecord.PENDING) }
                            beginRecoveryKit(id, walletNow() ?: return, engine)
                        } else {
                            val saved = recoveryKitAttempt { engine.markRecoveryKit(RecoveryKitRecord.DONE) }
                            if (saved.isSuccess && walletNow() != null) confirmedRecoveryGate = loading
                        }
                    }
                } finally {
                    if (recoveryGateLoading === loading) recoveryGateLoading = null
                    publishPresented()
                }
            }
            else -> Unit
        }
    }

    private suspend fun loadKitWords(engine: RoundtableRepository, id: String) {
        if (cachedKitTable != id || cachedKitEngine !== engine) {
            cachedKitTable = id
            cachedKitEngine = engine
            cachedKitWords = null
            cachedKitWordsReady = false
        }
        if (cachedKitWordsReady) return
        val words = try { engine.softwareCustodyWords() }
        catch (canceled: CancellationException) { throw canceled }
        catch (_: Exception) { null }
        if (cachedKitTable == id && cachedKitEngine === engine) {
            cachedKitWords = words
            cachedKitWordsReady = true
        }
    }

    private suspend fun beginFrostFormationRecoveryKit(
        id: String, formation: RoundtableSnapshot, requirement: RoundtableFrostRecoveryRequirement, engine: RoundtableRepository,
    ) {
        if (_workspaceUiState.value.showTables || (workspace != null && workspace.selectedTableId.value != id)) return
        val routeBefore = chosenRouteVisible()
        val route = routeGeneration
        loadKitWords(engine, id)
        if (!ownsRecoveryView(id, engine, route)) return
        // Not over a route the person chose while the words were read.
        if (workspace != null && (workspace.selectedTableId.value != id || (!routeBefore && chosenRouteVisible()))) return
        val tableId = id.takeUnless { workspace == null }
        val previous = _recoveryKit.value?.takeIf { it.tableId == tableId }
        val backupState = previous.frostBackupProgress(requirement.progress.backupState)
        _recoveryKit.value = RoundtableRecoveryKit(
            tableId = tableId, tableName = requirement.tableName,
            fileName = recoveryArchiveFileName(requirement.tableName, walletType = RoundtableWalletType.FROST),
            threshold = requirement.threshold, participantCount = requirement.participantCount,
            words = cachedKitWords.takeIf { cachedKitTable == id && cachedKitEngine === engine && cachedKitWordsReady }.orEmpty(),
            revealed = previous?.revealed == true, wordsConfirmed = previous?.wordsConfirmed == true,
            fileSaved = previous?.fileSaved == true && backupState == RoundtableFrostBackupState.VERIFIED,
            saving = previous?.saving == true, descriptorCopied = previous?.descriptorCopied == true,
            walletType = RoundtableWalletType.FROST, frostBackupState = backupState,
            frostActivated = requirement.progress.activated || previous?.frostActivated == true,
        )
        publishPresented(formation)
    }

    /** A route the person chose is on screen; a table's recovery gate waits until they return to it. */
    private fun chosenRouteVisible() = _workspaceUiState.value.showTables || _createVisible.value || _joinVisible.value ||
        _restoreDraft.value != null || _welcomeVisible.value

    private suspend fun beginRecoveryKit(id: String, wallet: RoundtableSnapshot.Wallet, engine: RoundtableRepository) {
        if (_recoveryKit.value != null) return
        if (workspace != null && workspace.selectedTableId.value != id) return
        val route = routeGeneration
        if (!(cachedKitWordsReady && cachedKitTable == id && cachedKitEngine === engine)) {
            val provisional = heldFormation?.first != id
            if (provisional) assignRecoveryKit(id, wallet, words = emptyList())
            loadKitWords(engine, id)
            if (!ownsRecoveryView(id, engine, route)) return
            // A route the person chose while the words were read took the provisional kit down.
            // Do not put it back over that route; selecting the wallet again restores the gate.
            if (workspace != null && (if (provisional) _recoveryKit.value == null else chosenRouteVisible())) return
        }
        val words = cachedKitWords.takeIf { cachedKitTable == id && cachedKitEngine === engine && cachedKitWordsReady }
        assignRecoveryKit(id, wallet, words)
    }

    private fun assignRecoveryKit(
        id: String,
        wallet: RoundtableSnapshot.Wallet,
        words: List<String>?,

    ) {
        val tableId = id.takeUnless { workspace == null }
        val previous = _recoveryKit.value?.takeIf { it.tableId == tableId && it.walletType == wallet.walletType }
        _recoveryKit.value = RoundtableRecoveryKit(
            tableId = tableId,
            tableName = wallet.tableName,
            fileName = recoveryArchiveFileName(wallet.tableName, wallet.mySeatNumber, wallet.walletType),
            threshold = wallet.threshold,
            participantCount = wallet.participantCount,

            words = words.orEmpty(),
            revealed = previous?.revealed == true,
            wordsConfirmed = previous?.wordsConfirmed == true,
            fileSaved = previous?.fileSaved == true,
            saving = previous?.saving == true,
            descriptorCopied = previous?.descriptorCopied == true,
            walletType = wallet.walletType,
            frostBackupState = previous.frostBackupProgress(wallet.formationProgress?.frost?.backupState ?: RoundtableFrostBackupState.REQUIRED),
            frostActivated = wallet.formationProgress?.frost?.activated == true || previous?.frostActivated == true,
        )
        if (heldFormation?.first == id) heldFormation = null
        publishPresented(wallet)
    }

    private fun handleRecoveryKit(action: RoundtableAction, engine: RoundtableRepository, targetTableId: String?): Boolean {
        if (engine.snapshots.value is RoundtableSnapshot.SetupPending) {
            return action in setOf(RoundtableAction.RevealRecoveryWords, RoundtableAction.ConfirmRecoveryWords,
                RoundtableAction.SaveRecoveryFile, RoundtableAction.CopyRecoveryDescriptor,
                RoundtableAction.OpenFormedWallet, RoundtableAction.ReexportRecoveryKit,
                RoundtableAction.RevealSettingsSeed, RoundtableAction.ConfirmSettingsSeedReveal,
                RoundtableAction.CloseSettingsSeed, RoundtableAction.CopyCoinEscapeDescriptor)
        }
        val kit = _recoveryKit.value
        when (action) {
            RoundtableAction.RevealRecoveryWords -> {
                if (kit != null) _recoveryKit.value = kit.copy(revealed = true)
            }
            RoundtableAction.ConfirmRecoveryWords -> {
                if (kit != null && kit.revealed && kit.words.size == 12) {
                    _recoveryKit.value = kit.copy(wordsConfirmed = true)
                }
            }
            RoundtableAction.SaveRecoveryFile -> {
                if (kit != null && !kit.saving && !kit.fileSaved) {
                    startRecoveryExport(engine, kit.tableId, kit.fileName, kit)
                }
            }
            RoundtableAction.CopyRecoveryDescriptor -> copyDescriptor(engine, kit)
            RoundtableAction.OpenFormedWallet -> if (kit?.canOpenWallet == true) openFormedWallet(engine)
            RoundtableAction.ReexportRecoveryKit -> reexportRecovery(engine, targetTableId)
            RoundtableAction.RevealSettingsSeed -> revealSettingsSeed(engine)
            RoundtableAction.ConfirmSettingsSeedReveal ->
                _settingsSeed.value = _settingsSeed.value?.copy(revealed = true)
            RoundtableAction.CloseSettingsSeed -> {
                seedReadGeneration++
                _settingsSeed.value = null
            }
            RoundtableAction.CopyCoinEscapeDescriptor -> copyDescriptor(engine, kit)
            else -> return false
        }
        return true
    }

    private fun openFormedWallet(engine: RoundtableRepository) {
        val kit = _recoveryKit.value ?: return
        if (!kit.canOpenWallet || recoveryCompletion != null) return
        val id = kitTableKey()
        val route = routeGeneration
        val completion = Any()
        recoveryCompletion = completion
        recoveryGateGeneration++
        val saving = kit.copy(saving = true)
        _recoveryKit.value = saving
        viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            fun ownsResult() = recoveryCompletion === completion && ownsRecoveryView(id, engine, route) &&
                _recoveryKit.value?.tableId == kit.tableId
            try {
                val saved = recoveryKitAttempt { engine.markRecoveryKit(RecoveryKitRecord.DONE) }
                if (!ownsResult()) return@launch
                if (saved.isFailure) {
                    _message.value = "Recovery setup could not be saved. Try again."
                    return@launch
                }
                val wallet = engine.snapshots.value as? RoundtableSnapshot.Wallet
                confirmedRecoveryGate = wallet?.let { RecoveryGateOwner(id, engine, it.identity.walletId) to route }
                expectKitTables.remove(id)
                if (heldFormation?.first == id) heldFormation = null
                _recoveryKit.value = null
                _settingsSeed.value = null
                showTables(false)
                _message.value = null
                publishPresented()
            } finally {
                if (ownsResult()) _recoveryKit.value = _recoveryKit.value?.copy(saving = false)
                else if (_recoveryKit.value === saving) _recoveryKit.value = null
                if (recoveryCompletion === completion) recoveryCompletion = null
                if (!ownsRecoveryView(id, engine, route)) restoreSelectedRecoveryGate()
            }
        }
    }

    private fun reexportRecovery(engine: RoundtableRepository, targetTableId: String?) {
        if (_recoveryKit.value?.saving == true) return
        val wallet = engine.snapshots.value as? RoundtableSnapshot.Wallet
        val name = wallet?.tableName ?: _recoveryKit.value?.tableName ?: return
        val seat = wallet?.mySeatNumber ?: (selectedEngine().snapshots.value as? RoundtableSnapshot.Wallet)?.mySeatNumber
        startRecoveryExport(engine, targetTableId ?: _recoveryKit.value?.tableId, recoveryArchiveFileName(name, seat, wallet?.walletType ?: _recoveryKit.value?.walletType), null)
    }

    private fun copyDescriptor(engine: RoundtableRepository, kit: RoundtableRecoveryKit?) {
        val route = routeGeneration
        val table = workspace?.selectedTableId?.value
        viewModelScope.launch {
            val descriptors = try {
                withContext(Dispatchers.IO) { engine.publicDescriptors() }
            } catch (canceled: CancellationException) { throw canceled
            } catch (_: Exception) {
                null
            }
            if (route != routeGeneration || table != workspace?.selectedTableId?.value || selectedEngine() !== engine) return@launch
            if (descriptors == null || descriptors.externalDescriptor.isBlank() || descriptors.internalDescriptor.isBlank()) {
                _message.value = "Both receive and change descriptors are required to copy this wallet."
                return@launch
            }
            _effects.tryEmit(RoundtableEffect.CopyPlainText("Descriptors", descriptors.externalDescriptor + "\n" + descriptors.internalDescriptor))
            if (kit != null && _recoveryKit.value?.tableId == kit.tableId) {
                _recoveryKit.value = _recoveryKit.value?.copy(descriptorCopied = true)
            }
        }
    }

    private fun revealSettingsSeed(engine: RoundtableRepository) {
        if (_settingsSeed.value != null) return
        val generation = ++seedReadGeneration
        val route = routeGeneration
        val table = workspace?.selectedTableId?.value
        viewModelScope.launch {
            val words = try {
                withContext(Dispatchers.IO) { engine.softwareCustodyWords() }
            } catch (cancelled: CancellationException) { throw cancelled
            } catch (_: Exception) {
                null
            }
            if (generation != seedReadGeneration || route != routeGeneration ||
                table != workspace?.selectedTableId?.value || runCatching { selectedEngine() }.getOrNull() !== engine) return@launch
            if (words.isNullOrEmpty()) {
                _message.value = "This table has no software recovery phrase"
                return@launch
            }
            _settingsSeed.value = RoundtableSettingsSeed(words = words)
        }
    }

    private fun handleRestore(action: RoundtableAction): Boolean {
        if (action is RoundtableAction.ClearMatchedRestoreFile) {
            val draft = _restoreDraft.value ?: return true
            val saved = draft.savedTable ?: return true
            if (!draft.saving && saved.tableId == action.tableId && saved.revision == action.revision) {
                clearRestore()
                _restoreDraft.value = RoundtableRestoreDraft()
                _message.value = null
            }
            return true
        }
        if (action == RoundtableAction.OpenRestore) {
            beginRestore()
            return true
        }
        val draft = _restoreDraft.value
        if (draft == null) {
            return action is RoundtableAction.EditRestoreWords ||
                action == RoundtableAction.SubmitRestore ||
                action == RoundtableAction.CancelRestore ||
                action == RoundtableAction.PickRestoreFile
        }
        when (action) {
            is RoundtableAction.EditRestoreWords ->
                if (!draft.saving) _restoreDraft.value = draft.copy(words = action.words, attempted = false)
            RoundtableAction.PickRestoreFile -> beginRestoreFileSelection()?.let { request ->
                if (!_effects.tryEmit(RoundtableEffect.OpenRestorePicker(request))) restoreArchivePickerCanceled(request)
            }
            RoundtableAction.SubmitRestore -> submitRestore(draft)

            RoundtableAction.CancelRestore -> if (!draft.saving) { cancelRestore(); returnFromTableForm(restoreReturnTables) }
            else -> return false
        }
        return true
    }

    private fun beginRestore() {
        if (_createForm.value.saving || _walletRelaySavePending.value) return
        if (_restoreDraft.value?.saving == true || _recoveryKit.value?.saving == true) return
        dismissRecoveryOverlays()
        if (_restoreDraft.value == null) {
            enterTableForm()
            restoreReturnTables = _workspaceUiState.value.showTables
        }
        routeGeneration++
        _restoreDraft.value = _restoreDraft.value ?: RoundtableRestoreDraft()
        _joinVisible.value = false
        _createVisible.value = false
        _welcomeVisible.value = false
        showTables(false)
    }

    private fun submitRestore(draft: RoundtableRestoreDraft) {
        if (!draft.canRestore) {
            _restoreDraft.value = draft.copy(attempted = true)
            return
        }
        val savedTable = draft.savedTable
        if (savedTable != null) {
            val owner = workspace ?: return
            val file = restoreArchiveFile ?: return
            _restoreDraft.value = draft.copy(saving = true)
            launchCommand(fallbackMessage = "The saved table could not be loaded.", ownsTableMessage = false,
                onSuccess = {
                    if (restoreArchiveFile == file) {
                        clearRestore()
                        _welcomeVisible.value = false
                        showTables(false)
                        restoreSelectedRecoveryGate()
                    }
                }, onFinished = { _restoreDraft.value = _restoreDraft.value?.copy(saving = false) },
                failureMessage = { if (it is RoundtableTableCapacityException) "Unload a table to make room." else "The recovery file could not be matched to the original seat." },
            ) { owner.loadSavedTable(file, savedTable) }
            return
        }
        val fromWords = softwareCustodyFromWords
        val file = restoreArchiveFile
        if (fromWords == null || file == null) {
            _message.value = "The table could not be restored"
            return
        }
        val words = draft.wordList
        _restoreDraft.value = draft.copy(saving = true)
        launchCommand(
            fallbackMessage = "The file could not be opened with those words.",
            ownsTableMessage = false,
            keepsAutomaticWorkActive = true,
            onSuccess = {
                if (finishRestoredRecoverySetup()) {
                    val kept = restoreArchiveFile
                    restoreArchiveFile = null
                    kept?.delete()
                    _restoreDraft.value = null
                    showTables(false)
                }
            },
            onFinished = { _restoreDraft.value = _restoreDraft.value?.copy(saving = false) },
            failureMessage = { restoreFailureMessage(it) },
        ) {
            restoreWithWords(file, words, fromWords)
        }
    }

    private suspend fun finishRestoredRecoverySetup(): Boolean {
        val engine = selectedEngine()
        val id = kitTableKey()
        val route = routeGeneration
        val saved = recoveryKitAttempt { engine.markRecoveryKit(RecoveryKitRecord.DONE) }
        if (!ownsRecoveryView(id, engine, route)) return false
        _message.value = if (saved.isFailure)
            "The wallet was restored, but recovery setup could not be updated. Reopen it to finish."
        else null
        return true
    }

    private suspend fun restoreWithWords(file: File, words: List<String>, fromWords: (List<String>) -> ByteArray) {
        if (words.size != 12) throw RestorePhraseRejected()
        val custody = try { fromWords(words) } catch (_: Exception) { throw RestorePhraseRejected() }
        try {
            if (custody.size != TABLE_CUSTODY_BYTES) throw RestorePhraseRejected()
            repository.offerSoftwareCustody(custody)
        } finally { custody.fill(0) }
        repository.restoreTable(file)
    }

    private fun cancelRestore() {
        if (_restoreDraft.value?.saving != true) clearRestore()
    }

    /** The browser may freeze this document and later paint the exact same canvas again. */
    internal fun maskRecoverySecrets() {
        seedReadGeneration++
        _settingsSeed.value = null
        _recoveryKit.value?.takeIf { it.revealed }?.let { _recoveryKit.value = it.copy(revealed = false) }
    }

    private fun clearRestore() {
        identifyingRestoreFile?.cancel()
        identifyingRestoreFile = null
        restoreWorkflow++
        restoreArchiveFile?.delete()
        restoreArchiveFile = null
        _restoreDraft.value = null
    }

    private fun offerMintedSoftwareCustody(): Boolean {
        val mint = mintSoftwareCustody ?: return false
        val minted = try {
            mint()
        } catch (_: Exception) {
            _message.value = "The table could not be created"
            return false
        }
        if (minted.words.size != 12 || minted.blob.size != TABLE_CUSTODY_BYTES) {
            minted.blob.fill(0)
            _message.value = "The table could not be created"
            return false
        }
        try {
            repository.offerSoftwareCustody(minted.blob)
        } finally {
            minted.blob.fill(0)
        }
        return true
    }

    private fun commitCreateTable(draft: RoundtableTableDraft) {
        _createForm.value = _createForm.value.copy(draft = draft, saving = true)
        var created = false
        launchCommand(
            fallbackMessage = "The table could not be created",
            ownsTableMessage = false,
            keepsAutomaticWorkActive = true,
            onSuccess = { _createVisible.value = false; showTables(false) },
            onFinished = {
                // A created table has used its form: the next New table starts empty, on the
                // lowest rule, wherever the founder went meanwhile. A failure keeps what was typed.
                _createForm.value = if (created) RoundtableCreateForm() else _createForm.value.copy(saving = false)
                if (workspace == null && snapshot.value !is RoundtableSnapshot.Welcome) _createVisible.value = false
            },
        ) { repository.createTable(draft); created = true }
    }

    private fun commitAcceptInvitation(action: RoundtableAction.AcceptInvitation) {
        if ((snapshot.value as? RoundtableSnapshot.InvitationReview)?.facts?.reviewId != action.reviewId) return
        launchCommand(
            "The invitation decision could not be saved. Open the review again to reconcile it.",
            coalesce = repository to "accept-invitation:${action.reviewId}",
            ownsTableMessage = false,
            keepsAutomaticWorkActive = true,
            onSuccess = { showTables(false) },
        ) { repository.acceptInvitation(action.reviewId, optionalInitialMemberName(action.initialMemberName)) }
    }

    private fun restoreFailureMessage(failure: Throwable): String {
        if (failure is RoundtableRecoveryFileRefused) return failure.reason.notice
        val wrong = roundtableNativeFailure(failure) as? RoundtableOperationFailure.WrongRoundtableFile
            ?: roundtableNativeFailure(failure.cause) as? RoundtableOperationFailure.WrongRoundtableFile
        val common = (failure as? RoundtableOperationException)?.failure
            ?: (failure.cause as? RoundtableOperationException)?.failure
        if ((wrong != null && !wrong.foundTable) || (common is RoundtableOperationFailure.WrongRoundtableFile && !common.foundTable)) return "This is an invitation, not a table file."
        val invalidDetails = if (roundtableNativeFailure(failure) === RoundtableOperationFailure.InvalidInput) roundtableNativeInvalidInputDetails(failure)
            else roundtableNativeInvalidInputDetails(failure.cause)
        if (invalidDetails == "the recovery file could not be read") return "The recovery file could not be read."
        if (roundtableDirectRecoveryCustodyMismatch(failure)) {
            return "The file could not be opened with those words."
        }
        if (invalidDetails == "this phrase does not match the recovery file") {
            return "The file could not be opened with those words."
        }
        return "The recovery file could not be read."
    }

    private fun launchCommand(
        fallbackMessage: String,
        keepsAutomaticWorkActive: Boolean = false,
        coalesce: Pair<RoundtableRepository, String>? = null,
        ownsTableMessage: Boolean = true,
        onFinished: () -> Unit = {},
        onSuccess: suspend () -> Unit = {},
        failureMessage: ((Throwable) -> String?)? = null,
        // Work the app started by itself. Its failure is not a notice: the person did nothing
        // that could be refreshed or tried again, and no later action would take the notice away.
        quiet: Boolean = false,
        command: suspend () -> Unit,
    ) {
        if (coalesce != null && !inFlightCommands.add(coalesce)) return
        val originTableId = workspace?.selectedTableId?.value.takeIf { ownsTableMessage }
        val originRoute = routeGeneration
        if (keepsAutomaticWorkActive) activeCeremonyCoordinator.onAutomaticCommandStarted()
        val commandLease = if (keepsAutomaticWorkActive) runCatching { selectedEngine().holdUserCommand() }.getOrNull() else null
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { command() }
                if (workspace == null || originRoute == routeGeneration) onSuccess()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                // Native exception prose may include transport or filesystem diagnostics. Keep
                // the UI boundary closed; redaction-safe state comes through typed snapshots.
                val safeMessage = when {
                    failure is RoundtableTableCapacityException ->
                        "You’ve reached the limit of ${failure.limit} open tables."
                    failure is RestorePhraseRejected || failure.cause is RestorePhraseRejected ->
                        "Those words are not a valid recovery phrase."
                    failure is WalletServerUnreachable || failure.cause is WalletServerUnreachable ->
                        "The wallet server is unreachable. Try again shortly."
                    else -> executionOutcomeMessage(failure)
                        ?: createFailureMessage(failure)
                        ?: failureMessage?.invoke(failure)
                        ?: fallbackMessage
                }
                if (quiet) return@launch
                if (originTableId != null) tableMessages[originTableId] = safeMessage
                if (workspace == null || (originRoute == routeGeneration &&
                        (originTableId == null || originTableId == workspace.selectedTableId.value))) {
                    _message.value = safeMessage
                    if (failure is RoundtableTableCapacityException && workspace != null)
                        _workspaceUiState.value = _workspaceUiState.value.openMenu(RoundtableTableMenu.MakeRoom)
                }
            } finally {
                if (coalesce != null) inFlightCommands.remove(coalesce)
                commandLease?.close()
                onFinished()
                updateDisplayedTable()
                if (keepsAutomaticWorkActive) {
                    activeCeremonyCoordinator.onAutomaticCommandFinished()
                }
            }
        }
    }

    /** Platform glue hangs its factory here (Android: RoundtableViewModelFactory.kt). */
    companion object
}

/** A canceled picker must retain any earlier durable FROST verification. */
internal fun canceledRecoveryExportKit(
    kit: RoundtableRecoveryKit,
    previousBackupState: RoundtableFrostBackupState?,
): RoundtableRecoveryKit = kit.copy(
    saving = false,
    frostBackupState = if (kit.frostBackupState == RoundtableFrostBackupState.VERIFIED)
        RoundtableFrostBackupState.VERIFIED else previousBackupState ?: kit.frostBackupState,
)

/** Formation snapshots can arrive after the active kit has verified its archive. */
internal fun RoundtableRecoveryKit?.frostBackupProgress(observed: RoundtableFrostBackupState): RoundtableFrostBackupState = when {
    observed == RoundtableFrostBackupState.VERIFIED -> observed
    this != null && (saving || (fileSaved && frostBackupState == RoundtableFrostBackupState.VERIFIED)) -> frostBackupState
    else -> observed
}

/** A failed new copy cannot revoke an earlier verified backup or claim unsaved bytes as saved. */
internal fun finishedRecoveryExportKit(
    kit: RoundtableRecoveryKit,
    ok: Boolean,
    previousBackupState: RoundtableFrostBackupState?,
    verifiedThisExport: Boolean,
): RoundtableRecoveryKit {
    val frost = kit.walletType == RoundtableWalletType.FROST
    val hadVerifiedBackup = previousBackupState == RoundtableFrostBackupState.VERIFIED ||
        kit.frostBackupState == RoundtableFrostBackupState.VERIFIED
    val finalBackupState = when {
        frost && (verifiedThisExport || hadVerifiedBackup) -> RoundtableFrostBackupState.VERIFIED
        !ok && frost -> RoundtableFrostBackupState.FAILED
        else -> kit.frostBackupState
    }
    return kit.copy(
        fileSaved = kit.fileSaved || (ok && (!frost || verifiedThisExport)),
        saving = false,
        frostBackupState = finalBackupState,
        frostActivated = kit.frostActivated || (frost && verifiedThisExport),
    )
}

private class RestorePhraseRejected : IllegalStateException()

private fun formatRestoreArchiveSize(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> "${bytes / 1024L} KB"
    else -> "${bytes / (1024L * 1024L)} MB"
}

private val CREATE_FAILURE_MESSAGES = setOf(
    "Invitation decisions are unavailable",
    "Close the current invitation first",
    "Open your saved tables first",
    "Another table installation is pending",
    "The saved Ledger account differs",
    "Saved table signing selection differs from its installation",
    "Ledger selection requires frozen installation consent",
)

private fun executionOutcomeMessage(failure: Throwable): String? =
    roundtableExecutionStatus(failure)?.let { status ->
        when (status) {
            RoundtableExecutionStatus.CANCELED -> "The operation was canceled. Refresh its status before trying again."
            RoundtableExecutionStatus.DEADLINE -> "The operation reached its time limit. Refresh its status before trying again."
            RoundtableExecutionStatus.DEFERRED -> "This operation is waiting for the current table owner. Try again shortly."
            RoundtableExecutionStatus.LIMITED -> "This operation reached its work limit. Refresh its status before trying again."
            RoundtableExecutionStatus.NEEDS_RECONCILE -> "RoundTable is checking the saved result."
        }
    }

private fun proposalOpenFailureMessage(failure: Throwable): String = when {
    failure is WalletServerUnreachable || failure.cause is WalletServerUnreachable ->
        "The Bitcoin server is unreachable. The proposal is still safe; try opening it again when the connection returns."
    roundtableExecutionStatus(failure) == RoundtableExecutionStatus.DEADLINE ->
        "The Bitcoin input check timed out. The proposal is still safe; try opening it again shortly."
    else -> "The proposal could not be opened. Reopen the review to check its current state."
}

private fun createFailureMessage(failure: Throwable): String? =
    generateSequence(failure) { previous -> previous.cause?.takeIf { it !== previous } }
        .mapNotNull { it.message }
        .firstOrNull { it in CREATE_FAILURE_MESSAGES }

/** Whether this failure, or anything it wraps, carries one of the native owner's named refusals. */
private fun Throwable.names(refusal: String): Boolean =
    generateSequence(this) { previous -> previous.cause?.takeIf { it !== previous } }
        .any { it.message?.contains(refusal) == true }

/** Said when the wallet's recovery mark cannot be read; a later reading that answers takes it back. */
private const val RECOVERY_UNREADABLE = "Recovery setup could not be read. Reopen this wallet and try again."
