/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import org.roundtable.platform.withPlatformReadDescriptor
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.roundtable.engine.BrowserException
import org.roundtable.engine.BrowserExecutionHandle

/** Shared application owner. A selection is never a native session or installation destination. */
internal class V3RoundtableWorkspace(
    private val runtimeHome: File,
    private val configuration: RoundtableRuntimeConfiguration,
    private val custody: RoundtableRuntimeCustody,
    private val invitationImports: InvitationImportStore,
    private val scope: CoroutineScope,
    private val custodyFor: (RoundtableSecretPurpose) -> RoundtableRuntimeCustody,
    private val clockSeconds: () -> Long = { System.currentTimeMillis() / 1_000L },
    private val factoryFor: ((V3RoundtableSessionTarget) -> V3RoundtableSessionFactory)? = null,
    decisionFactory: V3RoundtableSessionFactory? = null,
    override val memberLimit: Int = ROUNDTABLE_LOADED_TABLE_LIMIT,

    private val pathInspector: RoundtablePathInspector = AndroidRoundtablePathInspector,
    private val tableHomes: RoundtableTableHomeRecognizer = NativeRoundtableTableHomeRecognizer,
    monotonicMillis: () -> Long = { System.nanoTime() / 1_000_000 },
    checkDeadlineWait: suspend (Long) -> Unit = { delay(it) },
    private val openingBudgetMillis: Long = 10_000L,
    catalogFactory: (() -> RoundtableTableCatalog)? = null,
    private val deviceRequestClockNanos: () -> Long = System::nanoTime,
    private val custodyRequestBudgetFactory: (Long) -> RoundtableHostBudget = ::nativeRoundtableHostBudget,
    private val closingBudgetFactory: (Long) -> RoundtableClosingDeliveryBudget = ::NativeRoundtableClosingDeliveryBudget,
    private val closingDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val retainWalletsInBackground: Boolean = false,
    private val onForegroundOpen: (Boolean) -> Unit = {},
    private val beforeInitialWalletScan: (suspend () -> Unit)? = null,
    private val beforeInitialChainPoll: (suspend () -> Unit)? = null,
) : MultiTableRoundtableRepository {
    private val workspaceJob = SupervisorJob(scope.coroutineContext[Job])
    private val workspaceScope = CoroutineScope(scope.coroutineContext + workspaceJob)
    private val root = checkNotNull(runtimeHome.parentFile)
    private val developerLog = NativeRoundtableDeveloperLog(root)
    init { developerLog.reportStartup(configuration.network.wireName, BuildConfig.VERSION_NAME) }
    override suspend fun developerLogLifecycle(event: String) = withContext(Dispatchers.IO) {
        if (event in setOf("app.foreground", "app.background", "app.shutdown")) {
            developerLog.hostEvent(event, when (event) { "app.shutdown" -> "Reference wallet stopped"; "app.background" -> "Reference wallet backgrounded"; else -> "Reference wallet foregrounded" })
            if (event != "app.foreground") developerLog.flushRetained()
        }
        Unit
    }
    override suspend fun developerLogFaucet(tableId: String, amountSats: Long, outcome: MutinynetAirdropOutcome) = withContext(Dispatchers.IO) {
        // The engine reads only the numbers out of this message.
        developerLog.hostEvent(outcome.event, "amount=$amountSats ${outcome.counts}", table = tableId)
    }
    override suspend fun developerLogRawEvent(eventId: String) = developerLog.rawRelayEvent(eventId)
    override suspend fun developerLogPage(query: RoundtableDeveloperLogQuery) =
        developerLog.readRetained(query)
    override suspend fun developerLogCapture(level: RoundtableDeveloperLogLevel, table: String?, categories: List<RoundtableDeveloperLogCategory>) =
        developerLog.captureRetained(level, table, categories)
    override suspend fun developerLogExport(query: RoundtableDeveloperLogQuery) =
        developerLog.exportRetained(query)
    private val catalog = RoundtableCatalogOwner(catalogFactory ?: { RoundtableTableCatalog(root, configuration.network, memberLimit) })
    private val recoveryKitStore = RecoveryKitStore(File(root, "recovery-kit"))
    private val scheduler = RoundtableWorkScheduler()
    private val invitations = RoundtableInvitationOwner(
        decisionFactory ?: NativeV3RoundtableSessionFactory(runtimeHome, configuration, custody, invitationImports, custodyFor),
        workspaceScope, scheduler, clockSeconds, monotonicMillis = monotonicMillis, checkDeadlineWait = checkDeadlineWait,
    )
    private val admissions = Mutex()

    private val noticeRetention = Channel<Unit>(Channel.CONFLATED)
    @Volatile private var pendingSoftwareCustody: ByteArray? = null

    private val startingDeviceTables = mutableMapOf<String, Int>()
    private val views = Any()
    private val engines = linkedMapOf<String, V3RoundtableRepository>()
    private val validated = mutableSetOf<String>()
    // Presentation only. Pending comparison never grants a borrowable member.
    private val validatingEntries = mutableMapOf<String, String?>()
    private val borrowable = mutableSetOf<String>()
    private val facades = mutableMapOf<String, RoundtableRepository>()
    private val tableViews = linkedMapOf<String, MutableStateFlow<RoundtableSnapshot>>()
    private val observers = mutableMapOf<String, Job>()
    private class EngineTasks(val engine: V3RoundtableRepository, parent: Job, context: kotlin.coroutines.CoroutineContext) {
        val job = SupervisorJob(parent)
        val scope = CoroutineScope(context + job)
        var walletRecheck: Job? = null
        var pendingWalletOpen = false
    }
    private val engineTasks = mutableMapOf<String, EngineTasks>()
    private val reconcileChannels = mutableMapOf<String, Channel<Unit>>()
    private val reconcileWorkers = mutableMapOf<String, Job>()

    /** How often device work has made a table's reading out of date. Only ever counted up. */
    private val attentionDeviceWork = mutableMapOf<String, Long>()
    private val attentionChannels = mutableMapOf<String, Channel<Unit>>()
    private val attentionWorkers = mutableMapOf<String, Job>()
    private val lifecycleLock = Any()
    private val lifecycleEpoch = AtomicLong()
    private var lifecycleTail: Job? = null
    @Volatile private var lifecycleOpening = false
    @Volatile private var lifecycleFailed = false
    private val mutableReadyTableIds = MutableStateFlow(emptySet<String>())
    private val mutableTables = MutableStateFlow<List<RoundtableTableSummary>>(emptyList())
    private val mutableSelected = MutableStateFlow<String?>(null)
    private val mutableSnapshot = MutableStateFlow<RoundtableSnapshot>(welcome())
    private val mutableExecution = MutableStateFlow<RoundtableSnapshot>(welcome())
    private val mutableRuntime = MutableStateFlow(RoundtableRuntimeState.STOPPED)
    private val mutablePause = MutableStateFlow<RoundtableRuntimePauseReason?>(null)
    private val telemetry = MutableSharedFlow<RoundtableSchedulerTelemetry>(extraBufferCapacity = 64)
    private var proposedWalletRelays = configuration.relayUrls.toList()
    @Volatile private var initialized = false
    @Volatile private var foreground = false
    private var relayWakeOwner: RoundtableRelayWakeOwner? = null
    @Volatile private var installationChecking: String? = null
    @Volatile private var installationNeedsCheck: String? = null
    @Volatile private var installationRetrying: String? = null
    /** Immutable display facts read outside views; never an installed member capability. */
    @Volatile private var pendingSetupContext: RoundtableSetupContext? = null
    private val installationWake = Channel<Unit>(Channel.CONFLATED)
    private val installationWorker = workspaceScope.launch(Dispatchers.IO) {
        for (hint in installationWake) {
            val epoch = lifecycleEpoch.get()
            delay(500)
            admissions.withLock {
                if (!closed && foreground && !lifecycleOpening && lifecycleEpoch.get() == epoch) {
                    val pending = catalog.snapshot().installation
                    if (pending != null && (pending.localId == installationChecking || pending.localId == installationNeedsCheck)) {
                        try {
                            if (pending.localId == installationNeedsCheck) reconcileAcceptanceLocked(pending, epoch)
                            else recoverInstallationLocked(pending)
                        } catch (cancelled: CancellationException) { throw cancelled }
                        catch (_: Exception) { installationChecking = null; refreshViews() }
                    }
                }
            }
        }
    }
    @Volatile private var uiVisible = false
    @Volatile private var deviceUiEpoch = 0L
    @Volatile private var closed = false
    private var installing: Job? = null // guarded by lifecycleLock; survives screen cancellation until drained
    @Volatile private var sharedUnavailable = false
    private var selectionRevision = 0L
    private var displayedTableId: String? = null
    private var walletOverviewVisible = false
    private var walletOverviewEpoch = 0L

    override val tables = mutableTables.asStateFlow()
    override val readyTableIds = mutableReadyTableIds.asStateFlow()
    override val selectedTableId = mutableSelected.asStateFlow()
    // The catalog keeps it for each opened, created or joined table (RoundtableTableCatalog.select).
    override val lastOpenedTableId: String?
        get() = runCatching { catalog.observation().lastSelectedId }.getOrNull()
            ?.takeIf { id -> tables.value.any { it.id == id } }
    override val openInvitationContext: String? get() = invitations.reviewState.value?.facts?.tableFingerprint
    override val invitationContexts = invitations.reviewState.map { it?.facts?.tableFingerprint }.distinctUntilChanged()
    override val snapshots = mutableSnapshot.asStateFlow()
    override val executionSnapshots = mutableExecution.asStateFlow()
    override val runtimeState = mutableRuntime.asStateFlow()
    override val runtimePauseReason = mutablePause.asStateFlow()
    override val schedulerTelemetry = telemetry.asSharedFlow()
    override val motionApiAvailable = true
    override val invitationReviewAvailable = true

    init {
        workspaceScope.launch {
            for (ignored in noticeRetention) retainNotices()
        }
        workspaceScope.launch {
            combine(invitations.reviewState, invitations.notices, invitations.saving,
                invitations.unavailable, invitations.decisionUncertain) { _, _, _, _, _ -> Unit }
                .collect {
                    if (initialized) {
                        refreshViews()
                        // Persistence/reconciliation has its own serialized task; projection remains responsive.
                        signalInvitationNotices()
                        val contexts = invitations.notices.value.records.map { it.contextFingerprint }.toSet()
                        catalog.observation().entries.filter { it.contextFingerprint in contexts }.forEach { signalReconcile(it.localId) }
                    }
                }
        }
    }

    override suspend fun resume() = withContext(Dispatchers.IO) {
        val resumeEpoch = lifecycleEpoch.get()
        admissions.withLock {
            check(!closed)
            catalog.open()
            if (foreground) {
                invitations.onUiVisibilityChanged(uiVisible)
                invitations.adoptExecution()
            }
            sharedUnavailable = try { invitations.resume(); false }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { true }
            if (catalog.snapshot().migrationRequired) migrateLocked()
            catalog.snapshot().installation?.takeIf { it.kind == RoundtableInstallationKind.ACCEPT }?.let { reservation ->
                if (!sharedUnavailable) {
                    try {
                        invitations.pendingAcceptance()?.let { rememberPendingSetup(reservation, it) }
                        if (pendingSetupContext?.localId == reservation.localId && installationNeedsCheck != reservation.localId)
                            installationChecking = reservation.localId
                    } catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) { sharedUnavailable = true; installationChecking = null }
                }
            }
            for (entry in catalog.snapshot().entries) {
                if (entry.load == RoundtableMemberLoad.UNLOADING || entry.load == RoundtableMemberLoad.RELOADING) {
                    synchronized(views) { engines[entry.localId] }?.let { engine ->
                        engine.retireExecution(); engine.closeEngine(); detachEngine(entry.localId, engine)
                    }
                    catalog.finishLoadChange(entry.localId, entry.loadRevision, false)
                }
            }
            initialized = true
            if (!sharedUnavailable && foreground) try { recoverInstallationLocked() }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { /* Retain the exact reservation; healthy members still open. */ }
            for (entry in catalog.snapshot().entries) {
                if (lifecycleEpoch.get() != resumeEpoch) return@withLock
                openEntryLocked(entry, resumeEpoch)
            }
            if (lifecycleEpoch.get() != resumeEpoch) return@withLock
            retainNoticesLocked()
            if (mutableSelected.value == null) {
                val state = catalog.snapshot()
                mutableSelected.value = state.lastSelectedId?.takeIf { state.entry(it) != null }
                    ?: state.installation?.localId ?: state.entries.firstOrNull { it.selectable }?.localId
            }
            finishExplicitResume(resumeEpoch)
            applyLifecycle()
            refreshViews()
        }
    }

    private suspend fun migrateLocked() {
        // Staged successor recovery requires the native invitation store to have opened first.
        val recoverStaged = !sharedUnavailable
        val selected = awaitRoundtableHostEffect {
            RoundtableAttemptSelection(runtimeHome, custody, custodyFor).selected(recoverStaged = recoverStaged)
        }
        val pending = if (!sharedUnavailable) invitations.pendingAcceptance() else null
        val selectedTarget = if (selected.id == null) RoundtableStoreTarget(RoundtableStoreKind.ORIGINAL)
            else RoundtableStoreTarget(RoundtableStoreKind.ATTEMPT, selected.id)
        val installation = pending?.let {
            check(it.network == configuration.network.wireName)
            RoundtableInstallation.acceptance(selectedTarget, it.tableFingerprint, requireNotNull(it.seatNumber))
        }
        val entries = mutableListOf<RoundtableCatalogEntry>()
        for (target in catalog.discoverLegacyTargets()) {
            if (installation?.target == target) continue
            val layout = try { inspectTarget(target) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { null }
            if (layout == RoundtableStoredLayout.EMPTY) continue
            var entry = RoundtableCatalogEntry(target.localId, RoundtableCatalogEntryKind.MEMBER, target)
            val engine = newEngine(target.localId, target)
            try {
                engine.resume()
                val facts = verifiedFacts(engine, entry)
                entry = entry.copy(contextFingerprint = facts.context, seatNumber = facts.seat,
                    walletId = facts.walletId, tableName = facts.name)
                if (!sharedUnavailable || engine.coreSnapshots.value?.certified == true) synchronized(views) { validated.add(entry.localId) }
            } catch (cancelled: CancellationException) { engine.closeEngine(); throw cancelled }
            catch (_: Exception) { /* An unavailable legacy home is retained with its original purpose. */ }
            entries.add(entry)
            attach(entry.localId, engine)
        }
        catalog.initializeMigration(entries, installation, selectedTarget.localId.takeIf { id -> entries.any { it.localId == id } })
    }

    override suspend fun createTable(draft: RoundtableTableDraft) = withContext(Dispatchers.IO) {
        admissions.withLock {
            check(initialized && !closed) { "Open your saved tables first" }
            check(!sharedUnavailable && !invitations.unavailable.value) { "Invitation decisions are unavailable" }
            check(invitations.reviewState.value == null) { "Close the current invitation first" }
            val reservation = catalog.reserveCreate(draft, proposedWalletRelays, configuration.formationRelayUrls)
            recoverInstallationLocked(reservation)
            selectTable(reservation.localId)
        }
    }

    private fun RoundtableCatalogEntry.savedFile(core: RoundtableSessionSnapshot?) = RoundtableSavedTableFile(localId, loadRevision,
        core?.tableName ?: tableName ?: "Saved table", load == RoundtableMemberLoad.LOADED,
        core?.threshold?.toInt(), core?.participantCount?.toInt(), core?.walletKind?.toApp(), seatNumber)

    private suspend fun recoveryDigest(file: File): String = awaitRoundtableHostEffect {
        check(file.length() in 1L..ROUNDTABLE_TABLE_MAX_BYTES.toLong()) { "Choose a valid recovery file." }
        hostSha256(file.readBytes()).toHexString()
    }

    /** Open only the original protected home, with its original custody. A preview
     * session is never attached to the scheduler or granted foreground execution. */
    private suspend fun matchesArchive(native: V3RoundtableSession, file: File): Boolean = try {
        withPlatformReadDescriptor(file) { native.matchRecovery(it, now()) }
        true
    } catch (failure: Exception) {
        // Only a refusal from the archive check means "another file". A storage,
        // signer or ownership error while opening the protected home must propagate.
        when (roundtableOperationFailure(failure)) {
            RoundtableOperationFailure.InvalidInput, RoundtableOperationFailure.RecoveryCustodyMismatch -> false
            else -> throw failure
        }
    }

    private suspend fun authenticateSavedFile(entry: RoundtableCatalogEntry, file: File): V3RoundtableSession? {
        val factory = sessionFactory(resolveTarget(requireNotNull(entry.target)))
        val native = checkNotNull(factory.open(now())) { "The saved table could not be opened." }
        try {
            val core = native.commandSnapshot()
            val context = native.commandInvitationDiagnostics()?.contextFingerprint
            check(core.phase == RoundtableSessionPhase.FORMED && core.walletId == entry.walletId &&
                core.mySlot.toInt() + 1 == entry.seatNumber && context == entry.contextFingerprint) {
                "The protected table no longer matches this catalog entry."
            }
            if (matchesArchive(native, file)) return native
        } catch (failure: Throwable) {
            try { native.close() } catch (close: Throwable) { failure.addSuppressed(close) }
            throw failure
        }
        native.close()
        return null
    }

    override suspend fun identifyRecoveryFile(file: File): RoundtableSavedTableFile? = withContext(Dispatchers.IO) {
        admissions.withLock { identifyRecoveryFileLocked(file) }
    }

    private suspend fun identifyRecoveryFileLocked(file: File): RoundtableSavedTableFile? {
        val digest = recoveryDigest(file)
        // Prefer the last verified export. Different sealed exports may still identify the
        // same seat. In both cases the original native owner authenticates the chosen file.
        val candidates = catalog.snapshot().entries.filter { it.kind == RoundtableCatalogEntryKind.MEMBER && it.walletId != null }
            .sortedByDescending { it.verifiedRecoveryDigest == digest }
        for (entry in candidates) {
            val known = entry.verifiedRecoveryDigest == digest
            if (entry.load == RoundtableMemberLoad.UNLOADED) {
                authenticateSavedFile(entry, file)?.use { return entry.savedFile(it.commandSnapshot()) }
            } else if (entry.selectable) {
                val engine = synchronized(views) { engines[entry.localId]?.takeIf { isBorrowable(entry.localId, it) } }
                if (engine?.snapshots?.value is RoundtableSnapshot.Wallet && engine.withSession { matchesArchive(it, file) }) {
                    if (!known) {
                        catalog.recordVerifiedRecovery(entry.localId, requireNotNull(entry.walletId), digest)
                        refreshViews()
                    }
                    return entry.savedFile(engine.coreSnapshots.value)
                }
            }
            check(!known) { "The recovery file could not be verified against its protected seat." }
        }
        return null
    }

    override suspend fun loadSavedTable(file: File, expected: RoundtableSavedTableFile) = withContext(Dispatchers.IO) {
        admissions.withLock {
            val entry = requireNotNull(catalog.snapshot().entry(expected.tableId))
            check(entry.loadRevision == expected.revision && entry.kind == RoundtableCatalogEntryKind.MEMBER)
            if (entry.selectable) {
                check(expected.loaded)
                val engine = synchronized(views) { engines[entry.localId]?.takeIf { isBorrowable(entry.localId, it) } }
                check(engine != null && engine.withSession { matchesArchive(it, file) })
                selectTable(entry.localId)
                return@withLock
            }
            check(!expected.loaded && entry.load == RoundtableMemberLoad.UNLOADED)
            val reserved = catalog.beginReload(entry.localId, entry.loadRevision)
            var pending: V3RoundtableSession? = null
            var committed = false
            var adopted: V3RoundtableRepository? = null
            try {
                refreshViews()
                val native = checkNotNull(authenticateSavedFile(reserved, file)) { "The recovery file does not match this table." }
                pending = native
                val engine = newEngine(entry.localId, requireNotNull(entry.target))
                adopted = engine
                pending = null
                engine.adoptSession(native)
                verifiedFacts(engine, entry)
                val digest = recoveryDigest(file)
                currentCoroutineContext().ensureActive()
                withContext(NonCancellable) {
                    catalog.finishLoadChange(entry.localId, reserved.loadRevision, true, digest)
                    committed = true
                    synchronized(views) { validated.add(entry.localId); borrowable.add(entry.localId) }
                    attach(entry.localId, engine)
                    adopted = null
                    startEngine(engine, entry.localId)
                    selectTable(entry.localId)
                }
            } finally {
                withContext(NonCancellable) {
                    try { pending?.close(); adopted?.closeEngine() } finally {
                        if (!committed && catalog.available)
                            catalog.finishLoadChange(entry.localId, reserved.loadRevision, false)
                        refreshViews()
                    }
                }
            }
        }
    }

    override suspend fun unloadTable(tableId: String, revision: Long) = withContext(Dispatchers.IO) {
        admissions.withLock {
            val entry = requireNotNull(catalog.snapshot().entry(tableId))
            check(entry.selectable && entry.loadRevision == revision && entry.verifiedRecoveryDigest != null)
            if (recoveryKitStore.readRetained(tableId) != RecoveryKitRecord.DONE)
                throw RoundtableUnloadUnavailable("Finish saving your recovery kit before unloading this table.")
            val engine = synchronized(views) {
                val original = engines[tableId]
                check(isBorrowable(tableId, original)) { "Wait for the table to finish opening." }
                if (tableId in startingDeviceTables) throw RoundtableUnloadUnavailable("Finish the signing device request first.")
                borrowable.remove(tableId)
                checkNotNull(original)
            }
            try {
                withContext(NonCancellable) {

                    var unloading: RoundtableCatalogEntry? = null
                    try { engine.beginLocalUnload { unloading = catalog.beginUnload(tableId, revision) } }
                    catch (failure: Exception) {
                        if (!catalog.usable) { engine.retireExecution(); engine.closeEngine(); detachEngine(tableId, engine) }
                        throw failure
                    }
                    engine.closeEngine()
                    detachEngine(tableId, engine)
                    catalog.finishLoadChange(tableId, checkNotNull(unloading).loadRevision, false)
                    Unit
                }
            } finally {
                if (catalog.usable && catalog.observation().entry(tableId)?.selectable == true) {
                    synchronized(views) { if (engines[tableId] === engine && tableId in validated) borrowable.add(tableId) }
                    startEngine(engine, tableId)
                }
                if (catalog.usable) refreshViews()
            }
        }
    }

    override suspend fun restoreTable(archiveFile: File) {
        val offered = takePendingSoftwareCustody()
        try { installRestoredTable(archiveFile, offered) } finally { offered?.fill(0) }
    }

    private suspend fun installRestoredTable(archiveFile: File, offered: ByteArray?) = withContext(Dispatchers.IO) {
        admissions.withLock {
            check(initialized && !closed) { "Open your saved tables first" }
            check(!sharedUnavailable && !invitations.unavailable.value) { "Invitation decisions are unavailable" }
            check(invitations.reviewState.value == null) { "Close the current invitation first" }
            check(catalog.snapshot().installation == null) { "Finish checking the pending table installation first" }
            check(identifyRecoveryFileLocked(archiveFile) == null) {
                "This table already has a protected seat on this device. Open its recovery file to load that seat."
            }
            val reservation = catalog.reserveRestore()
            val target = prepareTarget(reservation.target)
            var adopted: V3RoundtableRepository? = null
            var factory: V3RoundtableSessionFactory? = null
            var pendingNative: V3RoundtableSession? = null
            val restoreOwner = currentCoroutineContext().job
            try {
                synchronized(lifecycleLock) {
                    check(!closed) { "The workspace is closed" }
                    installing = restoreOwner
                }
                factory = sessionFactory(target, reservation)
                val sessions = checkNotNull(factory)
                offered?.let { sessions.offerSoftwareCustody(it); it.fill(0) }
                val retainedWallets = catalog.snapshot().entries.mapNotNullTo(mutableSetOf()) { it.walletId }
                val native = sessions.restoreExcluding(now(), archiveFile, retainedWallets)
                pendingNative = native
                currentCoroutineContext().ensureActive()

                val engine = newEngine(reservation.localId, reservation.target, sessions)
                adopted = engine
                // adoptSession consumes or closes this owner, including if
                // cancellation prevents it from reaching its dispatcher.
                pendingNative = null
                engine.adoptSession(native)
                currentCoroutineContext().ensureActive()
                val expected = RoundtableCatalogEntry(reservation.localId, RoundtableCatalogEntryKind.MEMBER,
                    reservation.target, reservation.contextFingerprint, reservation.seatNumber)
                val facts = verifiedFacts(engine, expected)
                if (engine.invitationDiagnostics()?.canceled != true) engine.withSession { invitations.registerSession(it) }
                catalog.completeRestoredInstallation(reservation.localId, facts.context, facts.seat, facts.walletId, facts.name,
                    recoveryDigest(archiveFile))
                if (installationChecking == reservation.localId) installationChecking = null
                if (installationNeedsCheck == reservation.localId) installationNeedsCheck = null
                recoveryKitStore.writeRetained(reservation.localId, RecoveryKitRecord.DONE)
                synchronized(views) { validated.add(reservation.localId); borrowable.add(reservation.localId) }
                attach(reservation.localId, engine)
                adopted = null
                startEngine(engine, reservation.localId)
                selectTable(reservation.localId)
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) {
                val abandoned = try { abandonStrandedRestoreLocked(reservation) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (secondary: Exception) { failure.addSuppressed(secondary); false }
                // Only this pre-native-store error permits another custody interpretation.
                // A remaining reservation or unreadable layout makes replay unsafe.
                if (roundtableDirectRecoveryCustodyMismatch(failure) && !abandoned) {
                    throw IllegalStateException("The restore installation needs to be reconciled before retrying", failure)
                }
                throw failure
            } finally {
                withContext(NonCancellable) {
                    pendingNative?.close()
                    factory?.clearSoftwareCustody()
                    adopted?.closeEngine()
                    synchronized(lifecycleLock) { if (installing === restoreOwner) installing = null }
                    refreshViews()
                }
            }
        }
    }

    override fun offerSoftwareCustody(blob: ByteArray) {
        require(blob.size == TABLE_CUSTODY_BYTES)
        pendingSoftwareCustody?.fill(0)
        pendingSoftwareCustody = blob.copyOf()
    }

    override fun clearSoftwareCustody() {
        pendingSoftwareCustody?.fill(0)
        pendingSoftwareCustody = null
    }

    private fun takePendingSoftwareCustody(): ByteArray? {
        val offered = pendingSoftwareCustody
        pendingSoftwareCustody = null
        return offered
    }

    override suspend fun configureWalletRelays(relayUrls: List<String>) {
        val validated = RoundtableRuntimeConfiguration.validateWalletRelays(relayUrls)
        admissions.withLock {
            check(catalog.snapshot().installation == null) { "Finish the current table installation first" }
            proposedWalletRelays = validated
            refreshViews()
        }
    }

    override suspend fun admitInvitationFromFileDescriptor(fileDescriptor: Int): InvitationAdmission {
        check(initialized && !closed) { "Open your saved tables first" }
        val result = invitations.openReview(fileDescriptor)
        if (result !is InvitationAdmission.Valid) return result
        admissions.withLock {
            check(!closed) { "The workspace is closed" }
            val state = invitations.reviewState.value ?: return@withLock
            val existing = catalog.snapshot().context(state.facts.tableFingerprint)
            if (state.facts.status != RoundtableInvitationReviewStatus.CANCELED) {
                if (existing != null && existing.seatNumber == state.facts.seatNumber) {
                    selectTable(existing.localId)
                    invitations.closeReview(state.facts.reviewId)
                } else if (state.facts.localDecision == RoundtableInvitationLocalDecision.ACCEPTED) {
                    val reservation = catalog.snapshot().installation?.takeIf { it.kind == RoundtableInstallationKind.ACCEPT &&
                        it.contextFingerprint == state.facts.tableFingerprint && it.seatNumber == state.facts.seatNumber }
                    if (reservation != null) {
                        invitations.pendingAcceptance()?.let { rememberPendingSetup(reservation, it) }
                        showAcceptedSetupLocked(reservation, state.facts.reviewId)
                        installationWake.trySend(Unit)
                    }
                }
                // Other-seat reviews can display/reconcile cancellation, but cannot accept.
            }
            retainNoticesLocked()
            refreshViews()
        }
        return result
    }

    override suspend fun acceptInvitation(reviewId: String) = acceptInvitation(reviewId, null)

    override suspend fun acceptInvitation(reviewId: String, name: String?) = withContext(Dispatchers.IO) {
        val initialMemberName = name
        admissions.withLock {
            val state = requireNotNull(invitations.reviewState.value)
            check(state.facts.reviewId == reviewId)
            val existing = catalog.snapshot().context(state.facts.tableFingerprint)
            if (existing != null) {
                check(existing.seatNumber == state.facts.seatNumber) { "This invitation belongs to another participant" }
                invitations.closeReview(reviewId)
                selectTable(existing.localId)
                return@withLock
            }
            val reservation = catalog.reserveAcceptance(state.facts.tableFingerprint, state.facts.seatNumber)
            try {
                val accepted = invitations.accept(reviewId, initialMemberName)
                if (accepted.facts.status == RoundtableInvitationReviewStatus.CANCELED) {
                    completeCanceledLocked(reservation)
                } else {
                    val facts = accepted.facts
                    check(facts.tableFingerprint == reservation.contextFingerprint && facts.seatNumber == reservation.seatNumber)
                    // A projection that captured the pre-reservation catalog may still
                    // be running. Publish these facts under its lock so that stale
                    // cleanup cannot erase the newly accepted table's display context.
                    synchronized(views) {
                        pendingSetupContext = RoundtableSetupContext(reservation.localId, facts.tableFingerprint,
                            facts.network, facts.tableName, facts.threshold, facts.participantCount, facts.seatNumber, facts.walletType)
                        installationChecking = reservation.localId
                    }
                    // The decision has been saved. Give the selected setup the page now, while
                    // the installation finishes under the same reservation.
                    showAcceptedSetupLocked(reservation, facts.reviewId)
                    recoverInstallationLocked(reservation)
                }
                // Recovery releases a reservation native never recorded; there is then nothing to select.
                check(catalog.snapshot().let { it.entry(reservation.localId) != null || it.installation?.localId == reservation.localId }) {
                    "The invitation could not be accepted"
                }
                if (accepted.facts.status == RoundtableInvitationReviewStatus.CANCELED) {
                    invitations.reviewState.value?.let { invitations.closeReview(it.facts.reviewId) }
                    selectTable(reservation.localId)
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) {
                // A canceled capsule is a completed transaction, even though native returned an error.
                try { if (completeCanceledLocked(reservation)) return@withLock }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (secondary: Exception) { failure.addSuppressed(secondary); throw failure }
                // The native call may have saved consent before returning a local failure.
                // Recover that exact installation, without invoking Accept again.
                try {
                    val pending = invitations.pendingAcceptance()
                    if (pending != null && pending.tableFingerprint == reservation.contextFingerprint &&
                        pending.seatNumber == reservation.seatNumber) {
                        rememberPendingSetup(reservation, pending)
                        if (installationNeedsCheck != reservation.localId) installationNeedsCheck = reservation.localId
                        installationChecking = null
                        showAcceptedSetupLocked(reservation, reviewId)
                        installationWake.trySend(Unit)
                        return@withLock
                    }
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (secondary: Exception) { failure.addSuppressed(secondary) }
                // A refusal before AcceptedPending leaves nothing native: free the slot, report the refusal.
                try { abandonStrandedAcceptanceLocked(reservation) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (secondary: Exception) { failure.addSuppressed(secondary) }
                throw failure
            } finally { refreshViews() }
        }
    }

    private suspend fun showAcceptedSetupLocked(reservation: RoundtableInstallation, reviewId: String) {
        if (installationNeedsCheck != reservation.localId) installationChecking = reservation.localId
        selectTable(reservation.localId)
        invitations.reviewState.value?.takeIf { it.facts.reviewId == reviewId }?.let {
            invitations.closeReview(reviewId)
        }
    }

    private suspend fun reconcileAcceptanceLocked(reservation: RoundtableInstallation, epoch: Long) {
        val id = reservation.localId
        installationRetrying = id
        refreshViews()
        try {
            invitations.stopAndDrain()
            if (closed || !foreground || lifecycleEpoch.get() != epoch) return
            invitations.onUiVisibilityChanged(uiVisible)
            invitations.adoptExecution()
            try { invitations.resume(); sharedUnavailable = false }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { sharedUnavailable = true; return }
            installationNeedsCheck = null
            installationChecking = id
            recoverInstallationLocked(reservation, scheduleReconciliation = false)
        } finally {
            installationRetrying = null
            applyLifecycle()
        }
    }

    private fun rememberPendingSetup(reservation: RoundtableInstallation, pending: V3PendingAcceptance) = synchronized(views) {
        check(reservation.kind == RoundtableInstallationKind.ACCEPT)
        check(pending.tableFingerprint == reservation.contextFingerprint && pending.seatNumber == reservation.seatNumber)
        check(pending.network == configuration.network.wireName)

        check(pending.decisionId.isNotBlank())
        pending.tableName?.let { check(tableNameProblem(it) == null) }
        val participantCount = pending.participantCount
        participantCount?.let { check(it in 2..20) }
        pending.threshold?.let { check(it >= 1 && (participantCount == null || it <= participantCount)) }
        val previous = pendingSetupContext?.takeIf { it.localId == reservation.localId }
        check(previous?.decisionId == null || previous.decisionId == pending.decisionId)
        pendingSetupContext = RoundtableSetupContext(reservation.localId, pending.tableFingerprint,
            configuration.network.wireName, pending.tableName ?: previous?.tableName,
            pending.threshold ?: previous?.threshold, pending.participantCount ?: previous?.participantCount,
            pending.seatNumber, pending.walletType ?: previous?.walletType, pending.decisionId)
    }

    private suspend fun recoverInstallationLocked(
        reservation: RoundtableInstallation? = catalog.snapshot().installation,
        scheduleReconciliation: Boolean = true,
    ) {
        reservation ?: return
        val offered = takePendingSoftwareCustody()
        var adopted: V3RoundtableRepository? = null
        var factory: V3RoundtableSessionFactory? = null
        var pendingNative: V3RoundtableSession? = null
        val installationOwner = currentCoroutineContext().job
        try {
            synchronized(lifecycleLock) {
                check(!closed) { "The workspace is closed" }
                check(installing == null) { "Another installation still owns this workspace" }
                installing = installationOwner
            }
            val target = prepareTarget(reservation.target)
            val pending = invitations.pendingAcceptance()
            if (reservation.kind == RoundtableInstallationKind.ACCEPT && pending != null) rememberPendingSetup(reservation, pending)
            if (reservation.kind == RoundtableInstallationKind.ACCEPT && pending == null && completeCanceledLocked(reservation)) return
            factory = sessionFactory(target, reservation)
            val sessions = checkNotNull(factory)
            val native = if (reservation.kind == RoundtableInstallationKind.ACCEPT && pending != null) {
                check(pending.tableFingerprint == reservation.contextFingerprint && pending.seatNumber == reservation.seatNumber)
                check(pending.network == configuration.network.wireName)

                if (offered != null) target.prepare(offered)
                invitations.completeAcceptance(target, pending.decisionId)
            } else {
                sessions.open(now()) ?: when (reservation.kind) {
                    RoundtableInstallationKind.CREATE -> {

                            offered?.let { sessions.offerSoftwareCustody(it); it.fill(0) }
                            sessions.create(now(), reservation.walletRelayUrls, requireNotNull(reservation.createDraft))
                    }
                    RoundtableInstallationKind.RESTORE -> {
                        offered?.let { sessions.offerSoftwareCustody(it); it.fill(0) }
                        val unavailable = IllegalStateException("The restored table's saved state is unavailable")
                        try { if (abandonStrandedRestoreLocked(reservation)) return }
                        catch (cancelled: CancellationException) { throw cancelled }
                        catch (release: Exception) { unavailable.addSuppressed(release) }
                        throw unavailable
                    }
                    RoundtableInstallationKind.ACCEPT -> {
                        offered?.fill(0)
                        // No AcceptedPending, no cancellation and no store: native never recorded this Accept.
                        val unavailable = IllegalStateException("The accepted table's saved state is unavailable")
                        try { if (abandonStrandedAcceptanceLocked(reservation)) return }
                        catch (cancelled: CancellationException) { throw cancelled }
                        catch (release: Exception) { unavailable.addSuppressed(release) }
                        throw unavailable
                    }
                }
            }
            pendingNative = native
            currentCoroutineContext().ensureActive()
            val engine = newEngine(reservation.localId, reservation.target, sessions)
            adopted = engine
            // adoptSession consumes or closes the exact owner even if cancellation
            // prevents entry to its dispatcher.
            pendingNative = null
            engine.adoptSession(native)
            val expected = RoundtableCatalogEntry(reservation.localId, RoundtableCatalogEntryKind.MEMBER,
                reservation.target, reservation.contextFingerprint, reservation.seatNumber)
            val facts = verifiedFacts(engine, expected)
            if (!retirementCandidate(engine)) engine.withSession { invitations.registerSession(it) }
            // Completion can publish Wallet before the UI observes a pending/Joining state.
            // Persist the existing recovery journey while this is still an installation,
            // so both a fast accept and a crash/reopen retain it. A prior DONE stays DONE.
            if (reservation.kind == RoundtableInstallationKind.ACCEPT &&
                recoveryKitStore.readRetained(reservation.localId) == RecoveryKitRecord.NONE) {
                recoveryKitStore.writeRetained(reservation.localId, RecoveryKitRecord.PENDING)
            }
            if (reservation.kind == RoundtableInstallationKind.RESTORE) catalog.completeRestoredInstallation(
                reservation.localId, facts.context, facts.seat, facts.walletId, facts.name)
            else catalog.completeInstallation(reservation.localId, facts.context, facts.seat, facts.walletId, facts.name)
            if (installationChecking == reservation.localId) installationChecking = null
            if (installationNeedsCheck == reservation.localId) installationNeedsCheck = null
            synchronized(views) { validated.add(reservation.localId); borrowable.add(reservation.localId) }
            attach(reservation.localId, engine)
            adopted = null
            if (retirementCandidate(engine)) retireLocked(reservation.localId, engine)
            else startEngine(engine, reservation.localId)
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (failure: Exception) {
            if (reservation.kind == RoundtableInstallationKind.ACCEPT && roundtableExecutionStatus(failure) == RoundtableExecutionStatus.NEEDS_RECONCILE) {
                installationChecking = null
                installationNeedsCheck = reservation.localId
                if (scheduleReconciliation && foreground && !closed) installationWake.trySend(Unit)
                return
            }
            if (reservation.kind == RoundtableInstallationKind.ACCEPT && roundtableExecutionStatus(failure) == RoundtableExecutionStatus.DEFERRED) {
                // AcceptedPending and its immutable target/custody survive. Retry only native's
                // saved observation/prefix reduction, never the user's Accept decision.
                installationChecking = reservation.localId
                if (foreground && !closed) installationWake.trySend(Unit)
                return
            }
            if (installationChecking == reservation.localId) installationChecking = null
            if (installationNeedsCheck == reservation.localId) installationNeedsCheck = null
            if (reservation.kind == RoundtableInstallationKind.ACCEPT && completeCanceledLocked(reservation, adopted)) return
            throw failure
        } finally {
            withContext(NonCancellable) {
                pendingNative?.close()
                factory?.clearSoftwareCustody()
                offered?.fill(0)
                adopted?.closeEngine()
                synchronized(lifecycleLock) { if (installing === installationOwner) installing = null }
                refreshViews()
            }
        }
    }

    /** Forgets a restore reservation that never wrote a table store. Words and the archive stay host-owned. */
    private suspend fun abandonStrandedRestoreLocked(reservation: RoundtableInstallation): Boolean {
        val layout = inspectTarget(reservation.target)
        // A recognized context/recipe temporary without authoritative state has
        // never installed a table. Preserve its files, but release this reservation.
        if (layout != RoundtableStoredLayout.EMPTY && layout != RoundtableStoredLayout.UNCOMMITTED_V3) return false
        if (reservation.kind != RoundtableInstallationKind.RESTORE) return false
        if (catalog.snapshot().installation != reservation) return false
        catalog.abandonCleanInstallation(reservation.localId) { it == reservation.target &&
            (layout == RoundtableStoredLayout.EMPTY || layout == RoundtableStoredLayout.UNCOMMITTED_V3) }
        refreshViews()
        return true
    }

    /**
     * Forgets only the catalog mirror of an Accept that native never recorded: the target holds no
     * store, the reservation is still the pending one, and the decision store has no AcceptedPending.
     * CREATE is never abandoned here; it stays resumable from its reservation.
     */
    private suspend fun abandonStrandedAcceptanceLocked(reservation: RoundtableInstallation): Boolean {
        val layout = inspectTarget(reservation.target)
        if (layout != RoundtableStoredLayout.EMPTY) return false
        if (reservation.kind != RoundtableInstallationKind.ACCEPT) return false
        if (catalog.snapshot().installation != reservation) return false
        if (invitations.pendingAcceptance() != null) return false
        catalog.abandonCleanInstallation(reservation.localId) { it == reservation.target && layout == RoundtableStoredLayout.EMPTY }
        refreshViews()
        return true
    }

    private suspend fun completeCanceledLocked(reservation: RoundtableInstallation, borrowed: V3RoundtableRepository? = null): Boolean {
        val context = reservation.contextFingerprint ?: return false
        if (catalog.snapshot().installation?.localId != reservation.localId) return false
        invitations.resume()
        val notice = invitations.notices.value.records.firstOrNull { it.contextFingerprint == context && it.canceled }
            ?: return false
        // A notice can mirror a canceled member, not only a rejected pre-membership capsule.
        // Preserve one delivery owner by retiring any established member before releasing its slot.
        val layout = inspectTarget(reservation.target)
        val installed = borrowed != null || layout == RoundtableStoredLayout.V3
        if (installed) {
            val member = borrowed ?: newEngine(reservation.localId, reservation.target).also { it.resume() }
            try {
                member.drain()
                member.withSession { invitations.reconcileSession(it) }
                val facts = verifiedFacts(member, RoundtableCatalogEntry(reservation.localId,
                    RoundtableCatalogEntryKind.MEMBER, reservation.target, context, reservation.seatNumber))
                check(member.invitationDiagnostics()?.canceled == true)
                member.withSession { invitations.retire(it) }
                check(facts.context == context)
            } finally { if (borrowed == null) member.closeEngine() }
        } else check(layout == RoundtableStoredLayout.EMPTY) { "The canceled installation needs recovery" }
        catalog.completeCanceledInstallation(reservation.localId, context, requireNotNull(reservation.seatNumber), notice.tableName)
        refreshViews()
        // A member that was canceled keeps its enrollment; only a capsule refused before membership releases one.
        return true
    }

    override suspend fun rejectInvitation(reviewId: String) {
        invitations.reject(reviewId)
        admissions.withLock { retainNoticesLocked(); refreshViews() }
    }
    override suspend fun closeInvitation(reviewId: String) {
        invitations.closeReview(reviewId)
        refreshViews()
    }
    override suspend fun dismissCancellation(contextFingerprint: String) {
        invitations.reviewState.value?.takeIf { it.facts.tableFingerprint == contextFingerprint }?.let { invitations.closeReview(it.facts.reviewId) }
        refreshViews()
    }
    // Starting again is navigation to Create. It closes the declined invitation; it does not need
    // the saved notice row, which is missing when retaining the notice failed.
    override suspend fun startNewTable(contextFingerprint: String) = dismissCancellation(contextFingerprint)
    override suspend fun viewCancellation(contextFingerprint: String) {
        selectTable(requireNotNull(catalog.snapshot().context(contextFingerprint)).localId)
    }
    override suspend fun retryCancellation(contextFingerprint: String) {
        invitations.retry(contextFingerprint)
        val entry = catalog.snapshot().context(contextFingerprint)
        entry?.let { signalReconcile(it.localId) }
        refreshViews()
    }

    private suspend fun openEntryLocked(entry: RoundtableCatalogEntry, epoch: Long) {
        if (!entry.selectable || entry.target == null || entry.kind == RoundtableCatalogEntryKind.NOTICE) return
        if (entry.kind == RoundtableCatalogEntryKind.RETIRED_MEMBER && !entry.retirementPending) return
        synchronized(views) { validatingEntries[entry.localId] = entry.tableName }
        try {
            val engine = synchronized(views) { engines[entry.localId] } ?: newEngine(entry.localId, entry.target).also { attach(entry.localId, it) }
            val retainedWalletId = synchronized(views) {
                val walletId = engine.retainedWalletId()?.takeIf { id ->
                    entry.kind == RoundtableCatalogEntryKind.MEMBER && !entry.retirementPending &&
                        entry.localId in validated && (entry.walletId == null || entry.walletId == id)
                }
                if (walletId != null && borrowable.remove(entry.localId)) publishReadyTableIds()
                walletId
            }
            try {
                if (engine.runtimeState.value == RoundtableRuntimeState.PAUSED) engine.closeEngine()
                val facts = readSavedMember(entry, engine, epoch, retainedWalletId) ?: return
                if (lifecycleEpoch.get() != epoch) return
                catalog.bindVerifiedMember(entry.localId, facts.context, facts.seat, facts.walletId, facts.name)
                if (entry.retirementPending || retirementCandidate(engine)) {
                    if (!sharedUnavailable) retireLocked(entry.localId, engine)
                } else if (!sharedUnavailable) engine.withSession { invitations.registerSession(it) }
                else check(engine.coreSnapshots.value?.certified == true) { "Formation decisions are unavailable" }
                synchronized(views) {
                    if (lifecycleEpoch.get() == epoch && engines[entry.localId] === engine) {
                        engineTasks[entry.localId]?.pendingWalletOpen = false
                        val newlyValidated = validated.add(entry.localId)
                        borrowable.add(entry.localId)
                        // The recovery check belongs to this exact open wallet.
                        if (newlyValidated || retainedWalletId == null) facades.remove(entry.localId)
                        tableViews[entry.localId]?.value = engine.snapshots.value
                    }
                }
                // An opened table is asked what device work it is owed exactly once here, rather than
                // left to whichever snapshot emission happens to arrive after it became borrowable.
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) {
                // A revoked validation cannot retire the last authenticated session.
                // The next foreground transition checks the signer and catalog again.
                synchronized(lifecycleLock) {
                    if (lifecycleEpoch.get() != epoch) return
                    synchronized(views) {
                        engineTasks[entry.localId]?.pendingWalletOpen = false
                        validated.remove(entry.localId)
                        borrowable.remove(entry.localId)
                        facades.remove(entry.localId)
                        tableViews[entry.localId]?.value = unavailable()
                    }
                }
                engine.closeEngine()
            }
        } finally {
            synchronized(views) { validatingEntries.remove(entry.localId) }
            refreshViews()
        }
    }

    private suspend fun readSavedMember(entry: RoundtableCatalogEntry, engine: V3RoundtableRepository,
        epoch: Long, retainedWalletId: String?): VerifiedFacts? {
        try {
            engine.resume(expectedWalletId = retainedWalletId, waitForWalletStorage = retainWalletsInBackground && entry.walletId != null)
            if (lifecycleEpoch.get() != epoch) return null
            if (engine.snapshots.value is RoundtableSnapshot.Opening) {
                synchronized(views) {
                    validated.remove(entry.localId); borrowable.remove(entry.localId); facades.remove(entry.localId)
                    tableViews[entry.localId]?.value = engine.snapshots.value
                }
                if ((engine.snapshots.value as? RoundtableSnapshot.Opening)?.waiting == false)
                    retryPendingWallet(entry, engine, epoch)
                refreshViews()
                return null
            }

            return verifiedFacts(engine, entry)
        } catch (failure: Exception) {
            if (!isTemporaryRoundtableReadFailure(failure)) throw failure
            if (retainedWalletId == null) {
                if (retryPendingWallet(entry, engine, epoch)) return null
                throw failure
            }
            if (engine.retainedWalletId() != retainedWalletId) throw failure
            scheduleWalletRecheck(entry.localId, engine, epoch)
            return null
        }
    }

    /** Re-enter ordinary admission for a known saved browser wallet. Until every identity and
     * custody check succeeds there is no facade from which a command can borrow the session. */
    private fun retryPendingWallet(entry: RoundtableCatalogEntry, engine: V3RoundtableRepository, epoch: Long): Boolean {
        if (!retainWalletsInBackground || entry.kind != RoundtableCatalogEntryKind.MEMBER || entry.walletId == null ||
            entry.retirementPending) return false
        synchronized(views) {
            if (closed || lifecycleEpoch.get() != epoch || engines[entry.localId] !== engine) return false
            val tasks = engineTasks[entry.localId] ?: return false
            tasks.pendingWalletOpen = true
            borrowable.remove(entry.localId)
            if (entry.localId !in validated) tableViews[entry.localId]?.value = memberView(entry.localId, engine.snapshots.value)
        }
        scheduleWalletRecheck(entry.localId, engine, epoch)
        return true
    }

    private fun scheduleWalletRecheck(id: String, engine: V3RoundtableRepository, epoch: Long) = synchronized(views) {
        val tasks = engineTasks[id] ?: return@synchronized
        if (!foreground || closed || lifecycleEpoch.get() != epoch || tasks.engine !== engine ||
            tasks.walletRecheck?.isActive == true) return@synchronized
        tasks.walletRecheck = tasks.scope.launch(Dispatchers.IO) {
            var backoff = 250L
            while (isActive) {
                delay(backoff)
                admissions.withLock {
                    if (!foreground || closed || lifecycleEpoch.get() != epoch || synchronized(views) {
                            engines[id] !== engine || (id !in validated && !tasks.pendingWalletOpen) || id in borrowable
                        }) return@launch
                    val entry = catalog.snapshot().entry(id) ?: return@launch
                    openEntryLocked(entry, epoch)
                    if (lifecycleEpoch.get() != epoch) return@launch
                    if (synchronized(views) { id in borrowable }) {
                        startEngine(engine, id)
                        return@launch
                    }
                    if (synchronized(views) { id !in validated && !tasks.pendingWalletOpen }) return@launch
                }
                backoff = (backoff * 2).coerceAtMost(30_000L)
            }
        }
    }

    /** Called under views. Native facts remain loading until catalog/identity checks finish. */
    private fun memberView(id: String, snapshot: RoundtableSnapshot?): RoundtableSnapshot = when {
        snapshot != null && (id in validated || snapshot is RoundtableSnapshot.Opening) -> snapshot
        engineTasks[id]?.pendingWalletOpen == true -> RoundtableSnapshot.Opening(
            waiting = validatingEntries.containsKey(id), tableName = catalog.observation().entry(id)?.tableName)
        validatingEntries.containsKey(id) -> RoundtableSnapshot.Opening(tableName = validatingEntries[id])
        else -> unavailable()
    }

    private fun RoundtableSessionSnapshot.stoppedFrostFormation(): Boolean =
        walletKind == RoundtableSessionWalletKind.FROST && phase == RoundtableSessionPhase.STOPPED &&
            !certified && formation?.frost?.stage == RoundtableSessionFrostFormationStage.STOPPED

    private fun retirementCandidate(engine: V3RoundtableRepository): Boolean =
        engine.invitationDiagnostics()?.canceled == true ||
            engine.coreSnapshots.value?.stoppedFrostFormation() == true

    private suspend fun retireLocked(id: String, engine: V3RoundtableRepository) {
        val entry = catalog.snapshot().entry(id) ?: return
        if (entry.kind != RoundtableCatalogEntryKind.MEMBER) return
        // Native projection may read durable state. Retain the same borrowed
        // session while its bounded snapshot job completes before retiring it.
        val native = engine.withSession { it.commandSnapshot() }
        check(native.phase == RoundtableSessionPhase.CANCELED || native.stoppedFrostFormation())
        if (native.formation?.frost?.retirementBlocked == true) {
            // The protected DKG contribution still owes certified recovery processing.
            // Do not mark retirement pending or drain its relay worker before native permits it.
            startEngine(engine, id)
            return
        }
        catalog.beginRetirement(id)
        synchronized(views) {
            if (engines[id] === engine) { borrowable.remove(id); facades.remove(id) }
        }
        engine.retireExecution()
        engine.drain()
        engine.withSession { invitations.retire(it) }
        catalog.completeRetirement(id)
        engine.closeEngine()
        detachEngine(id, engine)
        refreshViews()
    }

    private fun detachEngine(id: String, engine: V3RoundtableRepository) {
        val retiredTasks = synchronized(views) {
            if (engines[id] !== engine) return@synchronized null
            observers.remove(id)
            reconcileChannels.remove(id)?.close()
            reconcileWorkers.remove(id)
            attentionChannels.remove(id)?.close()
            attentionWorkers.remove(id)
            engines.remove(id)
            validated.remove(id)
            borrowable.remove(id)
            facades.remove(id)
            attentionDeviceWork.remove(id)
            engineTasks.remove(id)
        }
        // Retirement can run inside this owner's reducer. Joining it there would self-join;
        // the workspace owns the final drain after the incarnation becomes unborrowable.
        retiredTasks?.let { tasks ->
            tasks.job.cancel()
            workspaceScope.launch { tasks.job.join() }
        }
    }

    private fun newEngine(id: String, target: RoundtableStoreTarget, factory: V3RoundtableSessionFactory? = null) =
        V3RoundtableRepository(configuration, workspaceScope, factory ?: sessionFactory(resolveTarget(target)),
            clockSeconds = clockSeconds, ownsInvitations = false, scheduler = scheduler, tableId = id,
            openingBudgetMillis = openingBudgetMillis, retainWalletsInBackground = retainWalletsInBackground,
            beforeInitialWalletScan = beforeInitialWalletScan,
            beforeInitialChainPoll = beforeInitialChainPoll,
            recoveryKitStore = recoveryKitStore,
            commandIntentStore = RoundtableOperationIntentStore(File(root, "command-intents"), "Prior proposal operations must be reconciled first"),
            preparationIntentStore = RoundtableOperationIntentStore(File(root, "preparation-intents"), "Prior payment preparation must be checked first"))

    private fun sessionFactory(target: V3RoundtableSessionTarget, installation: RoundtableInstallation? = null): V3RoundtableSessionFactory =
        factoryFor?.invoke(target) ?: NativeV3RoundtableSessionFactory(
            target.runtimeHome,
            if (installation?.kind == RoundtableInstallationKind.CREATE) configuration.copy(
                relayUrls = installation.walletRelayUrls, formationRelayUrls = installation.formationRelayUrls) else configuration,
            target.custody, invitationImports, fixedTarget = target, registryHome = root,
        )

    private fun resolveTarget(target: RoundtableStoreTarget): V3RoundtableSessionTarget =
        V3RoundtableSessionTarget(target.home(root), targetCustody(target), root)

    private suspend fun inspectTarget(target: RoundtableStoreTarget): RoundtableStoredLayout =
        awaitRoundtableHostEffect {
            RoundtableRuntimeLayout(target.home(root), targetCustody(target), tableHomes, pathInspector).inspect(RoundtableImplementation.V3)
        }

    private suspend fun prepareTarget(target: RoundtableStoreTarget): V3RoundtableSessionTarget =
        V3RoundtableSessionTarget(catalog.prepareTarget(target), targetCustody(target), root)
    private fun targetCustody(target: RoundtableStoreTarget): RoundtableRuntimeCustody =
        if (target.kind == RoundtableStoreKind.ORIGINAL) custody else custodyFor(target.custodyPurpose)

    private data class VerifiedFacts(val context: String, val seat: Int, val walletId: String, val name: String)
    private fun verifiedFacts(engine: V3RoundtableRepository, entry: RoundtableCatalogEntry): VerifiedFacts {
        val (core, snapshot, diagnostic) = engine.projectionWithInvitation()
        check(snapshot !is RoundtableSnapshot.Unavailable)
        val native = requireNotNull(core)
        val invitation = requireNotNull(diagnostic)
        val seat = native.mySlot.toInt() + 1
        check(entry.contextFingerprint == null || entry.contextFingerprint == invitation.contextFingerprint)
        check(entry.seatNumber == null || entry.seatNumber == seat)
        check(entry.walletId == null || entry.walletId == native.walletId)
        return VerifiedFacts(invitation.contextFingerprint, seat, native.walletId, native.tableName)
    }

    private fun attach(id: String, engine: V3RoundtableRepository) {
        synchronized(views) {
            check(engines[id] == null || engines[id] === engine)
            // A reopened native session starts its own revision sequence, so a reading keyed by the
            // previous engine's revision would silently match. A new engine begins with no reading.
            if (engines[id] !== engine) {
                // A pending installation can already have a facade bound to no engine.
                // Keep that retained handle fenced; fresh lookups must capture this engine.
                facades.remove(id)
            }
            engines[id] = engine
            val tasks = engineTasks.getOrPut(id) { EngineTasks(engine, workspaceJob, workspaceScope.coroutineContext) }
            check(tasks.engine === engine)
            val initial = memberView(id, engine.snapshots.value)
            tableViews.getOrPut(id) { MutableStateFlow(initial) }.value = initial
            if (observers[id] != null) return
            observers[id] = tasks.scope.launch {
                var lastDiagnostic: V3InvitationDiagnostics? = null
                combine(engine.snapshots, engine.runtimeState) { snapshot, _ -> snapshot }.collect { snapshot ->
                    synchronized(views) {
                        if (engines[id] !== engine) return@collect
                        tableViews[id]?.value = memberView(id, snapshot)
                    }
                    if (foreground && !lifecycleOpening && !closed && isBorrowable(id, engine) && snapshot !is RoundtableSnapshot.Opening) engine.applyScopeEligibility(uiVisible || snapshot.pendingWork.requiresExecution)
                    refreshViews()
                    val diagnostic = engine.invitationDiagnostics()
                    if (diagnostic != lastDiagnostic) { lastDiagnostic = diagnostic; signalReconcile(id) }
                }
            }
            tasks.scope.launch { engine.schedulerTelemetry.collect { telemetry.emit(it) } }
        }
    }

    private fun signalReconcile(id: String) {
        synchronized(views) {
            if (closed || engines[id] == null) return
            val tasks = engineTasks[id] ?: return
            val channel = reconcileChannels.getOrPut(id) { Channel(Channel.CONFLATED) }
            if (reconcileWorkers[id]?.isActive != true) {
                reconcileWorkers[id] = tasks.scope.launch(Dispatchers.IO, start = CoroutineStart.LAZY) {
                    try {
                        for (ignored in channel) {
                            if (closed) break
                            val engine = tasks.engine
                            if (synchronized(views) { engines[id] !== engine }) break
                            if (!isBorrowable(id, engine)) continue
                            try {
                                val entry = catalog.snapshot().entry(id) ?: break
                                if (entry.kind != RoundtableCatalogEntryKind.MEMBER) break
                                if (retirementCandidate(engine) || entry.retirementPending) {
                                    admissions.withLock {
                                        if (isBorrowable(id, engine)) retireLocked(id, engine)
                                    }
                                    if (synchronized(views) { engines[id] !== engine }) break
                                } else if (!sharedUnavailable && foreground) {
                                    engine.withSession { invitations.reconcileSession(it) }
                                }
                            } catch (cancelled: CancellationException) { throw cancelled }
                            catch (_: Exception) { /* Retain exact local authority for explicit recovery. */ }
                            refreshViews()
                        }
                    } finally {
                        synchronized(views) {
                            if (reconcileChannels[id] === channel) {
                                reconcileChannels.remove(id)
                                reconcileWorkers.remove(id)
                                channel.close()
                            }
                        }
                    }
                }.also { it.start() }
            }
            channel.trySend(Unit)
        }
    }

    /** Cached UI validity survives backgrounding; command borrowing does not. */
    private fun isBorrowable(id: String, engine: V3RoundtableRepository?): Boolean = synchronized(views) {
        !closed && !lifecycleOpening && catalog.usable && id in validated && id in borrowable && engine != null && engines[id] === engine
    }

    override fun selectTable(tableId: String) {
        check(catalog.observation().let { it.entry(tableId)?.selectable == true || it.installation?.localId == tableId }) { "This table is unavailable" }
        synchronized(views) {
            mutableSelected.value = tableId
            selectionRevision++
            displayedTableId = tableId
            engines.forEach { (id, engine) -> engine.setSelectedForDisplay(id == tableId) }
            refreshViews()
        }
        // Only a presentation hint is persisted. Serialize against installation without making
        // the click perform a native call or queue a network wake.
        val ticket = synchronized(views) { selectionRevision }
        workspaceScope.launch(Dispatchers.IO) { admissions.withLock {
            if (!closed && catalog.snapshot().entry(tableId)?.selectable == true &&
                synchronized(views) { selectionRevision == ticket }) catalog.select(tableId)
        } }
    }

    /** The collection/forms can be visible while the last selected table remains remembered. */
    override fun setDisplayedTable(tableId: String?) {
        if (!initialized) return
        synchronized(views) {
            // Presentation may arrive from an earlier selection emission after recovery removed
            // a pending installation. It cannot make that missing owner a displayed scan target.
            val current = catalog.observation()
            val displayed = tableId?.takeIf { current.entry(it) != null || current.installation?.localId == it }
            displayedTableId = displayed
            engines.forEach { (id, engine) -> engine.setSelectedForDisplay(id == displayed) }
        }
    }

    override fun requestWalletOverviewRefresh() {
        val epoch = synchronized(views) { ++walletOverviewEpoch }
        synchronized(views) { engines.filter { (id, engine) -> foreground && uiVisible && isBorrowable(id, engine) }.values.toList() }
            .forEach { it.requestWalletOverviewRefresh(epoch) }
    }

    override fun setWalletOverviewVisible(visible: Boolean) {
        val entering = synchronized(views) {
            (visible && !walletOverviewVisible).also { walletOverviewVisible = visible }
        }
        if (entering) requestWalletOverviewRefresh()
    }

    override fun tableRepository(tableId: String): RoundtableRepository =
        checkNotNull(tableRepositoryOrNull(tableId)) { "This table is unavailable" }

    override fun tableRepositoryOrNull(tableId: String): RoundtableRepository? = synchronized(views) {
        // UI collectors can finish after shutdown starts. No new facade may
        // escape, and a late optional lookup must not read the closed catalog.
        if (closed) return@synchronized null
        val current = catalog.observation() // Presentation only; bound() checks the original live engine.
        if (current.entry(tableId)?.selectable != true && current.installation?.localId != tableId) return@synchronized null
        facades.getOrPut(tableId) {
            val engine = engines[tableId]
            val pendingReservation = current.installation?.takeIf { it.localId == tableId }
            val projection = tableViews.getOrPut(tableId) { MutableStateFlow(unavailable()) }.asStateFlow()
            object : RoundtableRepository by (engine ?: UnavailableRoundtableRepository()), RoundtableReviewNavigation, TrackedProposalCommands {
                override val snapshots = projection
                override fun holdUserCommand() = bound().holdUserCommand()
                override val durablePreparationReceipts get() = bound().durablePreparationReceipts
                override val durableCommandReceipts get() = bound().durableCommandReceipts
                override suspend fun prepareWithIntent(operationId: String, request: RoundtablePreparationCommand) = bound().prepareWithIntent(operationId, request)
                override suspend fun recoveredPreparations() = bound().recoveredPreparations()
                override suspend fun preparationOutcome(operationId: String) = bound().preparationOutcome(operationId)
                override suspend fun acknowledgePreparations(ids: List<String>) = bound().acknowledgePreparations(ids)
                override suspend fun executeProposalCommand(operationId: String, request: RoundtableProposalCommand) = bound().executeProposalCommand(operationId, request)
                override suspend fun executeTrackedProposalCommand(operationId: String, request: RoundtableProposalCommand, tracked: suspend () -> Unit) =
                    bound().runProposalCommand(operationId, request, tracked)
                override suspend fun recoveredProposalCommands() = bound().recoveredProposalCommands()
                override suspend fun proposalCommandOutcome(operationId: String, motionId: String) = bound().proposalCommandOutcome(operationId, motionId)
                override suspend fun acknowledgeProposalCommands(ids: List<String>) = bound().acknowledgeProposalCommands(ids)

                private fun bound(nativeOperation: Boolean = true): RoundtableRepository {
                    check(if (nativeOperation) isBorrowable(tableId, engine) else synchronized(views) {
                        tableId in validated && engines[tableId] === engine && engine != null
                    }) {
                        "This table's saved state is unavailable"
                    }
                    return requireNotNull(engine)
                }
                override suspend fun resume() {
                    // A checking owner already has an automatic worker. Coalesce
                    // explicit retries before waiting for the admission mutex.
                    val explicitRecheck = synchronized(views) {
                        if (installationChecking == tableId || installationRetrying == tableId) return
                        (installationNeedsCheck == tableId).also { if (it) installationRetrying = tableId }
                    }
                    val resumeEpoch = lifecycleEpoch.get()
                    if (explicitRecheck) refreshViews()
                    try { admissions.withLock {
                        if (pendingReservation != null) {
                            check(catalog.snapshot().installation == pendingReservation) { "This setup check is no longer current" }
                        }
                        val entry = catalog.snapshot().entry(tableId)
                        if (entry != null) {
                            if (closed || lifecycleEpoch.get() != resumeEpoch) return@withLock
                            openEntryLocked(entry, resumeEpoch)
                        } else {
                            // A retired facade must never resume a later reservation.
                            check(catalog.snapshot().installation?.localId == tableId)
                            if (installationNeedsCheck == tableId || sharedUnavailable) {
                                check(foreground && !closed && lifecycleEpoch.get() == resumeEpoch)
                                invitations.stopAndDrain()
                                check(foreground && !closed && lifecycleEpoch.get() == resumeEpoch)
                                invitations.onUiVisibilityChanged(uiVisible)
                                invitations.adoptExecution()
                                try { invitations.resume(); sharedUnavailable = false }
                                catch (cancelled: CancellationException) { throw cancelled }
                                catch (failure: Exception) {
                                    sharedUnavailable = true
                                    installationChecking = null
                                    installationNeedsCheck = null
                                    throw failure
                                }
                                installationNeedsCheck = null
                            }
                            recoverInstallationLocked()
                        }
                        finishExplicitResume(resumeEpoch)
                        applyLifecycle()
                        refreshViews()
                    } } finally {
                        if (installationRetrying == tableId) installationRetrying = null
                        refreshViews()
                    }
                }
                override suspend fun retryCancellation(contextFingerprint: String) = this@V3RoundtableWorkspace.retryCancellation(contextFingerprint)
                override suspend fun dismissCancellation(contextFingerprint: String) = this@V3RoundtableWorkspace.dismissCancellation(contextFingerprint)
                override suspend fun viewCancellation(contextFingerprint: String) = this@V3RoundtableWorkspace.viewCancellation(contextFingerprint)
                override suspend fun startNewTable(contextFingerprint: String) = this@V3RoundtableWorkspace.startNewTable(contextFingerprint)
                override suspend fun retryFormation() = bound().retryFormation()
                override suspend fun approveFormation(candidateId: String) = bound().approveFormation(candidateId)
                override suspend fun rejectFormation() = bound().rejectFormation()
                override suspend fun driveNow() = bound().driveNow()
                override suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int) = bound().writeInvitationToFileDescriptor(seatNumber, fileDescriptor)
                override fun markShareSheetOpened(seatNumber: Int) =
                    bound(nativeOperation = false).markShareSheetOpened(seatNumber)
                override fun invitationShareContext() = bound().invitationShareContext()
                override suspend fun validateInvitationShareContext(contextToken: String?, seatNumber: Int) = bound().validateInvitationShareContext(contextToken, seatNumber)
                override fun selectTab(tab: WalletTab) { bound(nativeOperation = false).selectTab(tab); refreshViews() }
                override fun selectTabKeepingReview(tab: WalletTab) { bound(nativeOperation = false); checkNotNull(engine).selectTabKeepingReview(tab); refreshViews() }
                override suspend fun refreshWallet() = bound().refreshWallet()
                override suspend fun retryWalletUpdates() = bound().retryWalletUpdates()
                override suspend fun preparePayment(recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = bound().preparePayment(recipient, amountSats, feeRateSatPerVbyte)
                override suspend fun prepareRecoveryReplacement(parent: String, recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = bound().prepareRecoveryReplacement(parent, recipient, amountSats, feeRateSatPerVbyte)
                override suspend fun scanRecoveryWallet(stopGap: Int) = bound().scanRecoveryWallet(stopGap)
                override suspend fun verifyRecoveryFromFileDescriptor(fileDescriptor: Int) {
                    val original = checkNotNull(engine)
                    bound().verifyRecoveryFromFileDescriptor(fileDescriptor)
                    admissions.withLock {
                        check(isBorrowable(tableId, original))
                        val digest = original.withSession { it.matchRecovery(fileDescriptor, now()) }
                        val facts = verifiedFacts(original, requireNotNull(catalog.snapshot().entry(tableId)))
                        catalog.bindVerifiedMember(tableId, facts.context, facts.seat, facts.walletId, facts.name)
                        catalog.recordVerifiedRecovery(tableId, facts.walletId, digest)
                        refreshViews()
                    }
                }

                override fun selectPreparedPayment(motionId: String) { bound().selectPreparedPayment(motionId); refreshViews() }
                override suspend fun openMotion(motionId: String) = bound().openMotion(motionId)
                override fun closeMotion() { bound(nativeOperation = false).closeMotion(); refreshViews() }
                override suspend fun approveAndSignMotion(motionId: String) = bound().approveAndSignMotion(motionId)
                override suspend fun approveAndSignMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String?) = bound().approveAndSignMotion(motionId, acknowledgement, authorityFingerprint)
                override suspend fun proposalDetail(motionId: String) = bound().proposalDetail(motionId)
                override suspend fun proposalPage(cursor: String?) = bound().proposalPage(cursor)
                override suspend fun proposalWindow(anchor: String?, direction: RoundtablePageDirection) = bound().proposalWindow(anchor, direction)
                override suspend fun dismissedProposalWindow(anchor: String?, direction: RoundtablePageDirection) = bound().dismissedProposalWindow(anchor, direction)
                override suspend fun hideProposal(motionId: String) = bound().hideProposal(motionId)
                override suspend fun restoreProposal(motionId: String) = bound().restoreProposal(motionId)
                override suspend fun proposalOverlaps(motionId: String, cursor: String?) = bound().proposalOverlaps(motionId, cursor)
                override suspend fun declineMotion(motionId: String, authorityFingerprint: String, operationId: String) = bound().declineMotion(motionId, authorityFingerprint, operationId)
                override suspend fun resumeMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String, operationId: String) = bound().resumeMotion(motionId, acknowledgement, authorityFingerprint, operationId)
                override suspend fun discardPreparation(motionId: String, incarnation: Long) = bound().discardPreparation(motionId, incarnation)
                override suspend fun stopPaymentWork(motionId: String) = bound().stopPaymentWork(motionId)
                override suspend fun acknowledgeProposalClosures(highWater: Long) = bound().acknowledgeProposalClosures(highWater)
                override suspend fun checkSavedSignatures(motionId: String) = bound().checkSavedSignatures(motionId)
                override suspend fun driveMotions() = bound().driveMotions()
                override suspend fun captureRelayFeedDiagnostics() = bound().captureRelayFeedDiagnostics()
                override suspend fun captureMotionRelayFeedDiagnostics(motionId: String) = bound().captureMotionRelayFeedDiagnostics(motionId)
            }
        }
    }

    private fun signalInvitationNotices() { noticeRetention.trySend(Unit) }

    private suspend fun retainNotices() {
        admissions.withLock { if (initialized && !closed) retainNoticesLocked() }
    }
    private suspend fun retainNoticesLocked() {
        val installingContext = catalog.snapshot().installation?.contextFingerprint
        for (record in invitations.notices.value.records) {
            if (record.canceled && record.contextFingerprint != installingContext) catalog.retainNotice(record.contextFingerprint, record.tableName)
        }
        refreshViews()
    }

    /** Called under views, including when a foreground check finishes without changing a single wallet fact. */
    private fun publishReadyTableIds() {
        if (closed || lifecycleOpening || !catalog.usable) mutableReadyTableIds.value = emptySet()
        else if (mutableReadyTableIds.value != borrowable) mutableReadyTableIds.value = borrowable.toSet()
    }

    private fun refreshViews() = synchronized(views) {
        publishReadyTableIds()
        val runtime = when {
            !foreground || closed -> RoundtableRuntimeState.STOPPED
            lifecycleFailed -> RoundtableRuntimeState.PAUSED
            else -> RoundtableRuntimeState.RUNNING
        }
        val pause = if (foreground && !closed && lifecycleFailed) RoundtableRuntimePauseReason.FOREGROUND_DRIVE else null
        // Readers do not take this lock, so order the two writes: whoever sees PAUSED also sees why.
        if (pause != null) { mutablePause.value = pause; mutableRuntime.value = runtime }
        else { mutableRuntime.value = runtime; mutablePause.value = null }
        if (!initialized || closed) return@synchronized
        val state = catalog.observation()
        val pendingId = state.installation?.localId
        if (pendingSetupContext?.localId != pendingId) pendingSetupContext = null
        if (installationChecking != pendingId) installationChecking = null
        if (installationNeedsCheck != pendingId) installationNeedsCheck = null
        if (installationRetrying != pendingId) installationRetrying = null
        val notices = invitations.notices.value
        val rows = state.entries.filter { it.load != RoundtableMemberLoad.UNLOADED }.map { entry ->
            val notice = notices.records.firstOrNull { it.contextFingerprint == entry.contextFingerprint }
            val projected = when {
                !entry.selectable -> RoundtableSnapshot.Opening(tableName = entry.tableName)
                entry.kind != RoundtableCatalogEntryKind.MEMBER && notice != null -> canceled(notice)
                entry.kind == RoundtableCatalogEntryKind.RETIRED_MEMBER -> RoundtableSnapshot.Unavailable(
                    RoundtableUnavailableReason.SETUP_ENDED, retryAvailable = false, tableName = entry.tableName)
                entry.kind != RoundtableCatalogEntryKind.MEMBER -> unavailable()
                else -> memberView(entry.localId, engines[entry.localId]?.snapshots?.value)
            }
            tableViews.getOrPut(entry.localId) { MutableStateFlow(projected) }.value = projected
            // Already-read facts only: no native call may happen under this lock.
            RoundtableTableSummary(entry.localId, projected, entry.occupiesMemberSlot,
                loadRevision = entry.loadRevision, recoveryFileVerified = entry.verifiedRecoveryDigest != null)
        } + listOfNotNull(state.installation?.takeIf { state.entry(it.localId) == null }?.let {
            val context = pendingSetupContext?.takeIf { context -> context.localId == it.localId }
                ?: RoundtableSetupContext(it.localId, it.contextFingerprint.orEmpty(), configuration.network.wireName,
                    null, null, null, it.seatNumber, null)
            val projected = when {
                installationChecking == it.localId || installationRetrying == it.localId ->
                    RoundtableSnapshot.SetupPending(context)
                installationNeedsCheck == it.localId ->
                    RoundtableSnapshot.SetupPending(context, RoundtableSetupPendingPhase.NEEDS_RECHECK)
                else -> RoundtableSnapshot.Unavailable(RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE, tableName = context.tableName)
            }
            tableViews.getOrPut(it.localId) { MutableStateFlow(projected) }.value = projected
            RoundtableTableSummary(it.localId, projected, occupied = true)
        })
        val rowIds = rows.mapTo(mutableSetOf()) { it.id }
        // Failed pending installations can disappear repeatedly without occupying a member slot.
        // Keep their presentation caches bounded by current rows, not lifetime reservation count.
        facades.keys.retainAll(rowIds)
        tableViews.keys.retainAll(rowIds)
        if (mutableSelected.value != null && mutableSelected.value !in rowIds) {
            // Recovering a never-invoked Accept can remove its selected reservation. Invalidate
            // queued selection persistence before publishing a surviving owner (or no owner).
            selectionRevision++
            mutableSelected.value = state.lastSelectedId?.takeIf { it in rowIds } ?: rows.firstOrNull()?.id
        }
        if (displayedTableId != null && displayedTableId !in rowIds) {
            displayedTableId = null
            engines.values.forEach { it.setSelectedForDisplay(false) }
        }
        mutableTables.value = rows
        val selected = rows.firstOrNull { it.id == mutableSelected.value }?.snapshot
        val review = invitations.reviewState.value?.takeUnless {
            val pending = selected as? RoundtableSnapshot.SetupPending
            it.facts.localDecision == RoundtableInvitationLocalDecision.ACCEPTED &&
                it.facts.status != RoundtableInvitationReviewStatus.CANCELED &&
                pending?.context?.tableFingerprint == it.facts.tableFingerprint &&
                pending.context.seatNumber == it.facts.seatNumber
        }
        mutableSnapshot.value = if (review != null) reviewSnapshot(review) else selected ?: welcome()
        val current = clockSeconds()
        var execution = RoundtableExecution()
        rows.forEach { row ->
            val work = row.snapshot.pendingWork.execution ?: RoundtableExecution()
            val running = engines[row.id]?.runtimeState?.value != RoundtableRuntimeState.PAUSED
            val deadline = work.serviceDeadlineUnix
            if (running && (deadline == null || deadline > current)) execution = execution.combined(work)
        }
        val noticeExecution = notices.work.execution
        val noticeDeadline = noticeExecution.serviceDeadlineUnix
        if (!notices.work.paused && (noticeDeadline == null || noticeDeadline > current)) {
            execution = execution.combined(noticeExecution)
        }
        mutableExecution.value = welcome().copy(pendingWork = RoundtablePendingWork(execution = execution), notificationWork = notices.work)
    }

    private fun reviewSnapshot(review: V3InvitationState): RoundtableSnapshot {
        val facts = review.facts
        if (facts.status == RoundtableInvitationReviewStatus.CANCELED) {
            invitations.notices.value.records.firstOrNull { it.contextFingerprint == facts.tableFingerprint }?.let { return canceled(it) }
            return RoundtableSnapshot.Canceled("", RoundtableCancellation(facts.tableFingerprint, configuration.network.wireName,
                review.canceledSeat, facts.localDecision == RoundtableInvitationLocalDecision.REJECTED, false,
                delivery = review.delivery, tableName = facts.tableName, threshold = facts.threshold,
                participantCount = facts.participantCount, initialMemberName = facts.initialMemberName), canStartNewTable = true)
        }
        val existing = catalog.observation().context(facts.tableFingerprint)
        return RoundtableSnapshot.InvitationReview(
            runtimeNotice = if (invitations.decisionUncertain.value) "Decision status unavailable. Close and reopen this invitation." else "",
            facts = facts, saving = invitations.saving.value,
            acceptAvailable = !facts.requiresReopen && (existing == null || existing.seatNumber == facts.seatNumber),
            decisionsAvailable = !sharedUnavailable && !invitations.unavailable.value && !invitations.decisionUncertain.value && !facts.requiresReopen,
        )
    }
    private fun canceled(record: V3InvitationDiagnostics): RoundtableSnapshot.Canceled {
        val notification = RoundtableInvitationNotification(if (record.notificationPending) 1 else 0,
            record.relayCount, record.acknowledgedRelayCount, record.retryAt,
            invitations.notices.value.work.paused, record.notificationPending, record.execution, record.delivery)
        return RoundtableSnapshot.Canceled(
        "", RoundtableCancellation(record.contextFingerprint, configuration.network.wireName, record.rejectingSeat,
            record.localDecision == RoundtableInvitationLocalDecision.REJECTED, record.memberPresent,
            record.certified, record.delivery, record.tableName, record.threshold, record.participantCount, record.initialMemberName),
        notification = notification, notificationWork = notification,
        canStartNewTable = true, pendingWork = RoundtablePendingWork(publication = notification.runnable,
            retryAtSeconds = notification.retryAtSeconds, execution = notification.execution),
        )
    }
    private fun welcome() = RoundtableSnapshot.Welcome("", true, configuration.relayUrls, freshSetupReady = true)
    private fun unavailable() = RoundtableSnapshot.Unavailable(RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE)
    private fun now() = clockSeconds().also { check(it > 0) }.toULong()

    /** Closed diagnostic seam for local qualification; ambiguous target omission is rejected. */
    fun projection(tableId: String? = null): Pair<RoundtableSessionSnapshot?, RoundtableSnapshot> =
        projectionWithInvitation(tableId).let { it.first to it.second }

    fun projectionWithInvitation(tableId: String? = null): Triple<RoundtableSessionSnapshot?, RoundtableSnapshot, V3InvitationDiagnostics?> = synchronized(views) {
        val id = if (tableId == null && invitations.reviewState.value != null) mutableSelected.value else diagnosticTableId(tableId)
        val engine = id?.let(engines::get)
        val memberProjection = engine?.takeIf { id in validated }?.projectionWithInvitation()
        // A global invitation review is an independent context, never the selected member.
        val core = if (tableId == null && invitations.reviewState.value != null) null else memberProjection?.first
        val app = if (tableId == null && invitations.reviewState.value != null) snapshots.value
            else memberProjection?.second ?: id?.let { tableViews[it]?.value } ?: snapshots.value
        val review = invitations.reviewState.value?.takeIf { tableId == null }
        val diagnostic = when {
            review != null -> invitations.notices.value.records.firstOrNull { it.contextFingerprint == review.facts.tableFingerprint }
                ?: V3InvitationDiagnostics(review.facts.tableFingerprint, review.facts.localDecision,
                    review.facts.status == RoundtableInvitationReviewStatus.CANCELED, review.canceledSeat,
                    false, false, review.facts.formationRelayUrls.size, 0, false, null,
                    review.cancellationId, review.delivery, tableName = review.facts.tableName,
                    threshold = review.facts.threshold, participantCount = review.facts.participantCount,
                    initialMemberName = review.facts.initialMemberName)
            memberProjection != null -> memberProjection.third
            else -> catalog.observation().entries.firstOrNull { it.localId == id }?.contextFingerprint?.let { context ->
                invitations.notices.value.records.firstOrNull { it.contextFingerprint == context }
            }
        }
        Triple(core, app, diagnostic)
    }

    fun invitationDiagnostics(tableId: String? = null) = projectionWithInvitation(tableId).third
    fun coreApproval(tableId: String? = null): RoundtableSessionApprovalReceipt? = synchronized(views) {
        diagnosticTableId(tableId)?.let { engines[it]?.lastCoreApproval }
    }
    val lastCoreApproval: RoundtableSessionApprovalReceipt? get() = coreApproval()
    suspend fun republishMotion(motionId: String, tableId: String? = null) {
        val engine = synchronized(views) {
            val id = requireNotNull(diagnosticTableId(tableId))
            requireNotNull(engines[id]).also { check(isBorrowable(id, it)) }
        }
        engine.republishMotion(motionId)
    }
    private fun diagnosticTableId(explicit: String?): String? {
        if (explicit != null) {
            check(tables.value.any { it.id == explicit })
            return explicit
        }
        val live = tables.value.filter { it.occupied }
        check(live.size <= 1) { "Choose the table for these diagnostics" }
        return live.singleOrNull()?.id ?: mutableSelected.value
    }

    override fun onForeground() = synchronized(lifecycleLock) {
        if (closed || foreground) return@synchronized
        foreground = true
        invitations.beginVisibleActivation(uiVisible)
        synchronized(views) { if (walletOverviewVisible) walletOverviewEpoch++ }
        val epoch = lifecycleEpoch.incrementAndGet()
        lifecycleOpening = true
        enqueueLifecycle {
            if (closed || !foreground || lifecycleEpoch.get() != epoch) return@enqueueLifecycle
            try {
                // The preceding tail drained every native borrower. Re-open, authenticate and
                // reconcile the shared journal before any per-table worker gets authority.
                resume()
                val current = synchronized(lifecycleLock) {
                    if (!closed && foreground && lifecycleEpoch.get() == epoch) {
                        lifecycleOpening = false
                        lifecycleFailed = false
                        true
                    } else false
                }
                if (current) {
                    // Publish authenticated rows and command readiness before background workers
                    // take their first turn on the browser's shared execution thread.
                    refreshViews()
                    synchronized(lifecycleLock) {
                        if (!closed && foreground && lifecycleEpoch.get() == epoch) onForegroundOpen(true)
                    }
                    applyLifecycle()
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) {
                // Keep authenticated cached rows visible, but no native command is admitted.
                synchronized(lifecycleLock) {
                    if (!closed && foreground && lifecycleEpoch.get() == epoch) {
                        lifecycleFailed = true
                        onForegroundOpen(false)
                    }
                }
                refreshViews()
            }
        }
        Unit
    }
    override fun onBackground() = synchronized(lifecycleLock) {
        if (closed) return@synchronized
        foreground = false
        relayWakeOwner?.close(); relayWakeOwner = null
        lifecycleEpoch.incrementAndGet()
        lifecycleOpening = true
        val current = synchronized(views) {
            borrowable.clear()
            engineTasks.values.forEach { it.walletRecheck?.cancel() }
            engines.values.toList()
        }
        current.forEach { it.stopExecution() }
        invitations.onBackground()
        invitations.onUiVisibilityChanged(false)
        enqueueLifecycle {
            admissions.withLock {
                // An already-started admission/resume may have finished since revocation.
                synchronized(views) { borrowable.clear() }
                synchronized(views) { engines.values.toList() }.forEach { engine ->
                    // A hidden browser tab still holds the origin's single-writer lock.
                    // Drain all revoked work before the same wallet can be admitted again.
                    if (engine.retainedWalletId() != null) engine.drain() else engine.closeEngine()
                }
                invitations.stopAndDrain()
            }
        }
        refreshViews()
        Unit
    }
    override fun onNetworkChanged() {
        org.roundtable.engine.browserNetworkChanged()
        synchronized(views) { engines.values.toList() }.forEach { it.networkHint() }
        invitations.networkHint()
        if (installationNeedsCheck != null && foreground && !lifecycleOpening && !closed) installationWake.trySend(Unit)
    }
    override fun onUiVisibilityChanged(visible: Boolean) {
        val entering = synchronized(lifecycleLock) {
            (visible && !uiVisible).also {
                if (uiVisible != visible) deviceUiEpoch++
                uiVisible = visible
            }
        }
        if (entering && foreground && !closed) {
            invitations.beginVisibleActivation(true)
            if (installationNeedsCheck != null && !lifecycleOpening) installationWake.trySend(Unit)
        }
        invitations.onUiVisibilityChanged(visible)
        synchronized(views) { engines.toList() }.forEach { (id, engine) ->
            engine.onUiVisibilityChanged(visible)
            if (foreground && !lifecycleOpening && !closed && isBorrowable(id, engine)) engine.applyScopeEligibility(visible || engine.snapshots.value.pendingWork.requiresExecution)
        }
        if (entering && synchronized(views) { walletOverviewVisible }) requestWalletOverviewRefresh()
    }
    private fun startEngine(engine: V3RoundtableRepository, id: String) {
        if (!isBorrowable(id, engine) || (catalog.observation().entry(id)?.retirementPending == true &&
                engine.coreSnapshots.value?.formation?.frost?.retirementBlocked != true)) return
        engine.setSelectedForDisplay(id == synchronized(views) { displayedTableId })
        engine.onUiVisibilityChanged(uiVisible)
        if (foreground) {
            engine.applyScopeEligibility(uiVisible || engine.snapshots.value.pendingWork.requiresExecution)
            synchronized(views) { walletOverviewEpoch.takeIf { walletOverviewVisible && uiVisible } }
                ?.let { engine.requestWalletOverviewRefresh(it) }
            signalReconcile(id)
        }
    }
    private fun applyLifecycle() {
        if (foreground && !lifecycleOpening && !closed) {
            synchronized(lifecycleLock) {
                if (foreground && !closed && relayWakeOwner == null && factoryFor == null)
                    relayWakeOwner = RoundtableRelayWakeOwner(workspaceScope, signal = {
                        if (foreground && !lifecycleOpening && !closed) {
                            synchronized(views) { engines.values.toList() }.forEach { it.relayHint() }
                            invitations.networkHint()
                        }
                    })
            }
            invitations.onUiVisibilityChanged(uiVisible)
            if (!sharedUnavailable) invitations.onForeground()
            if (installationChecking != null) installationWake.trySend(Unit)
            synchronized(views) { engines.toMap() }.forEach { (id, engine) -> startEngine(engine, id) }
        }
        refreshViews()
    }

    /** Invocation order survives dispatcher scheduling and rapid background/foreground changes. */
    private fun enqueueLifecycle(action: suspend () -> Unit) = synchronized(lifecycleLock) {
        val previous = lifecycleTail
        lifecycleTail = workspaceScope.launch(Dispatchers.IO, start = CoroutineStart.LAZY) {
            previous?.join()
            if (!closed) action()
        }.also { it.start() }
    }

    /** Waits for the already requested transition, without requesting or granting a new one. */
    internal suspend fun awaitLifecycleTransition() {
        synchronized(lifecycleLock) { lifecycleTail }?.join()
    }

    /** An explicit successful Retry may recover a failed opening tail, never overtake a new one. */
    private fun finishExplicitResume(epoch: Long) = synchronized(lifecycleLock) {
        if (!closed && foreground && lifecycleEpoch.get() == epoch && lifecycleTail?.isCompleted != false) {
            lifecycleOpening = false
            lifecycleFailed = false
        }
    }

    /** Explicit disposal for tests/desktop ownership. Never called by table navigation. */
    suspend fun shutdown(deliveryBudgetMillis: Long = 0){
        // Capture before dispatch. Failure removes optional delivery, never cleanup.
        val original = deliveryBudgetMillis.coerceIn(0, 12_000).takeIf { it > 0 }?.let {
            runCatching { closingBudgetFactory(it) }.getOrNull()
        }
        try { return shutdownCaptured(original) }
        finally { original?.let { runCatching { it.close() } } }
    }

    private suspend fun shutdownCaptured(original: RoundtableClosingDeliveryBudget?) = withContext(NonCancellable + closingDispatcher) {
        val retiringInstallation = synchronized(lifecycleLock) {
            closed = true
            foreground = false
            relayWakeOwner?.close(); relayWakeOwner = null
            lifecycleOpening = true
            lifecycleEpoch.incrementAndGet()
            installing
        }
        retiringInstallation?.cancel(CancellationException("The workspace is closing"))
        val retiringEngines = synchronized(views) { borrowable.clear(); engines.values.toList() }
        invitations.onBackground()
        val delivering = if (original.remainingOrZero() > 0) retiringEngines.filter { it.beginClosingDelivery() } else emptyList()
        if (delivering.isNotEmpty()) coroutineScope {
            val expiry = launch(Dispatchers.Default) {
                // Waits schedule checks; only the original elapsed clock grants time.
                while (isActive) {
                    val left = original.remainingOrZero()
                    if (left == 0L) break
                    delay(minOf(left, 50L))
                }
                retiringEngines.forEach { it.stopExecution() }
            }
            try {
                for ((index, engine) in delivering.withIndex()) {
                    if (original.remainingOrZero() == 0L) break
                    // Share the one host window; each wallet gets a turn.
                    runCatching {
                        checkNotNull(original).shareRemaining(delivering.size - index).use {
                            engine.finishClosingDelivery(it)
                        }
                    }
                }
            } finally {
                expiry.cancelAndJoin()
                retiringEngines.forEach { it.stopExecution() }
            }
        }
        retiringEngines.forEach { it.stopExecution() }
        // Cancel collectors and pending callbacks before releasing the catalog lease. Existing
        // synchronous native calls still finish; closeEngine/stopAndDrain wait for those owners.
        installationWake.close()
        workspaceJob.cancel()
        workspaceJob.join()
        invitations.shutdown()
        admissions.withLock {
            // Starts admitted before `closed` finish first, so the drain sees the job they started.
            // A native fault here proves nothing about the worker: active() or stop() may have thrown
            // before any Stop was requested, or a poll failed after it was. Whatever job exists keeps
            // its session and device lease until it reaps; retain this owner until that is proved.
            synchronized(views) { engines.values.toList() }.forEach { it.closeEngine() }
            synchronized(views) {
                reconcileChannels.values.forEach { it.close() }
                reconcileChannels.clear()
                reconcileWorkers.clear()
                attentionChannels.values.forEach { it.close() }
                attentionChannels.clear()
                attentionWorkers.clear()
                observers.clear()
                engineTasks.clear()
            }
            catalog.close()
            Unit
        }
    }

    // Compatibility for direct single-table harnesses. UI commands use tableRepository(id).
    // A missing target in a multi-table profile is deliberately an error, never a selection guess.
    private fun onlyTable(): RoundtableRepository {
        val rows = tables.value.filter { it.occupied }
        check(rows.size == 1) { "Choose the table for this action" }
        return tableRepository(rows.single().id)
    }
    override suspend fun retryFormation() = onlyTable().retryFormation()
    override suspend fun approveFormation(candidateId: String) = onlyTable().approveFormation(candidateId)
    override suspend fun rejectFormation() = onlyTable().rejectFormation()
    override suspend fun driveNow() = onlyTable().driveNow()
    override suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int) = onlyTable().writeInvitationToFileDescriptor(seatNumber, fileDescriptor)
    override suspend fun exportRecoveryToFileDescriptor(fileDescriptor: Int) = onlyTable().exportRecoveryToFileDescriptor(fileDescriptor)
    override suspend fun exportWatchOnlyToFileDescriptor(fileDescriptor: Int) = onlyTable().exportWatchOnlyToFileDescriptor(fileDescriptor)
    override suspend fun softwareCustodyWords() = onlyTable().softwareCustodyWords()
    override suspend fun publicDescriptors() = onlyTable().publicDescriptors()
    override suspend fun recoveryKitRecord() = onlyTable().recoveryKitRecord()
    override suspend fun markRecoveryKit(record: RecoveryKitRecord) = onlyTable().markRecoveryKit(record)
    override fun markShareSheetOpened(seatNumber: Int) = onlyTable().markShareSheetOpened(seatNumber)
    override fun invitationShareContext() = onlyTable().invitationShareContext()
    override suspend fun validateInvitationShareContext(contextToken: String?, seatNumber: Int) = onlyTable().validateInvitationShareContext(contextToken, seatNumber)
    override fun selectTab(tab: WalletTab) = onlyTable().selectTab(tab)
    override suspend fun refreshWallet() = onlyTable().refreshWallet()
    override suspend fun retryWalletUpdates() = onlyTable().retryWalletUpdates()
    override suspend fun preparePayment(recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = onlyTable().preparePayment(recipient, amountSats, feeRateSatPerVbyte)
    override suspend fun prepareRecoveryReplacement(parent: String, recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = onlyTable().prepareRecoveryReplacement(parent, recipient, amountSats, feeRateSatPerVbyte)
    override suspend fun scanRecoveryWallet(stopGap: Int) = onlyTable().scanRecoveryWallet(stopGap)
    override suspend fun verifyRecoveryFromFileDescriptor(fileDescriptor: Int) = onlyTable().verifyRecoveryFromFileDescriptor(fileDescriptor)

    override fun selectPreparedPayment(motionId: String) = onlyTable().selectPreparedPayment(motionId)
    override suspend fun openMotion(motionId: String) = onlyTable().openMotion(motionId)
    override fun closeMotion() = onlyTable().closeMotion()
    override suspend fun approveAndSignMotion(motionId: String) = onlyTable().approveAndSignMotion(motionId)
    override suspend fun approveAndSignMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String?) = onlyTable().approveAndSignMotion(motionId, acknowledgement, authorityFingerprint)
    override suspend fun proposalDetail(motionId: String) = onlyTable().proposalDetail(motionId)
    override suspend fun proposalPage(cursor: String?) = onlyTable().proposalPage(cursor)
    override suspend fun proposalWindow(anchor: String?, direction: RoundtablePageDirection) = onlyTable().proposalWindow(anchor, direction)
    override suspend fun dismissedProposalWindow(anchor: String?, direction: RoundtablePageDirection) = onlyTable().dismissedProposalWindow(anchor, direction)
    override suspend fun hideProposal(motionId: String) = onlyTable().hideProposal(motionId)
    override suspend fun restoreProposal(motionId: String) = onlyTable().restoreProposal(motionId)
    override suspend fun proposalOverlaps(motionId: String, cursor: String?) = onlyTable().proposalOverlaps(motionId, cursor)
    override suspend fun declineMotion(motionId: String, authorityFingerprint: String, operationId: String) = onlyTable().declineMotion(motionId, authorityFingerprint, operationId)
    override suspend fun resumeMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String, operationId: String) = onlyTable().resumeMotion(motionId, acknowledgement, authorityFingerprint, operationId)
    override suspend fun discardPreparation(motionId: String, incarnation: Long) = onlyTable().discardPreparation(motionId, incarnation)
    override suspend fun stopPaymentWork(motionId: String) = onlyTable().stopPaymentWork(motionId)
    override suspend fun acknowledgeProposalClosures(highWater: Long) = onlyTable().acknowledgeProposalClosures(highWater)
    override suspend fun checkSavedSignatures(motionId: String) = onlyTable().checkSavedSignatures(motionId)
    override suspend fun driveMotions() = onlyTable().driveMotions()
    override suspend fun captureRelayFeedDiagnostics() = onlyTable().captureRelayFeedDiagnostics()
    override suspend fun captureMotionRelayFeedDiagnostics(motionId: String) = onlyTable().captureMotionRelayFeedDiagnostics(motionId)
}
