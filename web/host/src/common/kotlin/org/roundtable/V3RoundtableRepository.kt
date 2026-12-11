/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.roundtable.engine.*

/**
 * One lifecycle generation owns independent relay, chain and balance workers. Native operations protect
 * their own state. Wallet scans serialize with mutations, while an exact native review
 * may open alongside a scan. Projection holds its own short-lived lock.
 * No network operation holds the projection lock or blocks relay work behind chain refresh.
 */
internal class V3RoundtableRepository(
    private val configuration: RoundtableRuntimeConfiguration,
    private val scope: CoroutineScope,
    private val factory: V3RoundtableSessionFactory,
    private val clockSeconds: () -> Long = { System.currentTimeMillis() / 1_000L },
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val chainPollMillis: Long = 30_000L,
    private val relayPollMillis: Long = 250L,
    private val retryFloorMillis: Long = 1_000L,
    private val walletPollMillis: Long = 10_000L,
    private val walletRetryMaxMillis: Long = 60_000L,
    private val connectivityGraceMillis: Long = 20_000L,
    private val ownsInvitations: Boolean = true,
    private val scheduler: RoundtableWorkScheduler? = null,
    private val tableId: String = "standalone",
    private val recoveryKitStore: RecoveryKitStore? = null,
    private val commandIntentStore: RoundtableOperationIntentStore? = null,
    private val preparationIntentStore: RoundtableOperationIntentStore? = null,

    private val monotonicMillis: () -> Long = { System.nanoTime() / 1_000_000 },
    checkDeadlineWait: suspend (Long) -> Unit = { delay(it) },
    private val openingBudgetMillis: Long = 10_000L,
    private val openingRetryMillis: Long = 100L,
    private val retainWalletsInBackground: Boolean = false,
    private val beforeInitialWalletScan: (suspend () -> Unit)? = null,
    private val beforeInitialChainPoll: (suspend () -> Unit)? = null,
) : RoundtableRepository, RoundtableReviewNavigation, TrackedProposalCommands {
    init {
        require(relayPollMillis > 0 && walletPollMillis > 0 && walletRetryMaxMillis >= walletPollMillis && connectivityGraceMillis >= 0)
        require(openingBudgetMillis > 0 && openingRetryMillis in 1..openingBudgetMillis)
    }
    constructor(
        runtimeHome: File,
        configuration: RoundtableRuntimeConfiguration,
        custody: RoundtableRuntimeCustody,
        invitationImports: InvitationImportStore,
        scope: CoroutineScope,
        clockSeconds: () -> Long = { System.currentTimeMillis() / 1_000L },
        custodyFor: ((RoundtableSecretPurpose) -> RoundtableRuntimeCustody)? = null,
    ) : this(
        configuration,
        scope,
        NativeV3RoundtableSessionFactory(runtimeHome, configuration, custody, invitationImports, custodyFor),
        clockSeconds,
        recoveryKitStore = RecoveryKitStore(File(checkNotNull(runtimeHome.parentFile), "recovery-kit")),

        commandIntentStore = RoundtableOperationIntentStore(File(checkNotNull(runtimeHome.parentFile), "command-intents"), "Prior proposal operations must be reconciled first"),
        preparationIntentStore = RoundtableOperationIntentStore(File(checkNotNull(runtimeHome.parentFile), "preparation-intents"), "Prior payment preparation must be checked first"),
    )

    override suspend fun developerLogPage(query: RoundtableDeveloperLogQuery) =
        factory.developerLogPage(query)
    override suspend fun developerLogCapture(level: RoundtableDeveloperLogLevel, table: String?, categories: List<RoundtableDeveloperLogCategory>) =
        factory.developerLogCapture(level, table, categories)
    override suspend fun developerLogExport(query: RoundtableDeveloperLogQuery) =
        factory.developerLogExport(query)

    override fun offerSoftwareCustody(blob: ByteArray) = factory.offerSoftwareCustody(blob)
    override fun clearSoftwareCustody() = factory.clearSoftwareCustody()

    private val commands = WalletCommandLocks()
    private val refreshRequestLock = Any()
    private var refreshRequest: Deferred<Unit>? = null
    private var refreshRequestGeneration = -1L
    private enum class WakeReason { PROTOCOL, EVIDENCE, WALLET, INVITATION, PROJECTION }

    private val invitationAdmissions = Mutex()
    private val invitationNavigationGeneration = AtomicLong(0)
    private val lifecycleLock = Any()
    private val viewLock = Any()
    private val generation = AtomicLong(0)
    // Independent of service ownership: hiding and returning to the UI replaces this authority.
    private var visibleExecutionGeneration = 0L
    private val deviceUiGeneration = AtomicLong(0)
    private var commandLeaseGeneration = -1L
    private var commandLeases = 0
    private val networkHintGeneration = MutableStateFlow(0L)
    private var walletFreshness: RoundtableWalletFreshness? = null
    private var walletRefreshesInFlight = 0
    private val walletRefreshGeneration = AtomicLong()
    private val relayWake = Channel<Unit>(Channel.CONFLATED)
    private val signingWake = Channel<Unit>(Channel.CONFLATED)
    private val publicInboxWake = Channel<Unit>(Channel.CONFLATED)
    private val chainWake = Channel<Unit>(Channel.CONFLATED)
    private val walletWake = Channel<Unit>(Channel.CONFLATED)
    private val proposalBackfillWake = Channel<Unit>(Channel.CONFLATED)
    private val walletVisibilityGeneration = AtomicLong(0)
    private val walletDemandPending = AtomicBoolean(false)
    /** Payments the engine reported sent but missing from this table's wallet
     * ([RoundtableSessionSnapshot.sentUnlisted]) that have had their one look, oldest first
     * out. The engine reports at most 8, so one it still reports is never forgotten here.
     * Guarded by [viewLock]. */
    private val sentLooks = LinkedHashSet<String>()
    private val overviewDemandEpoch = AtomicLong(-1)
    private val invitationWake = Channel<Unit>(Channel.CONFLATED)
    private var relayWakeOwner: RoundtableRelayWakeOwner? = null
    private var foreground = false
    private var retiring = false
    // Direct repository owners (including the legacy test seam) represent visible activity.
    // Android supplies this explicitly before granting either UI or service execution.
    @Volatile private var uiVisible: Boolean? = null
    @Volatile private var selectedForDisplay = true
    private var replacingSession = false
    @Volatile private var requiresReopen = false
    private var worker: Job? = null
    // Cancelled JNI calls may still be returning. Every owner must finish before closing its session.
    private val generations = mutableSetOf<Job>()
    @Volatile private var session: V3RoundtableSession? = null
    private var openingProjection: RoundtableSnapshot.Opening? = null
    @Volatile private var memberInvitation: V3InvitationDiagnostics? = null
    private var selectedTab = WalletTab.WALLET
    private var selectedMotion: String? = null
    private var selectedReviewGeneration = 0L
    private val reviewNavigationGeneration = AtomicLong()
    private val reviewNavigationUpdates = MutableStateFlow(0L)
    private data class PublishedReview(val navigation: Long, val txid: String, val revision: ULong)
    private val publishedReview = MutableStateFlow<PublishedReview?>(null)
    private val reviews = java.util.LinkedHashMap<String, V3RoundtableReview>(16, .75f, true)
    private var preparedReview: String? = null
    private var proposalOverview: RoundtableSessionProposalOverview? = null
    // Only proposals visible when the wallet opens can have an initial loading card.
    // Remove each id after its first assessment, even when that assessment reports a failure.
    private var unresolvedProposalCommands: Set<String> = emptySet()
    private var startupProposalReads: MutableSet<String>? = null
    /** How often the chain worker reads while a payment is open: a third of its ordinary pace
     * (ten seconds), so the check of the payment's coins that signing relies on, good for
     * thirty, is never close to running out, with room for a slow reading. */
    private val openPaymentChainPollMillis = (chainPollMillis / 3).coerceAtLeast(1L)
    private var proposalProjectionPending = false
    /** The display worker can take over a queued reread. Only the requesting generation
     * waits for that reread before issuing a command. */
    private var proposalRereadGeneration: Long? = null
    /** Worker turns now waiting for the table to store what they gave it (see [stored]). */
    private val turnsStoring = java.util.concurrent.atomic.AtomicInteger(0)
    private var proposalObservedRevision: ULong? = null
    private var selectedProposal: RoundtableSessionProposalDetail? = null
    private val sharesOpened = mutableSetOf<Int>()
    private var refreshPending = false
    private var walletRefreshUnavailable = false
    private var walletRefreshFailedAtMs: Long? = null
    private var backendUnavailableAtMs: Long? = null
    private var proposedWalletRelays = configuration.relayUrls.toList()
    @Volatile private var invitationReview: V3InvitationReview? = null
    private val invitationChecks = RoundtableInvitationChecks(scope, clockSeconds, monotonicMillis, checkDeadlineWait) { renderCached() }
    private var invitationState: V3InvitationState?
        get() = invitationChecks.value
        set(value) { invitationChecks.update(value) }
    private var invitationSaving = false
    private var invitationDecisionUncertain = false
    @Volatile private var decisions: V3InvitationDecisions? = null
    private var invitationNotices = V3InvitationNotices()
    private val retainedCancellations = linkedMapOf<String, V3InvitationDiagnostics>()
    private val dismissedCancellations = mutableSetOf<String>()
    private var visibleCancellation: String? = null
    // Preserve explicit navigation across lifecycle reopen, without restoring an old overlay
    // merely because its notification record is loaded during a healthy wallet's cold startup.
    private var explicitCancellationContext: String? = null
    private var homeCancellationContext: String? = null
    private var freshSetup = false
    private var storageBlocked = false
    private var decisionStoreUnavailable = false
    private val mutableSnapshots = MutableStateFlow<RoundtableSnapshot>(welcome())
    private val mutableCoreSnapshots = MutableStateFlow<RoundtableSessionSnapshot?>(null)
    private var committedProjection: Triple<RoundtableSessionSnapshot?, RoundtableSnapshot, V3InvitationDiagnostics?> =
        Triple(null, mutableSnapshots.value, null)
    private val mutableRuntimeState = MutableStateFlow(RoundtableRuntimeState.STOPPED)
    private val mutablePauseReason = MutableStateFlow<RoundtableRuntimePauseReason?>(null)
    private val mutableTelemetry = MutableSharedFlow<RoundtableSchedulerTelemetry>(extraBufferCapacity = 16)

    override val snapshots: StateFlow<RoundtableSnapshot> = mutableSnapshots.asStateFlow()
    val coreSnapshots: StateFlow<RoundtableSessionSnapshot?> = mutableCoreSnapshots.asStateFlow()
    override val runtimeState: StateFlow<RoundtableRuntimeState> = mutableRuntimeState.asStateFlow()
    override val runtimePauseReason: StateFlow<RoundtableRuntimePauseReason?> = mutablePauseReason.asStateFlow()
    override val schedulerTelemetry: SharedFlow<RoundtableSchedulerTelemetry> = mutableTelemetry.asSharedFlow()
    override val motionApiAvailable = true
    override val invitationReviewAvailable = true
    /** Read both acceptance surfaces from the same committed projection. */
    fun projection(): Pair<RoundtableSessionSnapshot?, RoundtableSnapshot> = synchronized(viewLock) {
        committedProjection.first to committedProjection.second
    }
    fun projectionWithInvitation(): Triple<RoundtableSessionSnapshot?, RoundtableSnapshot, V3InvitationDiagnostics?> = synchronized(viewLock) {
        committedProjection
    }
    @Volatile var lastCoreApproval: RoundtableSessionApprovalReceipt? = null
        private set

    /** Selection changes demand without replacing execution or transport generations. */
    fun setSelectedForDisplay(selected: Boolean) {
        if (selectedForDisplay == selected) return
        if (!selected) advanceReviewNavigation()
        selectedForDisplay = selected
        if (selected && synchronized(viewLock) { walletFreshness?.state != RoundtableWalletSyncState.COMPLETE })
            requestWalletRefreshDemand()
        else walletWake.trySend(Unit)
        if (selected) synchronized(viewLock) { mutableCoreSnapshots.value?.let(::noteSentPaymentsLocked) }
    }

    /** One coalesced freshness pass, including a hidden wallet requested by the overview. */
    fun requestWalletRefreshDemand() {
        synchronized(viewLock) {
            // A request during the current scan joins its result rather than scheduling a duplicate.
            if (foreground && walletRefreshesInFlight == 0) walletDemandPending.set(true)
        }
        walletWake.trySend(Unit)
    }

    fun requestWalletOverviewRefresh(epoch: Long) {
        while (true) {
            val previous = overviewDemandEpoch.get()
            if (epoch <= previous) return
            if (overviewDemandEpoch.compareAndSet(previous, epoch)) {
                requestWalletRefreshDemand()
                return
            }
        }
    }

    /** Consumes the incoming owner even when cancellation prevents dispatch. */
    suspend fun adoptSession(opened: V3RoundtableSession) {
        var consumed = false
        try {
            withContext(dispatcher) {
                commands.withLock {
                    check(!ownsInvitations) { "The standalone repository installs its own sessions" }
                    check(session == null)
                    consumed = true // installNewSession owns cleanup on failure from here.
                    installNewSession(opened)
                }
                wakeWorkers()
            }
        } catch (failure: Exception) {
            if (!consumed) try { opened.close() } catch (closing: Exception) { failure.addSuppressed(closing) }
            throw failure
        }
    }

    /** A borrower pins this exact session against normal lifecycle close or retirement. */
    suspend fun <T> withSession(action: suspend (V3RoundtableSession) -> T): T = withContext(dispatcher) {
        commands.withLock {
            val owner = checkNotNull(session) { "The table is not open" }
            val originalGeneration = generation.get()
            val result = action(owner)
            // The borrowed action has completed. Losing its advisory screen
            // generation must not hide that result or invite another invocation.
            // The screen still drains, and cancellation of this caller propagates.
            try {
                if (session === owner && generation.get() == originalGeneration)
                    projectAfterSuccess(owner, current = originalGeneration)
            } catch (canceled: CancellationException) {
                currentCoroutineContext().ensureActive()
                if (session === owner && generation.get() == originalGeneration) throw canceled
            }
            result
        }
    }

    /** Explicit host close only. Fence new commands while retaining the existing
     * general owner for a bounded drain of a positively known formed wallet. */
    internal fun beginClosingDelivery(): Boolean = synchronized(lifecycleLock) {
        if (retiring) return@synchronized false
        retiring = true
        if (!foreground || session == null || mutableCoreSnapshots.value?.phase != RoundtableSessionPhase.FORMED) {
            stopExecution()
            return@synchronized false
        }
        visibleExecutionGeneration++
        session?.revokeVisibleExecution()
        invitationReview?.revokeExecution()
        decisions?.revokeExecution()
        invitationChecks.pause()
        relayWakeOwner?.close(); relayWakeOwner = null
        generation.incrementAndGet()
        advanceReviewNavigation()
        generations.forEach { it.cancel() }
        worker = null
        true
    }

    /** The workspace owns the independent expiry/revocation timer. No owner is
     * adopted here, and waiting for a borrower spends this same allotted time. */
    internal suspend fun finishClosingDelivery(budget: RoundtableClosingDeliveryBudget) = withContext(NonCancellable + dispatcher) {
        val left = budget.remainingOrZero()
        if (left == 0L) return@withContext
        val admitted = generation.get()
        withTimeoutOrNull(left) {
            commands.withLock {
                val owner = synchronized(lifecycleLock) {
                    session.takeIf { retiring && foreground && generation.get() == admitted }
                } ?: return@withLock
                if (budget.remainingOrZero() > 0) {
                    val value = owner.deliverClosing(budget, configuration.electrumEndpoint, now())
                    if (session === owner && generation.get() == admitted) projectAfterSuccess(owner, value, admitted)
                }
            }
        }
    }

    /** Stop admitting workers, await native calls and borrowers, but retain the owner for handoff. */
    suspend fun drain() = withContext(dispatcher) {
        stopExecution()
        val retiring = synchronized(lifecycleLock) { generations.toList() }
        retiring.joinAll()
        commands.withLock { renderCached() }
    }

    /** Immediate revocation; native callers already admitted are drained separately. */
    fun stopExecution() = synchronized(lifecycleLock) {
        foreground = false
        visibleExecutionGeneration++
        invitationChecks.pause()
        relayWakeOwner?.close(); relayWakeOwner = null
        session?.revokeVisibleExecution()
        session?.revokeExecution()
        invitationReview?.revokeExecution()
        decisions?.revokeExecution()
        synchronized(viewLock) { walletDemandPending.set(false); walletFreshness = walletFreshness?.stale() }
        generation.incrementAndGet()
        advanceReviewNavigation()
        generations.forEach { it.cancel() }
        worker = null
        mutableRuntimeState.value = RoundtableRuntimeState.STOPPED
        mutablePauseReason.value = null
        renderCached()
    }

    private inline fun requireUnload(ready: Boolean, message: () -> String) {
        if (!ready) throw RoundtableUnloadUnavailable(message())
    }

    /** Close command admission under the same lock as approval and device dispatch.
     * Inspect durable outcomes here rather than trusting the last rendered proposal list. */
    suspend fun beginLocalUnload(commit: suspend () -> Unit) = withContext(dispatcher) {
        commands.withLock {
            checkUnloadReady()
            // Revoke only after the local work check. The workspace has already stopped
            // lending this owner. Drain any worker admitted before revocation, then recheck.
            stopExecution()
        }
        drain()
        commands.withLock {
            checkUnloadReady()
            commit()
            retireExecution()
        }
    }

    private suspend fun checkUnloadReady() {
        val native = requireSession()
        val snapshot = native.commandSnapshot()
        requireUnload(!retiring && !requiresReopen && snapshot.phase == RoundtableSessionPhase.FORMED &&
            !snapshot.storagePending && turnsStoring.get() == 0) { "This table is still saving its work." }
        // Routine relay republication can remain scheduled throughout the life of an
        // idle wallet. Its journal survives unload; active signing and broadcast cannot leave.
        requireUnload(!snapshot.work.broadcast && !snapshot.work.signingContinuationReady) {
            "This table is finishing a payment."
        }

        val intents = commandIntentStore?.readRetained(tableId).orEmpty() + preparationIntentStore?.readRetained(tableId).orEmpty()
        for (intent in intents) {
            requireUnload(native.commandOutcome(intent.executionId).status != RoundtableSessionCommandStatus.NEEDS_RECONCILE) {
                "This table is checking a saved payment result."
            }
        }
    }

    /** A removed owner cannot be adopted again by a late projection/lifecycle callback. */
    fun retireExecution() = synchronized(lifecycleLock) {
        retiring = true
        stopExecution()
    }

    suspend fun closeEngine() {
        drain()
        withContext(dispatcher) { commands.withLock { closeSession() }; runCatching { factory.flushDeveloperLog() } }
    }

    internal fun retainedWalletId(): String? {
        if (!retainWalletsInBackground || session == null || requiresReopen ||
            mutableCoreSnapshots.value?.phase != RoundtableSessionPhase.FORMED ||
            mutableRuntimeState.value == RoundtableRuntimeState.PAUSED) return null
        return (mutableSnapshots.value as? RoundtableSnapshot.Wallet)?.identity?.walletId
    }

    override suspend fun resume() = resume(expectedWalletId = null)

    internal suspend fun resume(expectedWalletId: String?, waitForWalletStorage: Boolean = false) {
        if (!ownsInvitations && requiresReopen) {
            drain()
            withContext(dispatcher) { commands.withLock { closeSession() } }
        }
        val admission = generation.get()
        command(allowUnavailable = true) {
            try {
                var decisionFailure: Exception? = null
                try {
                    loadDecisions()
                    decisionStoreUnavailable = false
                    invitationReview?.takeIf { foreground }?.let { review -> decisions?.let {
                        invitationState = it.reconcile(review, now())
                        invitationDecisionUncertain = false
                        if (invitationState?.facts?.status == RoundtableInvitationReviewStatus.CANCELED) retainReviewCancellation()
                    } }
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (failure: Exception) {
                    decisionFailure = failure
                    decisionStoreUnavailable = true
                    pauseNoticeWork()
                }
                val existing = session
                val acceptedPending = if (existing == null && foreground && decisionFailure == null) decisions?.pendingAcceptance() else null
                if (existing != null) {
                    val observed = existing.commandSnapshot()
                    check(expectedWalletId == null || observed.walletId == expectedWalletId) { "Saved wallet identity changed" }
                    // A suspended worker can leave a save awaiting its completion poll. The
                    // native signer read waits for that save, and the worker is still fenced.
                    val native = if (expectedWalletId != null && observed.storagePending) {
                        val settled = existing.refreshExecution(now(), openingBudgetMillis.toULong())
                        if (settled.storagePending) throw BrowserException.Execution(
                            BrowserExecutionStatus.DEFERRED, "The wallet is finishing a pending save")
                        settled
                    } else observed
                    if (native.phase.name != "CANCELED") renderProjection(native)
                    storageBlocked = false
                    project(existing, native)
                } else if (acceptedPending != null) {
                    invitationNavigationGeneration.incrementAndGet()
                    installNewSession(requireNotNull(decisions).completeAcceptance(requireNotNull(acceptedPending).decisionId, now()))
                    closeInvitationHandle()
                    renderCached()
                } else openRetainedSession(waitForWalletStorage)
                // A separate invitation store cannot take a certified wallet away. Before
                // certification, unresolved local choices remain a fail-closed storage state.
                if (decisionFailure != null && mutableCoreSnapshots.value?.certified != true) throw decisionFailure
                renderCached()
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) {
                // A native read may report revocation after the tab was hidden.
                synchronized(lifecycleLock) {
                    if (generation.get() == admission) {
                        if (expectedWalletId != null && expectedWalletId == retainedWalletId() && isTemporaryRoundtableReadFailure(failure)) throw failure
                        publishUnavailable(failure)
                    }
                }
            }
        }
        synchronized(lifecycleLock) {
            if (generation.get() == admission && foreground && !storageBlocked && !replacingSession && worker?.isActive != true) {
                val opening = mutableSnapshots.value as? RoundtableSnapshot.Opening
                if (opening == null || localStoragePending() || (!opening.waiting && opening.pendingWork.requiresExecution))
                    startGenerationLocked(reopen = opening == null)
            }
        }
    }

    override fun onForeground() = synchronized(lifecycleLock) {
        if (retiring) return@synchronized
        if (!foreground) logHost("app.foreground", "Table work resumed")
        foreground = true
        startVisibleInvitationCheckLocked()
        if (ownsInvitations && relayWakeOwner == null && factory is NativeV3RoundtableSessionFactory)
            relayWakeOwner = RoundtableRelayWakeOwner(scope, ::relayHint)
        val opening = mutableSnapshots.value as? RoundtableSnapshot.Opening
        if (mutableSnapshots.value !is RoundtableSnapshot.Unavailable && !replacingSession && worker?.isActive != true &&
            (opening == null || localStoragePending() || (!opening.waiting && opening.pendingWork.requiresExecution)))
            startGenerationLocked(reopen = opening == null)
    }

    override fun onNetworkChanged() {
        browserNetworkChanged()
        networkHint()
    }
    override fun holdUserCommand(): AutoCloseable = synchronized(lifecycleLock) {
        if (!foreground) return@synchronized AutoCloseable {}
        val admitted = generation.get()
        if (commandLeaseGeneration != admitted) { commandLeaseGeneration = admitted; commandLeases = 0 }
        commandLeases++
        val released = java.util.concurrent.atomic.AtomicBoolean()
        AutoCloseable {
            if (released.compareAndSet(false, true)) synchronized(lifecycleLock) {
                if (commandLeaseGeneration == admitted) {
                    commandLeases--
                    if (generation.get() == admitted && commandLeases == 0 && uiVisible == false && !mutableSnapshots.value.pendingWork.requiresExecution) stopExecution()
                }
            }
        }
    }
    internal fun applyScopeEligibility(eligible: Boolean) = synchronized(lifecycleLock) {
        if (retiring) return@synchronized
        val authorized = eligible || (commandLeaseGeneration == generation.get() && commandLeases > 0)
        if (authorized && !foreground) onForeground()
        else if (!authorized && foreground) stopExecution()
        Unit
    }
    internal fun networkHint() {
        networkHintGeneration.update { it + 1 }
        synchronized(viewLock) { walletFreshness = walletFreshness?.stale(); renderCached() }
        if (foreground) wakeWorkers(WakeReason.PROTOCOL, WakeReason.EVIDENCE, WakeReason.WALLET)
    }
    internal fun relayHint() {
        if (foreground && mayDriveNetwork()) {
            relayWake.trySend(Unit)
            if (ownsInvitations) invitationWake.trySend(Unit)
        }
    }
    override fun onUiVisibilityChanged(visible: Boolean) = synchronized(lifecycleLock) {
        if (uiVisible != visible) {
            uiVisible = visible
            visibleExecutionGeneration++
            adoptVisibleExecutionLocked()
            if (visible) startVisibleInvitationCheckLocked() else invitationChecks.pause()
            deviceUiGeneration.incrementAndGet()
            adoptInvitationExecutionLocked()
            if (visible) walletVisibilityGeneration.incrementAndGet()
            wakeWorkers()
        }
    }

    /** Called only under lifecycleLock, so a queued callback cannot regrant after UI hide. */
    private fun adoptVisibleExecutionLocked() {
        if (foreground && !retiring && !replacingSession && !requiresReopen && uiVisible != false)
            session?.activateVisibleExecution(visibleExecutionGeneration)
        else session?.revokeVisibleExecution()
    }

    private fun startVisibleInvitationCheckLocked() {
        if (ownsInvitations && foreground && uiVisible != false && !invitationSaving && !invitationDecisionUncertain)
            invitationReview?.let { invitationChecks.activate(it) }
    }

    private fun localStoragePending(): Boolean = session != null && mutableCoreSnapshots.value?.storagePending == true

    private fun RoundtableSessionSnapshot.openingWalletStorage(): Boolean = storagePending &&
        (receiveAddress == null || !postQuantumKind() && (externalDescriptorChecksum == null || internalDescriptorChecksum == null))

    /** A Post-quantum (P2MR) table has no output descriptors, so no descriptor checksums. */
    private fun RoundtableSessionSnapshot.postQuantumKind(): Boolean = walletKind == RoundtableSessionWalletKind.POST_QUANTUM

    private fun initialWalletStoragePending(): Boolean = mutableCoreSnapshots.value?.openingWalletStorage() == true

    private fun mayDriveNetwork(): Boolean = uiVisible != false || mutableSnapshots.value.pendingWork.requiresExecution

    private fun startGenerationLocked(reopen: Boolean = true) {
        if (retiring) return
        // The workspace already read and authenticated this live browser session before
        // starting its workers. A second resume can race the first proposal read.
        val needsResume = reopen && retainedWalletId() == null
        val current = generation.incrementAndGet()
        // Standalone drivers share only this generation's admission. A revoked
        // native call may still be draining when a replacement owner starts.
        val relayAdmission = Mutex()
        visibleExecutionGeneration++
        generations.removeAll { it.isCompleted }
        val retiring = if (requiresReopen) generations.toList() else emptyList()
        mutableRuntimeState.value = RoundtableRuntimeState.RUNNING
        mutablePauseReason.value = null
        renderCached()
        worker = scope.launch(dispatcher) {
            try {
                retiring.joinAll()
                if (requiresReopen) commands.withLock {
                    if (generation.get() == current && requiresReopen) closeSession()
                }
                if (needsResume) resume()
                if (mutableSnapshots.value is RoundtableSnapshot.Unavailable) return@launch
                // A pending member grants no work. Its separate invitation owner
                // may still owe delivery within the original native window.
                if (session == null && mutableSnapshots.value is RoundtableSnapshot.Opening &&
                    (!ownsInvitations || decisions == null)) return@launch
                val deliveryResume = java.util.concurrent.atomic.AtomicBoolean(false)
                commands.withLock {
                    synchronized(lifecycleLock) {
                        if (!foreground || generation.get() != current) throw CancellationException("Table owner retired")
                        session?.activateExecution(current)
                        adoptVisibleExecutionLocked()
                        adoptInvitationExecutionLocked()
                    }
                    if (uiVisible != false) {
                        session?.let { owner ->
                            if (localStoragePending()) deliveryResume.set(true)
                            else {
                                // The display may defer a read while the restored wallet settles.
                                // Its worker retries that read without replaying the delivery command.
                                queueWorkerProjection(owner, owner.resumeDelivery(now()), current, refresh = true)
                            }
                        }
                    }
                    decisions?.let { owner ->
                        try { updateNotices(owner.resumeNotifications(now())) }
                        catch (_: Exception) { decisionStoreUnavailable = true; pauseNoticeWork() }
                        renderCached()
                    }
                }
                coroutineScope {
                    launch { executionTurns(current, "relay") { relayLoop(current, deliveryResume, relayAdmission) } }
                    launch { executionTurns(current, "signing") { signingLoop(current, relayAdmission) } }
                    launch { executionTurns(current, "public-inbox") { publicInboxLoop(current, relayAdmission) } }
                    launch { executionTurns(current, "chain") { resetRetry -> chainLoop(current, resetRetry) } }
                    launch { executionTurns(current, "wallet") { walletLoop(current) } }
                    launch { executionTurns(current, "projection") { proposalBackfillLoop(current) } }
                    if (ownsInvitations) launch { executionTurns(current, "invitation") { invitationLoop(current) } }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                // An obsolete worker cannot pause a replacement owner or relabel its projection.
                synchronized(lifecycleLock) {
                    if (generation.get() == current) {
                        recordWorkerFailure("runtime", failure)
                        requiresReopen = true
                        visibleExecutionGeneration++
                        session?.revokeVisibleExecution()
                        mutableRuntimeState.value = RoundtableRuntimeState.PAUSED
                        mutablePauseReason.value = RoundtableRuntimePauseReason.FOREGROUND_DRIVE
                        renderCached()
                    }
                }
                commands.withLock {
                    if (generation.get() == current) {
                        if (initialWalletStoragePending()) {
                            // A failed initial store opening needs an explicit user reopen.
                            // Native retains any outstanding cleanup ownership after close.
                            closeSession()
                            publishUnavailable(failure)
                        } else synchronized(viewLock) {
                            reviews.values.forEach { it.close() }
                            reviews.clear()
                            renderCached()
                        }
                    }
                }
            }
        }.also { generations.add(it) }
    }

    /** Only passive reads can be retried here. An uncertain store must be reconciled by its owner. */
    private suspend fun executionTurns(current: Long, source: String, turn: suspend (onProgress: () -> Unit) -> Unit) {
        var retryDelay = retryFloorMillis
        while (currentCoroutineContext().isActive && generation.get() == current) {
            try { turn { retryDelay = retryFloorMillis }; return }
            catch (failure: Exception) {
                val status = roundtableExecutionStatus(failure) // Cancellation stays control flow.
                if (status == null || (status == RoundtableExecutionStatus.NEEDS_RECONCILE && source in setOf("chain", "wallet")) ||
                    (initialWalletStoragePending() && status in setOf(RoundtableExecutionStatus.DEADLINE, RoundtableExecutionStatus.NEEDS_RECONCILE))) {
                    recordWorkerFailure(source, failure)
                    throw failure
                }
                if (!currentCoroutineContext().isActive || synchronized(lifecycleLock) {
                    !foreground || retiring || generation.get() != current
                }) return
                // UI hide can cancel a visible native turn while this same owner retains
                // background work. Re-enter the loop with current eligibility; ending this
                // child would leave an apparently active worker with no relay consumer.
                if (source == "chain" && status in setOf(RoundtableExecutionStatus.DEADLINE, RoundtableExecutionStatus.DEFERRED)) {
                    awaitChainRetry(retryDelay)
                    retryDelay = (retryDelay * 2).coerceAtMost(walletRetryMaxMillis)
                } else delay(retryFloorMillis)
            }
        }
    }

    private fun recordWorkerFailure(source: String, failure: Exception) {
        // Fixed call-site labels and source locations only; no exception message,
        // class name, cause or native detail can enter the diagnostic.
        val code = roundtableWorkerFailureCode(failure)
        logHost("worker.failed", "$source loop stopped ($code)")
        if (System.getenv("MDK_TALLY_TRACE") != null) {
            val sites = failure.stackTrace.filter { it.fileName in setOf(
                "V3RoundtableRepository.kt", "V3RoundtableSession.kt", "RoundtableRetainedJob.kt",
            ) }.take(6).joinToString(",") { "${it.fileName}:${it.lineNumber}" }
            System.err.println("roundtable_worker_refusal source=$source code=$code sites=$sites")
        }
    }

    /** Advances native bounded local metadata work independently of relay traffic. Unknown
     * input evidence backs off; only Rust decides when a row is eligible or closed. */
    private suspend fun proposalBackfillLoop(current: Long) {
        var idleDelay = 1_000L
        while (currentCoroutineContext().isActive && generation.get() == current) {
            val native = session
            val (before, projectionPending, beforeRevision) = synchronized(viewLock) {
                Triple(proposalOverview, proposalProjectionPending || proposalRereadGeneration != null, proposalObservedRevision)
            }
            if (native == null || uiVisible == false || (before?.backfillPending != true && !projectionPending)) {
                proposalBackfillWake.receive()
                idleDelay = 1_000L
                continue
            }
            while (proposalBackfillWake.tryReceive().isSuccess) { /* coalesced local invalidations */ }
            suspend fun readCurrentScreen() {
                if (generation.get() == current && session === native && uiVisible != false) {
                    val cached = mutableCoreSnapshots.value
                    try { project(native, if (native.supportsProjectionBundle && cached != null) cached else null, current, localBackfill = true) }
                    catch (failure: Exception) {
                        if (roundtableExecutionStatus(failure) != RoundtableExecutionStatus.DEFERRED) throw failure
                    }
                }
            }
            // A bundled screen checks the native revision and storage owner in one
            // observation. A wallet scan can keep the command lock for its whole
            // network round-trip. The review can show accepted evidence during it.
            if (native.supportsProjectionBundle) readCurrentScreen()
            else commands.withLock { readCurrentScreen() }
            if (generation.get() != current) return
            val afterRevision = synchronized(viewLock) { proposalObservedRevision }
            val progressed = (afterRevision ?: 0uL) > (beforeRevision ?: 0uL)
            idleDelay = if (progressed) 1_000L else (idleDelay * 2).coerceAtMost(30_000L)
            // A changed native projection can retry missing evidence sooner. This channel never
            // wakes relay, Bitcoin, publication or wallet-poll work.
            withTimeoutOrNull(idleDelay) { proposalBackfillWake.receive() }
        }
    }

    /** Local readiness never shortens a remote retry or authorizes a new signing act.
     * Native rechecks the original act, owner, chain views and deadline at invocation. */
    private fun signingReady(value: RoundtableSessionSnapshot?) = value != null &&
        !value.storagePending && value.work.signingContinuationReady &&
        value.execution.relayActive && mayDriveNetwork()

    /** Give the original ready act the next table turn. This hint grants no
     * authority; the signing worker refreshes expiry and native rechecks it.
     * Expired service leases still take their ordinary local expiry turn. */
    private fun handOffReadySigning(value: RoundtableSessionSnapshot?): Boolean {
        if (!signingReady(value)) return false
        val execution = checkNotNull(value).execution
        if (execution.serviceEligible && execution.serviceDeadlineUnix?.let { it <= now() } == true) return false
        signingWake.trySend(Unit)
        return true
    }

    private suspend fun signingLoop(current: Long, relayAdmission: Mutex) {
        while (currentCoroutineContext().isActive && generation.get() == current) {
            val native = session
            if (native == null || !signingReady(mutableCoreSnapshots.value)) {
                signingWake.receive()
                continue
            }
            signingWake.tryReceive()
            val refreshed = stored(native, native.refreshExecution(now()), current)
            if (generation.get() != current || session !== native) return
            queueWorkerProjection(native, refreshed, current)
            if (!signingReady(refreshed)) continue
            if (refreshed.execution.serviceEligible &&
                refreshed.execution.serviceDeadlineUnix?.let { it <= now() } == true) {
                delay(25)
                continue
            }
            val result = scheduledRelay("signing", relayAdmission) { context ->
                // Admission may have waited behind another table or a relay turn.
                if (generation.get() != current || session !== native)
                    throw CancellationException("Signing owner retired")
                if (!signingReady(mutableCoreSnapshots.value)) null
                else native.withOperation(context).continueSigning(now())
            }
            if (generation.get() != current || session !== native) return
            if (result != null) queueWorkerProjection(native, stored(native, result, current), current)
            // An unchanged ready hint can represent a busy storage pool. Yield
            // before another bounded attempt, without waking general relay work.
            delay(25)
        }
    }

    private fun publicInboxReady(value: RoundtableSessionSnapshot?) = value != null &&
        !value.storagePending && value.work.publicInboxContinuationReady &&
        !value.work.signingContinuationReady && value.execution.relayActive && mayDriveNetwork()

    /** Public CPU work uses fair local turns, independent of socket retry pacing.
     * It never parks relay/chain workers or replaces a ready signing act. */
    private suspend fun publicInboxLoop(current: Long, relayAdmission: Mutex) {
        while (currentCoroutineContext().isActive && generation.get() == current) {
            val native = session
            if (native == null || !publicInboxReady(mutableCoreSnapshots.value)) {
                publicInboxWake.receive()
                continue
            }
            publicInboxWake.tryReceive()
            val refreshed = stored(native, native.refreshExecution(now()), current)
            if (generation.get() != current || session !== native) return
            queueWorkerProjection(native, refreshed, current)
            if (!publicInboxReady(refreshed)) continue
            if (refreshed.execution.serviceEligible &&
                refreshed.execution.serviceDeadlineUnix?.let { it <= now() } == true) {
                delay(25)
                continue
            }
            val result = scheduledRelay("public-inbox", relayAdmission) { context ->
                if (generation.get() != current || session !== native)
                    throw CancellationException("Public verification owner retired")
                if (!publicInboxReady(mutableCoreSnapshots.value)) null
                else native.withOperation(context).continuePublicInbox(now())
            }
            if (generation.get() != current || session !== native) return
            if (result != null) {
                val shown = stored(native, result, current)
                queueWorkerProjection(native, shown, current)
                if (evidenceMoved(refreshed, shown)) chainWake.trySend(Unit)
            }
            delay(25)
        }
    }

    private suspend fun relayLoop(current: Long, deliveryResume: java.util.concurrent.atomic.AtomicBoolean, relayAdmission: Mutex) {
        while (currentCoroutineContext().isActive && generation.get() == current) {
            val native = session
            if (native == null) { relayWake.receive(); continue }
            val known = mutableCoreSnapshots.value
            if (known?.phase == RoundtableSessionPhase.STOPPED && !known.execution.relayActive && !known.storagePending) {
                relayWake.receive()
                continue
            }
            // Even local maintenance can contend with the original signing act.
            // Its worker owns the fresh expiry check while this hint remains ready.
            if (handOffReadySigning(known)) { delay(25); continue }
            // A wake already queued before this drive is satisfied by this turn.
            // Commands arriving during the native call remain queued for the next turn.
            relayWake.tryReceive()
            // This expiry turn has no transport effects. It must precede even a refused relay's
            // command wait so an expired background lease cannot retain the Android service.
            val before = mutableCoreSnapshots.value
            val refreshed = stored(native, native.refreshExecution(now()), current)
            if (generation.get() != current) return
            queueWorkerProjection(native, refreshed, current)
            if (refreshed.storagePending) {
                awaitRelay(relayWait(refreshed), 0)
                continue
            }
            // The native refresh retains its original observation time. If it
            // waited across the delivery cutoff, refresh locally again before
            // activation/transport or parking a permanently refused courier.
            if (refreshed.execution.serviceEligible &&
                refreshed.execution.serviceDeadlineUnix?.let { it <= now() } == true) {
                awaitRelay(RelayWait.Deadline(retryFloorMillis), 0)
                continue
            }
            if (deliveryResume.get()) {
                // Resume the original app-open delivery request only after local
                // completion. This flag survives transient display contention.
                val resumed = native.resumeDelivery(now())
                deliveryResume.set(false)
                queueWorkerProjection(native, resumed, current)
                continue
            }
            if (!refreshed.execution.relayActive || !mayDriveNetwork()) {
                awaitRelay(relayWait(refreshed), 0)
                continue
            }
            if (handOffReadySigning(mutableCoreSnapshots.value)) { delay(25); continue }
            val started = System.nanoTime()
            val admitted = scheduledRelay(standaloneAdmission = relayAdmission) { context ->
                if (generation.get() != current || session !== native)
                    throw CancellationException("Relay owner retired")
                // Another accepted result can make signing ready while this
                // ordinary caller waits for its existing fair admission.
                if (handOffReadySigning(mutableCoreSnapshots.value)) null
                else {
                    val owner = native.withOperation(context)
                    if (refreshed.phase == RoundtableSessionPhase.FORMED && refreshed.execution.serviceEligible)
                        owner.deliverOwed(4_000u, null, now())
                    else owner.driveRelay(now())
                }
            }
            if (generation.get() != current || session !== native) return
            if (admitted == null) { delay(25); continue }
            var result = admitted
            if (before?.phase != RoundtableSessionPhase.FORMED && result.phase == RoundtableSessionPhase.FORMED && uiVisible != false) {
                result = native.resumeDelivery(now())
            }
            val cameBackSaving = result.storagePending
            result = stored(native, result, current)
            queueWorkerProjection(native, result, current)
            // New relay facts can require evidence. Identical turns must not trigger full rescans.
            if (evidenceMoved(before, result)) chainWake.trySend(Unit)
            if (before?.phase != result.phase) walletWake.trySend(Unit)
            val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0)
            mutableTelemetry.tryEmit(RoundtableSchedulerTelemetry(
                RoundtableSchedulerWakeCause.NATIVE_DEADLINE, 0u, elapsed.toULong(), 1u, 0u,
            ))
            // A turn that came back saving has already waited for its receipt in stored().
            if (!cameBackSaving) awaitRelay(relayWait(result), elapsed)
            else if (native.supportsProjectionBundle && !result.storagePending &&
                !result.work.signingContinuationReady && uiVisible != false && selectedForDisplay) {
                // In a browser every relay turn can start another store write. Give the
                // open review a chance to read the committed revision before the next
                // write. A busy display can cost at most one ordinary relay poll.
                val navigation = reviewNavigationGeneration.get()
                val review = (snapshots.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.summary ?: continue
                if (!review.needsReview || review.status.tally == null || review.status.signedByThisDevice) continue
                val selected = review.id
                val offersApproval = result.motions.any { it.txid == selected && it.canSign && it.tally?.canApprove == true }
                // The row can already offer approval while its exact review read is still busy.
                if (review.canApproveAndSign && !offersApproval) continue
                suspend fun awaitReceipt() = publishedReview.first {
                    it?.navigation == navigation && it.txid == selected && it.revision >= result.revision
                }
                withTimeoutOrNull(relayPollMillis) {
                    // A read started during the write can still return Deferred after
                    // its receipt. When the selected row is now actionable, give the
                    // same reader one retry inside this quiet interval.
                    if (offersApproval && withTimeoutOrNull(relayPollMillis / 2) { awaitReceipt() } == null) {
                        proposalBackfillWake.trySend(Unit)
                    }
                    awaitReceipt()
                }
            }
        }
    }

    /**
     * A worker turn's result once the table has stored what the turn gave it.
     *
     * A turn on a MuSig2 or FROST table hands what it received to the table's store and
     * returns; the store answers a moment later (in a browser always after the call has
     * returned, on a phone or a desktop often before). A formed table takes such a turn several
     * times a second for days, whether or not anything arrived. Shown as it stands, each turn
     * would say "saving" and withdraw every action on the screen, and a person would find
     * Approve or Review payment disabled more often than not. So the turn is shown when its own
     * save is done. A save that outlasts this wait is shown as the save it is.
     *
     * The wait is the one the loops already keep for a pending save: the same call, at the same
     * pace. Only what is shown in the meantime differs. A person's action that arrives during
     * the wait is held for it ([awaitTurn]) rather than sent to meet the save.
     */
    private suspend fun stored(native: V3RoundtableSession, result: RoundtableSessionSnapshot, current: Long): RoundtableSessionSnapshot {
        if (!result.storagePending) return result
        var latest = result
        turnsStoring.incrementAndGet()
        try {
            var polls = 0
            // A table no longer this worker's is not asked again; each loop then makes its own
            // checks of that, as it did.
            while (latest.storagePending && polls++ < STORED_POLLS) {
                delay(STORED_POLL_MILLIS)
                if (generation.get() != current || session !== native) break
                latest = native.refreshExecution(now())
            }
        } finally { turnsStoring.decrementAndGet() }
        return latest
    }

    /**
     * Whether a worker's result calls for a new reading of the payments' coins: the table's
     * phase moved, a payment appeared or went, or one changed in a way the chain bears on
     * ([evidenceFacts]).
     *
     * A MuSig2 or FROST payment's own signing status is left out of the comparison. It
     * carries a counter and moves with every reading the engine takes for itself, so compared
     * whole no two results are equal while such a payment is open, and the chain worker was
     * sent to read after every relay turn: eleven requests a time, on the one thread a
     * browser gives the payment's signing. With a server 48 ms away a co-signer's first signing
     * step came 20 seconds after its approval; at 80 ms, 54 seconds, by when the signing
     * session had lost its place and the payment could not complete. That status is not the
     * chain worker's to answer: the engine takes the reading it turns on inside a relay turn.
     * What an open payment does need from this worker, a check of its coins under thirty
     * seconds old, the worker keeps at its own pace ([openPaymentChainPollMillis]).
     */
    private fun evidenceMoved(before: RoundtableSessionSnapshot?, after: RoundtableSessionSnapshot): Boolean =
        before?.phase != after.phase || before.motions.map(::evidenceFacts) != after.motions.map(::evidenceFacts)

    private suspend fun awaitRelay(wait: RelayWait, elapsed: Long) {
        when (wait) {
            // A permanently refused courier has neither a usable socket nor
            // a timer. A command or lifecycle cancellation ends this wait.
            RelayWait.Command -> relayWake.receive()
            is RelayWait.Deadline -> withTimeoutOrNull(wait.delayMillis) { relayWake.receive() }
            // A healthy socket still needs a pacing floor. Without this, a fast native turn
            // immediately re-enters drive_once and can hit public-relay rate limits dozens of
            // times per second while a publication is pending.
            RelayWait.Poll -> delay((relayPollMillis - elapsed).coerceAtLeast(relayPollMillis))
        }
    }

    private sealed interface RelayWait {
        data object Poll : RelayWait
        data object Command : RelayWait
        data class Deadline(val delayMillis: Long) : RelayWait
    }

    private fun relayWait(snapshot: RoundtableSessionSnapshot): RelayWait {
        // Local receipt polling continues even after network authority stops.
        // This path never makes a relay request or extends a private deadline.
        // Match the retained-job cadence: staged nonce work must not spend its
        // original chain budget on host sleeps between ready local receipts.
        // Remote retries and healthy-socket pacing below remain independent.
        if (snapshot.storagePending) return RelayWait.Deadline(25L)
        // refreshExecution already applied expiry. Its retained deadline must not shorten a
        // visible client's real relay backoff forever after background delivery has expired.
        val episode = snapshot.execution.serviceDeadlineUnix?.takeIf { it > now() }
        if (!snapshot.execution.relayActive || !mayDriveNetwork()) {
            return episode?.let { RelayWait.Deadline(deadlineDelay(it)) } ?: RelayWait.Command
        }
        // A pending publication already has a native retry schedule. Socket arrivals wake this
        // loop through [relayWake], so there is no reason to poll drive_once while every relay is
        // waiting for its backoff. This is the same shape used by mature clients: stable
        // subscriptions stay live, while reconnect/backoff work is driven by a timer or socket
        // edge rather than a tight REQ/EVENT loop.
        if (snapshot.work.publication) {
            // Native exposes the publication retry on the work record even when no individual
            // relay currently owns a retry deadline. The durable outbox deadline is the source
            // of truth; falling back to a poll here can recreate a request storm.
            val retry = snapshot.relayRetryAt ?: snapshot.work.retryAt
            if (retry != null && retry > now()) {
                val deadline = listOfNotNull(retry, snapshot.execution.nextWakeUnix, episode).minOrNull()!!
                return RelayWait.Deadline(deadlineDelay(deadline))
            }
        }
        // Joined and reopened tables retain their own relays, independently of
        // the app's founder configuration. Native down/refused counts are disjoint.
        val unavailable = snapshot.relaysDown.toULong() + snapshot.relaysRefused.toULong()
        if (snapshot.relayCount == 0u || unavailable < snapshot.relayCount.toULong()) return RelayWait.Poll
        // Native scheduling includes maintenance credits and relay backoff.
        // Chain retries are independent and must never shorten this deadline.
        val deadline = listOfNotNull(snapshot.relayRetryAt, snapshot.execution.nextWakeUnix, episode).minOrNull() ?: return if (snapshot.relaysRefused >= snapshot.relayCount) {
            RelayWait.Command
        } else RelayWait.Deadline(retryFloorMillis)
        return RelayWait.Deadline(deadlineDelay(deadline))
    }

    private fun deadlineDelay(deadline: ULong): Long {
        val current = now()
        if (deadline <= current) return retryFloorMillis
        return (deadline - current).coerceAtMost((Long.MAX_VALUE / 1_000L).toULong()).toLong() * 1_000L
    }

    private fun waitingForProposalChain(): Boolean {
        val review = (snapshots.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.summary
        return uiVisible != false && selectedForDisplay && review?.needsReview == true &&
            review.status.tally != null && !review.status.signedByThisDevice && !review.canApproveAndSign
    }

    // A browser can return Deadline immediately when the shared socket is cooling down.
    // While someone is waiting to approve, check admission at the chain retry interval.
    // The transport still decides when another connection can actually be opened.
    private suspend fun awaitChainRetry(backoff: Long, nativeWait: Long = 0L) {
        val idle = maxOf(backoff, nativeWait).coerceAtMost(walletRetryMaxMillis)
        val selected = maxOf(minOf(backoff, openPaymentChainPollMillis, 3_000L), nativeWait).coerceAtMost(idle)
        val network = networkHintGeneration.value
        val began = System.nanoTime()
        fun remaining(wait: Long) = (wait - (System.nanoTime() - began) / 1_000_000L).coerceAtLeast(0L)
        withTimeoutOrNull(idle) {
            // View can arrive after the idle wait began. A reported network return
            // can wake the selected review sooner, subject to the native retry floor.
            snapshots.first { waitingForProposalChain() }
            withTimeoutOrNull(remaining(selected)) { networkHintGeneration.first { it != network } }
            if (nativeWait > 0L) delay(remaining(nativeWait))
        }
    }

    private suspend fun chainLoop(current: Long, onProgress: () -> Unit) {
        // The browser's engine runs synchronously on the same worker that sends the catalog.
        // Let the page receive the authenticated local wallet before starting a routine network poll.
        val wallet = mutableCoreSnapshots.value
        if (wallet?.phase == RoundtableSessionPhase.FORMED && !wallet.work.broadcast) beforeInitialChainPoll?.invoke()
        var backendRetry = retryFloorMillis
        while (currentCoroutineContext().isActive && generation.get() == current) {
            val native = session
            val endpoint = configuration.electrumEndpoint
            val known = mutableCoreSnapshots.value
            if (known?.phase == RoundtableSessionPhase.STOPPED && !known.execution.relayActive) {
                chainWake.receive()
                continue
            }
            if (handOffReadySigning(known)) { delay(25); continue }
            val refreshed = if (native != null) {
                val observed = stored(native, native.refreshExecution(now()), current)
                if (generation.get() != current) return
                // Current chain evidence can make the pending display ready.
                // Display contention must not prevent the read that supplies it.
                queueWorkerProjection(native, observed, current)
                observed
            } else null
            if (native == null || endpoint == null || refreshed?.phase != RoundtableSessionPhase.FORMED || !mayDriveNetwork()) {
                chainWake.receive()
                continue
            }
            if (refreshed.storagePending) {
                // Poll the same local owner at the existing completion cadence.
                // Its receipt can finish before a coherent display frame wakes us.
                // This does not admit Bitcoin work while native storage is pending.
                withTimeoutOrNull(25L) { chainWake.receive() }
                continue
            }
            if (handOffReadySigning(mutableCoreSnapshots.value)) { delay(25); continue }
            val read = scheduledBitcoin("chain") { context ->
                if (generation.get() != current || session !== native)
                    throw CancellationException("Chain owner retired")
                if (handOffReadySigning(mutableCoreSnapshots.value)) null
                else {
                    // This read covers evidence requested before it starts. A wake during
                    // the read stays queued for the next turn.
                    chainWake.tryReceive()
                    val session = native.withOperation(context)
                    if (waitingForProposalChain()) session.refreshReviewChain(endpoint, now())
                    else session.refreshChain(endpoint, now())
                }
            }
            if (generation.get() != current || session !== native) return
            if (read == null) { delay(25); continue }
            val result = stored(native, read, current)
            queueWorkerProjection(native, result, current, refresh = true)
            onProgress()
            if (refreshed.backendHealth == RoundtableSessionBackendHealth.UNAVAILABLE &&
                result.backendHealth == RoundtableSessionBackendHealth.READY && waitingForProposalChain()) {
                relayWake.trySend(Unit)
            }
            if (!read.storagePending && result.backendHealth == RoundtableSessionBackendHealth.UNAVAILABLE) {
                val nativeWait = result.work.retryAt?.let { (it.toLong() - clockSeconds()).coerceAtLeast(0) * 1_000L } ?: 0L
                awaitChainRetry(backendRetry, nativeWait)
                backendRetry = (backendRetry * 2).coerceAtMost(walletRetryMaxMillis)
                continue
            }
            backendRetry = retryFloorMillis
            val wait = when {
                // Storage can become pending during refreshChain, after the
                // admission check above. Poll its local completion even when
                // the relay worker is busy and cannot provide a wake-up. The
                // next iteration still refuses chain I/O while storage waits.
                // (Paced by the reading as it came back; what is shown is the stored one.)
                read.storagePending -> 25L
                result.work.broadcast -> retryFloorMillis
                result.motions.any { it.phase in OPEN_PAYMENT_PHASES } -> openPaymentChainPollMillis
                else -> chainPollMillis
            }.coerceAtMost(chainPollMillis)
            withTimeoutOrNull(wait) { chainWake.receive() }
        }
    }

    /** A cold browser wallet shares one worker with its first scan. Give an incoming
     * proposal a short turn for its local review and chain evidence before bulk I/O. */
    private suspend fun awaitInitialProposalReview(handoff: suspend () -> Unit) {
        handoff()
        val wallet = snapshots.value as? RoundtableSnapshot.Wallet ?: return
        // The return panel can finish before the user taps the restored card.
        val review = wallet.selectedMotion ?: run {
            fun waiting(view: RoundtableSnapshot.Wallet) = view.motions.any {
                it.needsReview && it.status.tally != null && !it.status.signedByThisDevice
            }
            if (!waiting(wallet)) return
            val next = withTimeoutOrNull(2_500L) {
                snapshots.first { it !is RoundtableSnapshot.Wallet || it.selectedMotion != null || !waiting(it) }
            }
            (next as? RoundtableSnapshot.Wallet)?.selectedMotion
        }
        // A review missing wallet inputs needs the scan itself. Only an acquired
        // review can benefit from giving the separate chain worker another turn.
        val motion = review?.summary ?: return
        if (review.review == null || !motion.needsReview || motion.status.tally == null ||
            motion.status.signedByThisDevice || motion.canApproveAndSign) return
        withTimeoutOrNull(openPaymentChainPollMillis) {
            snapshots.first { view ->
                val selected = (view as? RoundtableSnapshot.Wallet)?.selectedMotion?.summary
                selected?.id != motion.id || selected.canApproveAndSign || selected.status.signedByThisDevice
            }
        }
    }

    /** Visible-wallet polling has no service lease. Wakes never bypass its retry deadline. */
    private suspend fun walletLoop(current: Long) {
        var firstScan = true
        var owner: V3RoundtableSession? = null
        var visibility = walletVisibilityGeneration.get()
        var nextAttempt = 0L
        var retryDelay = currentWalletPollMillis()
        var failed = false
        while (currentCoroutineContext().isActive && generation.get() == current) {
            walletWake.tryReceive()
            val native = session
            val visibleGeneration = walletVisibilityGeneration.get()
            if (owner !== native || visibility != visibleGeneration) {
                owner = native
                visibility = visibleGeneration
                failed = false
                nextAttempt = 0L
                retryDelay = currentWalletPollMillis()
            }
            val requested = walletDemandPending.get()
            val endpoint = configuration.electrumEndpoint
            if (native == null || endpoint == null || uiVisible == false || (!selectedForDisplay && !requested) ||
                mutableCoreSnapshots.value?.phase != RoundtableSessionPhase.FORMED || mutableCoreSnapshots.value?.storagePending == true) {
                walletWake.receive()
                continue
            }
            if (firstScan) {
                firstScan = false
                if (beforeInitialWalletScan != null && selectedForDisplay && mutableCoreSnapshots.value?.work?.broadcast != true) {
                    awaitInitialProposalReview(beforeInitialWalletScan)
                    continue // Recheck owner, visibility and pending storage after the handoff.
                }
            }
            val remaining = nextAttempt - System.nanoTime() / 1_000_000L
            if (remaining > 0 && (!requested || failed)) {
                withTimeoutOrNull(remaining) { walletWake.receive() }
                continue
            }
            var succeeded = false
            var attempted = false
            // Serialize with preparation and explicit refresh, while relay/chain work and UI
            // rendering stay independent. Recheck ownership after waiting for a user command.
            try {
                val access = if (native.supportsProjectionBundle) WalletAccess.SCAN else WalletAccess.EXCLUSIVE
                commands.withLock(access) { scheduledBitcoin("wallet") { context ->
                    if (generation.get() != current || session !== native || uiVisible == false ||
                        (!selectedForDisplay && !walletDemandPending.get()) || mutableCoreSnapshots.value?.storagePending == true) return@scheduledBitcoin
                    attempted = true
                    try {
                        val previous = mutableCoreSnapshots.value
                        val refreshed = stored(native, trackedWalletRefresh { demanded ->
                            val session = native.withOperation(context)
                            if (nextAttempt == 0L || requested || demanded || failed) session.refreshWallet(endpoint) else session.pollWallet(endpoint)
                        }, current)
                        if (generation.get() != current || session !== native) return@scheduledBitcoin
                        synchronized(viewLock) {
                            walletRefreshFailedAtMs = null
                            walletRefreshUnavailable = false
                        }
                        projectAfterSuccess(native, refreshed, current)
                        if (previous == null || previous.work != refreshed.work || previous.motions != refreshed.motions ||
                            previous.confirmedBalanceSat != refreshed.confirmedBalanceSat || previous.pendingBalanceSat != refreshed.pendingBalanceSat ||
                            previous.transactions != refreshed.transactions) chainWake.trySend(Unit)
                        succeeded = true
                    } catch (failure: Exception) {
                        if (roundtableOperationFailure(failure) != RoundtableOperationFailure.Electrum) throw failure
                        if (generation.get() != current || session !== native) return@scheduledBitcoin
                        markWalletRefreshFailure()
                    }
                } }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                val status = roundtableExecutionStatus(failure)
                if (status == null || status == RoundtableExecutionStatus.NEEDS_RECONCILE) throw failure
                // A scheduler refusal can precede entry to the callback. It too must observe the retry deadline.
                attempted = true
                if (generation.get() == current && session === native) markWalletRefreshFailure()
            }
            if (!attempted) continue
            if (succeeded) retryDelay = currentWalletPollMillis()
            nextAttempt = System.nanoTime() / 1_000_000L + retryDelay
            failed = !succeeded
            if (!succeeded) retryDelay = (retryDelay * 2).coerceAtMost(walletRetryMaxMillis)
        }
    }

    override fun onBackground() {
        logHost("app.background", "Table work suspended")
        val (ended, owners) = synchronized(lifecycleLock) {
            foreground = false
            visibleExecutionGeneration++
            invitationChecks.pause()
            relayWakeOwner?.close(); relayWakeOwner = null
            session?.revokeVisibleExecution()
            session?.revokeExecution()
            invitationReview?.revokeExecution()
            decisions?.revokeExecution()
            synchronized(viewLock) { walletDemandPending.set(false); walletFreshness = walletFreshness?.stale() }
            val ended = generation.incrementAndGet()
            generations.forEach { it.cancel() }
            worker = null
            mutableRuntimeState.value = RoundtableRuntimeState.STOPPED
            mutablePauseReason.value = null
            renderCached()
            ended to generations.toList()
        }
        scope.launch(dispatcher) {
            owners.joinAll()
            commands.withLock {
                if (generation.get() == ended) {
                    runCatching { invitationReview?.pauseObservation() }
                    closeSession()
                    val closing = decisions
                    decisions = null
                    closing?.let { owner -> try { owner.pauseNotifications() } finally { owner.close() } }
                }
            }
        }
    }

    override suspend fun createTable(draft: RoundtableTableDraft) = command {
        try {
            check(invitationReview == null && visibleCancellation == null) { "Close the invitation before creating a table" }
            (mutableSnapshots.value as? RoundtableSnapshot.Welcome)?.let {
                check(it.freshSetupReady) { "Set up a fresh table before creating it" }
            }
            val existing = session
            if (existing != null) {
                val native = requireSession()
                check(native.commandInvitationDiagnostics()?.canceled != true) { "Set up a fresh table before creating it" }
                project(native)
            } else {
                loadDecisions()
                check(decisions?.pendingAcceptance() == null) { "Finish opening the invitation you already accepted" }
                invitationNavigationGeneration.incrementAndGet()
                val created = try { factory.create(now(), proposedWalletRelays, draft) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (failure: Exception) {
                    // A constructor can commit context before failing to finish the member store.
                    recoverRetainedSession()
                    throw failure
                }
                try { installNewSession(created) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (failure: Exception) { publishUnavailable(failure); throw failure }
            }
        } finally {
            factory.clearSoftwareCustody()
        }
    }

    override suspend fun configureWalletRelays(relayUrls: List<String>) = command {
        val validated = RoundtableRuntimeConfiguration.validateWalletRelays(relayUrls)
        check(session == null && mutableSnapshots.value is RoundtableSnapshot.Welcome) {
            "Relays are fixed when the table is created"
        }
        check((mutableSnapshots.value as RoundtableSnapshot.Welcome).freshSetupReady) {
            "Set up a fresh table before changing relays"
        }
        // Reopen first: a backgrounded owner can be absent while its table is still retained.
        try { openRetainedSession() }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (failure: Exception) { publishUnavailable(failure); throw failure }
        check(session == null && mutableSnapshots.value is RoundtableSnapshot.Welcome) {
            "Relays are fixed when the table is created"
        }
        proposedWalletRelays = validated
        renderCached()
    }

    override suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int) = command(wake = emptySet()) {
        require(seatNumber > 1)
        val native = requireSession()
        check(native.commandInvitationDiagnostics()?.canceled != true)
        check((seatNumber - 1).toUInt() in native.commandSnapshot().formation.shareableSeats) { "This invitation is no longer available to share" }
        native.writeInvitation((seatNumber - 1).toUByte(), fileDescriptor)
    }

    override suspend fun exportWatchOnlyToFileDescriptor(fileDescriptor: Int) = command(effectful = false, wake = emptySet()) {
        requireSession().exportWatchOnly(fileDescriptor, now())
    }
    override suspend fun exportRecoveryToFileDescriptor(fileDescriptor: Int) = command(effectful = false, wake = emptySet()) {
        requireSession().exportRecovery(fileDescriptor, now())
    }

    override suspend fun verifyRecoveryFromFileDescriptor(fileDescriptor: Int) = command {
        val native = requireSession()
        val verified = native.verifyRecovery(fileDescriptor, now())
        if (verified.walletKind == RoundtableSessionWalletKind.FROST) {
            check(verified.formation.frost?.backupState?.name == "VERIFIED" && verified.formation.frost?.activated == true) {
                "The saved FROST recovery file was not verified"
            }
        }
        // The file has already been read and authenticated. FROST may also have
        // durably activated here, so a later display projection failure cannot
        // turn the verified external backup into an apparent write failure.
        try {
            projectAfterSuccess(native, verified)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            if (failure is RoundtableStorageUnavailable) publishUnavailable(failure)
            deferProjection(native, null)
        }
    }

    override suspend fun softwareCustodyWords(): List<String>? = command(effectful = false, wake = emptySet()) {
        try { requireSession().softwareCustodyWords() }
        catch (canceled: CancellationException) { throw canceled }
        catch (_: Exception) { null }
    }

    override suspend fun publicDescriptors(): RoundtableSessionPublicDescriptors? = command(effectful = false, wake = emptySet()) {
        try { requireSession().publicDescriptors() }
        catch (canceled: CancellationException) { throw canceled }
        catch (_: Exception) { null }
    }

    // This record belongs to the immutable catalog id, including while its member session
    // is stopped or reopening. Reading it never grants a wallet command or skips verification.
    override suspend fun recoveryKitRecord(): RecoveryKitRecord = withContext(dispatcher) {
        commands.withLock(WalletAccess.REVIEW) {
            recoveryKitStore?.readRetained(tableId) ?: RecoveryKitRecord.NONE
        }
    }

    override suspend fun markRecoveryKit(record: RecoveryKitRecord) = sessionQuery {
        recoveryKitStore?.writeRetained(tableId, record)
        Unit
    }

    override fun markShareSheetOpened(seatNumber: Int) {
        synchronized(viewLock) { sharesOpened.add(seatNumber); renderCached() }
    }

    override suspend fun admitInvitationFromFileDescriptor(fileDescriptor: Int): InvitationAdmission {
        // Capture before dispatcher or import-mutex waits so queued callbacks retain their origin.
        val admissionGeneration = invitationNavigationGeneration.get()
        return withContext(dispatcher) {
            try {
                // A slow document provider must not hold the lock needed for an existing review's
                // Accept, Reject or dismissal. Bound parsing to one attachment, then recheck its
                // admission against the current state after the immutable native review returns.
                invitationAdmissions.withLock {
                    val opened = factory.openInvitation(fileDescriptor)
                    var keep = false
                    try {
                        currentCoroutineContext().ensureActive()
                        commands.withLock admit@ {
                            checkAvailable()
                            if (admissionGeneration != invitationNavigationGeneration.get()) {
                                return@admit InvitationAdmission.Invalid("This invitation opening is no longer current")
                            }
                            val initial = opened.snapshot()
                            val current = invitationState
                            if (current != null && invitationReview?.attachmentDigest != opened.attachmentDigest) {
                                return@admit InvitationAdmission.Invalid("Finish or close the current invitation first")
                            }
                            if (current != null) return@admit InvitationAdmission.Valid
                            loadDecisions()
                            // An external import can arrive before the main Activity resumes.
                            // Backgrounding closes the in-memory owner, so admission must reopen
                            // saved membership before checking the table/seat or an accepted replay.
                            if (session == null) {
                                try { openRetainedSession() }
                                catch (cancelled: CancellationException) { throw cancelled }
                                catch (failure: Exception) { publishUnavailable(failure); throw failure }
                            }
                            var reconciled = if (foreground) decisions?.reconcile(opened, now()) ?: initial else initial
                            if (foreground && reconciled.facts.status == RoundtableInvitationReviewStatus.CANCELED && !reconciled.durable) {
                                reconciled = decisionOwner().persistObservation(opened, now())
                            }
                            if (reconciled.facts.status == RoundtableInvitationReviewStatus.CANCELED) {
                                // Reconciliation may just have saved this invitation seat's
                                // automatic receipt, even when the table was already known canceled.
                                decisions?.let { updateNotices(it.notifications()) }
                                wakeWorkers()
                            }
                            val retainedTerminal = synchronized(viewLock) {
                                // The native review validates this attachment's context. Only an existing
                                // native-verified proof can restore a terminal presentation; opening the
                                // file does not create another accept/reject decision or transfer ownership.
                                val retained = retainedCancellations[reconciled.facts.tableFingerprint]
                                if (retained?.canceled == true && !retained.certified &&
                                    retained.cancellationId != null && retained.rejectingSeat != null) {
                                    visibleCancellation = retained.contextFingerprint
                                    explicitCancellationContext = retained.contextFingerprint
                                    renderCached()
                                    true
                                } else false
                            }
                            if (retainedTerminal) return@admit InvitationAdmission.Valid
                            if (reconciled.facts.status != RoundtableInvitationReviewStatus.CANCELED &&
                                memberInvitation?.contextFingerprint == reconciled.facts.tableFingerprint &&
                                mutableCoreSnapshots.value?.mySlot?.toInt()?.plus(1) != reconciled.facts.seatNumber) {
                                return@admit InvitationAdmission.Invalid("This invitation belongs to another participant at your current table")
                            }
                            if (!foreground && memberInvitation?.contextFingerprint == reconciled.facts.tableFingerprint &&
                                memberInvitation?.localDecision == RoundtableInvitationLocalDecision.ACCEPTED &&
                                mutableCoreSnapshots.value?.mySlot?.toInt()?.plus(1) == reconciled.facts.seatNumber) {
                                // Existing authenticated membership already establishes this seat. An
                                // inert attachment replay can show that cached table without writing a decision.
                                synchronized(viewLock) { renderCached() }
                                return@admit InvitationAdmission.Valid
                            }
                            synchronized(lifecycleLock) { invitationReview = opened; adoptInvitationExecutionLocked() }
                            invitationChecks.attach(reconciled)
                            invitationSaving = false
                            synchronized(lifecycleLock) { startVisibleInvitationCheckLocked() }
                            keep = true
                            if (reconciled.facts.localDecision == RoundtableInvitationLocalDecision.ACCEPTED &&
                                memberInvitation?.contextFingerprint == reconciled.facts.tableFingerprint) {
                                closeInvitationHandle()
                            }
                            if (reconciled.facts.status == RoundtableInvitationReviewStatus.CANCELED) retainReviewCancellation()
                            synchronized(viewLock) { renderCached() }
                            wakeWorkers()
                            InvitationAdmission.Valid
                        }
                    } finally { if (!keep) opened.close() }
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) { invitationOpenFailure(failure) }
        }
    }

    override suspend fun acceptInvitation(reviewId: String) = acceptInvitation(reviewId, null)

    override suspend fun acceptInvitation(reviewId: String, initialMemberName: String?) = command {
        require(initialMemberNameProblem(initialMemberName) == null) { "The member name is not usable" }
        val review = requireReview(reviewId)
        if (session == null) openRetainedSession()
        // Review remains usable beside another wallet, but cannot authorize replacing it.
        val existing = memberInvitation
        check(session == null || existing?.contextFingerprint == invitationState?.facts?.tableFingerprint) {
            "Return to the existing table before accepting another invitation"
        }
        invitationNavigationGeneration.incrementAndGet()
        invitationSaving = true
        renderCached()
        try {
            val owner = decisionOwner()
            invitationState = owner.reconcile(review, now())
            if (invitationState?.facts?.status == RoundtableInvitationReviewStatus.CANCELED) {
                retainReviewCancellation()
                return@command
            }
            invitationState = owner.acceptNamed(review, initialMemberName, now())
            if (session == null) {
                val accepted = owner.completeAcceptance(requireNotNull(owner.pendingAcceptance()).decisionId, now())
                try { installNewSession(accepted) }
                catch (failure: Exception) { publishUnavailable(failure); throw failure }
            }
            closeInvitationHandle()
            freshSetup = false
            updateNotices(owner.notifications())
        } catch (cancelled: CancellationException) {
            invitationDecisionUncertain = true
            throw cancelled
        } catch (failure: Exception) {
            reconcileAfterDecisionFailure(review)
            throw failure
        } finally {
            invitationSaving = false
            renderCached()
            factory.clearSoftwareCustody()
        }
    }

    override suspend fun rejectInvitation(reviewId: String) = command {
        val review = requireReview(reviewId)
        invitationSaving = true
        renderCached()
        try {
            val owner = decisionOwner()
            invitationState = owner.reconcile(review, now())
            invitationState = owner.reject(review, now())
            retainReviewCancellation()
            updateNotices(owner.notifications())
        } catch (cancelled: CancellationException) {
            invitationDecisionUncertain = true
            throw cancelled
        } catch (failure: Exception) {
            reconcileAfterDecisionFailure(review)
            throw failure
        } finally { invitationSaving = false; renderCached() }
    }

    override suspend fun closeInvitation(reviewId: String) = command {
        check(invitationState?.facts?.reviewId == reviewId)
        check(!invitationSaving)
        invitationNavigationGeneration.incrementAndGet()
        closeInvitationHandle()
        renderCached()
    }

    override suspend fun dismissCancellation(contextFingerprint: String) = command {
        check(retainedCancellations.containsKey(contextFingerprint))
        check(!invitationSaving)
        invitationNavigationGeneration.incrementAndGet()
        dismissedCancellations.add(contextFingerprint)
        homeCancellationContext = contextFingerprint
        if (visibleCancellation == contextFingerprint) visibleCancellation = null
        if (explicitCancellationContext == contextFingerprint) explicitCancellationContext = null
        if (invitationState?.facts?.tableFingerprint == contextFingerprint) closeInvitationHandle()
        renderCached()
    }

    override suspend fun viewCancellation(contextFingerprint: String) = command {
        check(retainedCancellations.containsKey(contextFingerprint))
        check(invitationReview == null)
        invitationNavigationGeneration.incrementAndGet()
        visibleCancellation = contextFingerprint
        explicitCancellationContext = contextFingerprint
        renderCached()
    }

    override suspend fun startNewTable(contextFingerprint: String) = withContext(dispatcher) {
        commands.withLock {
            checkAvailable()
            check(!invitationSaving)
            check(when (val displayed = mutableSnapshots.value) {
                is RoundtableSnapshot.Canceled -> displayed.cancellation.contextFingerprint == contextFingerprint
                is RoundtableSnapshot.Welcome -> displayed.freshSetupReady || displayed.setupCancellationContext == contextFingerprint
                else -> false
            }) { "Choose this canceled table before starting again" }
            check(invitationState == null || (invitationState?.facts?.tableFingerprint == contextFingerprint &&
                invitationState?.facts?.status == RoundtableInvitationReviewStatus.CANCELED)) {
                "Close the current invitation before starting another table"
            }
            val canceled = checkNotNull(retainedCancellations[contextFingerprint])
            check(canceled.canceled && !canceled.certified)
            // Background teardown releases the native handle, not the saved wallet. Classify and
            // reopen that authority before deciding this is a memberless attempt.
            if (session == null) openRetainedSession()
            val current = session
            if (current == null && factory.hasFreshSetup()) {
                invitationNavigationGeneration.incrementAndGet()
                closeInvitationHandle()
                visibleCancellation = null
                explicitCancellationContext = null
                dismissedCancellations.add(contextFingerprint)
                freshSetup = true
                renderCached()
                return@withLock
            }
            val diagnostic = current?.commandInvitationDiagnostics()
            check(current == null || (diagnostic?.contextFingerprint == contextFingerprint &&
                diagnostic.canceled && !diagnostic.certified)) { "An existing table cannot be replaced" }
            val owner = decisionOwner()
            // Native verifies no certified/active wallet and commits retained notice authority first.
            val retirement = current?.let { owner.retire(it, now()) }
            if (retirement != null) check(retirement.notificationRetained && retirement.tableFingerprint == contextFingerprint)
            invitationNavigationGeneration.incrementAndGet()
            val owners = synchronized(lifecycleLock) {
                replacingSession = true
                visibleExecutionGeneration++
                session?.revokeVisibleExecution()
                generation.incrementAndGet()
                generations.forEach { it.cancel() }
                worker = null
                generations.toList()
            }
            try {
                owners.joinAll()
                closeSession()
                // The context names one retirement regardless of whether this device joined.
                // A cold retry after selector commit reuses this generation rather than creating
                // a second empty attempt. Native receipt validation above remains mandatory.
                val id = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(("roundtable/canceled-attempt-successor/v1/" + contextFingerprint).toByteArray(Charsets.UTF_8))
                    .joinToString("") { "%02x".format(it) }
                factory.stageNewAttempt(id)
                closeInvitationHandle()
                visibleCancellation = null
                explicitCancellationContext = null
                dismissedCancellations.add(contextFingerprint)
                freshSetup = true
                sharesOpened.clear()
                updateNotices(owner.notifications())
                renderCached()
            } finally {
                synchronized(lifecycleLock) {
                    replacingSession = false
                    if (foreground) startGenerationLocked()
                }
            }
        }
        wakeWorkers()
    }

    override fun invitationShareContext(): String? = memberInvitation?.contextFingerprint
    override suspend fun validateInvitationShareContext(contextToken: String?, seatNumber: Int) = command(wake = emptySet()) {
        val native = requireSession()
        val ownerGeneration = generation.get()
        val diagnostic = native.commandInvitationDiagnostics()
        requireCommandOwner(native, ownerGeneration)
        check(diagnostic == null || (!diagnostic.canceled && diagnostic.contextFingerprint == contextToken))
        val snapshot = native.commandSnapshot()
        requireCommandOwner(native, ownerGeneration)
        if (snapshot.storagePending) throw BrowserException.Execution(
            BrowserExecutionStatus.DEFERRED, "The invitation is waiting for current table state")
        check(snapshot.mySlot == 0u && snapshot.phase in setOf(
            RoundtableSessionPhase.CREATED, RoundtableSessionPhase.JOINING, RoundtableSessionPhase.APPROVING,
        )) { "This invitation is no longer available to share" }
        check(seatNumber >= 2 && (seatNumber - 1).toUInt() in snapshot.formation.shareableSeats) { "This invitation is no longer available to share" }
        // Sharing uses the original member's current facts. A later display
        // refresh is advisory and cannot grant or withdraw this validation.
        deferProjection(native, ownerGeneration)
    }

    override suspend fun approveFormation(candidateId: String) = command {
        val native = requireSession()
        val current = native.commandSnapshot().formation
        if (current.ownApprovalSaved && (current.candidateId == candidateId ||
                current.candidateId == null && current.stage in setOf(RoundtableSessionFormationStage.CERTIFIED_HANDOFF, RoundtableSessionFormationStage.READY))) return@command
        check(current.canApprove && current.candidateId == candidateId) { "The wallet setup changed; review it again" }
        projectAfterSuccess(native, native.approveFormation(candidateId, now()))
    }
    override suspend fun rejectFormation() = command {
        val native = requireSession()
        check(native.commandSnapshot().formation.canReject) { "This setup already has your final decision" }
        projectAfterSuccess(native, native.rejectFormation(now()))
    }
    override suspend fun retryFormation() = command {
        val native = requireSession()
        check(native.refreshExecution(now()).execution.retryAvailable) { "No table delivery needs a new retry" }
        projectAfterSuccess(native, native.retryFormation(now()))
    }

    override suspend fun retryCancellation(contextFingerprint: String) = command {
        val member = session
        if (member != null && memberInvitation?.contextFingerprint == contextFingerprint) {
            check(member.refreshExecution(now()).execution.retryAvailable)
            projectAfterSuccess(member, member.retryFormation(now()))
        } else {
            val owner = decisionOwner()
            updateNotices(owner.retryNotifications(contextFingerprint, now()))
            renderCached()
        }
    }

    override fun selectTab(tab: WalletTab) = synchronized(viewLock) {
        advanceReviewNavigation()
        selectTabKeepingReview(tab)
    }

    override fun selectTabKeepingReview(tab: WalletTab) = synchronized(viewLock) {
        selectedTab = if (tab == WalletTab.MOTIONS) WalletTab.WALLET else tab
        renderCached()
    }

    override suspend fun refreshWallet() = coalescedWalletRefresh()

    override suspend fun retryWalletUpdates() {
        try { coalescedWalletRefresh() }
        catch (failure: Exception) {
            if (roundtableOperationFailure(failure) != RoundtableOperationFailure.Electrum) throw failure
            // This wallet's persisted refresh, not a successful Retry click, clears the card.
            markWalletRefreshFailure(forceUnavailable = true)
        }
    }

    /** All observers join one refresh; canceling an observer does not enqueue another scan. */
    private suspend fun coalescedWalletRefresh() {
        val admittedGeneration = generation.get()
        val request = synchronized(refreshRequestLock) {
            refreshRequest?.takeIf { it.isActive && refreshRequestGeneration == admittedGeneration }
                ?: scope.async(dispatcher, start = CoroutineStart.LAZY) {
                    command(bitcoinKind = "refresh", wake = setOf(WakeReason.EVIDENCE)) { context ->
                        check(generation.get() == admittedGeneration) { "This table command is no longer current" }
                        refreshWalletFacts(context)
                    }
                }.also { created ->
                    refreshRequest = created
                    refreshRequestGeneration = admittedGeneration
                    created.invokeOnCompletion {
                        synchronized(refreshRequestLock) { if (refreshRequest === created) refreshRequest = null }
                    }
                    created.start()
                }
        }
        request.await()
    }

    private suspend fun refreshWalletFacts(context: RoundtableOperationContext?) {
        val native = requireSession()
        val refreshed = try {
            trackedWalletRefresh { native.withOperation(checkNotNull(context)).syncWallet(endpoint()) }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            markWalletRefreshFailure()
            throw failure
        }
        synchronized(viewLock) {
            walletRefreshFailedAtMs = null
            walletRefreshUnavailable = false
        }
        projectAfterSuccess(native, refreshed)
    }

    private inline fun <T> trackedWalletRefresh(action: (demanded: Boolean) -> T): T {
        val demanded = synchronized(viewLock) {
            walletRefreshGeneration.incrementAndGet()
            walletRefreshesInFlight += 1
            walletFreshness = walletFreshness?.stale()
            renderCached()
            // Read and cleared in one step: a demand that arrived while this scan waited for
            // the command lock or its lane decides this scan, and one that arrives during it
            // stays for the next.
            walletDemandPending.getAndSet(false)
        }
        try { return action(demanded) }
        finally { synchronized(viewLock) { walletRefreshesInFlight -= 1 } }
    }

    /** Keep the saved projection visible, but expose repeated scan failures after the grace period. */
    private fun markWalletRefreshFailure(forceUnavailable: Boolean = false) {
        synchronized(viewLock) {
            val nowMs = System.nanoTime() / 1_000_000L
            walletRefreshFailedAtMs = walletRefreshFailedAtMs ?: nowMs
            walletRefreshUnavailable = forceUnavailable ||
                nowMs - walletRefreshFailedAtMs!! >= connectivityGraceMillis
            renderCached()
        }
    }

    override val durablePreparationReceipts = true
    override suspend fun prepareWithIntent(operationId: String, request: RoundtablePreparationCommand): RoundtablePreparationReceipt = command(bitcoinKind = "prepare") {
        require(request.amountSats > 0 && request.feeRate > 0)
        val native = requireSession()
        val ownerGeneration = generation.get()
        val store = checkNotNull(preparationIntentStore) { "Payment preparation recovery is unavailable" }
        val walletId = checkNotNull((mutableSnapshots.value as? RoundtableSnapshot.Wallet)?.identity?.walletId)
        val digest = RoundtableOperationIntentStore.digest(walletId, request.recipient, request.amountSats.toString(), request.feeRate.toString(), request.parentTxid, configuration.electrumEndpoint)
        val intent = RoundtableOperationIntentStore.Intent(operationId, walletId, digest, digest)
        val command = request.parentTxid?.let { RoundtableSessionCommand.PrepareReplacement(it, request.recipient, request.amountSats.toULong(), request.feeRate.toULong(), endpoint()) }
            ?: RoundtableSessionCommand.PreparePayment(request.recipient, request.amountSats.toULong(), request.feeRate.toULong(), endpoint())
        var readyToPoll = false
        val result = try { native.executeCommand(operationId, command, null, now()) {
            check(store.readRetained(tableId).all { it.executionId == operationId }) { "A prior payment preparation must be checked first" }
            requireCommandOwner(native, ownerGeneration)
            // Correlation carries no txid or authority. The original dormant native
            // command already holds its deadline and owner before this disk wait.
            store.rememberRetained(tableId, intent)
            requireCommandOwner(native, ownerGeneration)
            readyToPoll = true
        } }
        catch (failure: Exception) {
            // A failed correlation/mismatched request never adopts an older result.
            if (!readyToPoll || failure is CancellationException) throw failure
            val recovered = native.commandOutcome(operationId)
            if (recovered.status != RoundtableSessionCommandStatus.COMPLETED) throw failure
            recovered
        }
        val receipt = adoptPreparation(native, operationId, result)
        receipt.copy(refreshPending = receipt.refreshPending || displayAfterReceipt(native))
    }
    private fun requireCommandOwner(native: V3RoundtableSession, ownerGeneration: Long) {
        if (retiring || session !== native || generation.get() != ownerGeneration)
            throw CancellationException("The original table command owner ended")
    }
    private suspend fun adoptPreparation(native: V3RoundtableSession, operationId: String, result: RoundtableSessionCommandOutcome): RoundtablePreparationReceipt {
        check(result.operationId == operationId)
        val status = commandStatus(result)
        val invocation = result.invocation
        if (status == RoundtableCommandStatus.COMPLETED) {
            val review = try { native.preparationReview(operationId) }
            catch (failure: Exception) {
                if (failure is CancellationException) throw failure
                // The protected command already proves completion. A later local read can
                // withhold review authority, but cannot turn that success into a failed send.
                null
            }
            if (review == null) return RoundtablePreparationReceipt(operationId, status, result.txid, true, invocation, reviewReady = false)
            try { check(review.payment.txid == result.txid) }
            catch (failure: Exception) { review.close(); throw failure }
            synchronized(viewLock) { preparedReview = review.payment.txid; retainReview(review) }
        }
        return RoundtablePreparationReceipt(operationId, status, result.txid, result.refreshPending, invocation,
            failure = if (status == RoundtableCommandStatus.NOT_INVOKED) native.commandFailure(operationId) else null)
    }
    /** Lookup is serialized behind any original invocation. Native retains the immutable ID;
     * only an explicit later user action may create a new operation after acknowledgment. */
    private fun commandStatus(result: RoundtableSessionCommandOutcome): RoundtableCommandStatus = when (result.status) {
        RoundtableSessionCommandStatus.APPROVAL_NOT_SAVED -> RoundtableCommandStatus.APPROVAL_NOT_SAVED
        RoundtableSessionCommandStatus.DECLINE_NOT_SAVED -> RoundtableCommandStatus.DECLINE_NOT_SAVED
        RoundtableSessionCommandStatus.COMPLETED -> RoundtableCommandStatus.COMPLETED
        RoundtableSessionCommandStatus.NOT_FOUND -> {
            check(result.invocation == RoundtableCommandInvocation.NOT_STARTED)
            RoundtableCommandStatus.NOT_INVOKED
        }
        RoundtableSessionCommandStatus.NEEDS_RECONCILE -> if (result.invocation == RoundtableCommandInvocation.NOT_STARTED)
            RoundtableCommandStatus.NOT_INVOKED else RoundtableCommandStatus.NEEDS_RECONCILE
    }
    override suspend fun recoveredPreparations(): List<RoundtablePreparationReceipt> = command(effectful = false, wake = emptySet()) {
        val native = requireSession()
        preparationIntentStore?.readRetained(tableId).orEmpty().map { adoptPreparation(native, it.executionId, native.commandOutcome(it.executionId)) }
    }
    override suspend fun preparationOutcome(operationId: String): RoundtablePreparationReceipt = command(effectful = false, wake = emptySet()) {
        val native = requireSession()
        adoptPreparation(native, operationId, native.commandOutcome(operationId))
    }
    override suspend fun acknowledgePreparations(ids: List<String>) {
        val original = ids.toList()
        command(effectful = false, wake = emptySet()) {
            val native = requireSession()
            val ownerGeneration = generation.get()
            for (id in original) {
                val receipt = adoptPreparation(native, id, native.commandOutcome(id))
                requireCommandOwner(native, ownerGeneration)
                if (receipt.status == RoundtableCommandStatus.NOT_INVOKED || receipt.status == RoundtableCommandStatus.COMPLETED && receipt.reviewReady)
                    preparationIntentStore?.forgetRetained(tableId, listOf(id))
            }
        }
    }

    override suspend fun preparePayment(recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = withElectrumOperation("user.prepare") { retryContext ->
        command(bitcoinKind = "prepare", parentOperation = retryContext) { context ->
        require(amountSats > 0 && feeRateSatPerVbyte > 0)
        val native = requireSession()
        val review = native.withOperation(checkNotNull(context)).preparePayment(recipient, amountSats.toULong(), feeRateSatPerVbyte.toULong(), endpoint(), now())
        synchronized(viewLock) {
            preparedReview = review.payment.txid
            retainReview(review)
        }
        projectAfterSuccess(native)
        review.payment.txid
        }
    }

    override suspend fun prepareRecoveryReplacement(parent: String, recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = withElectrumOperation("user.replacement") { retryContext ->
        command(bitcoinKind = "prepare", parentOperation = retryContext) { context ->
            require(amountSats > 0 && feeRateSatPerVbyte > 0)
            val native = requireSession()
            val review = native.withOperation(checkNotNull(context)).prepareRecoveryReplacement(parent, recipient, amountSats.toULong(), feeRateSatPerVbyte.toULong(), endpoint(), now())
            synchronized(viewLock) { preparedReview = review.payment.txid; retainReview(review) }
            projectAfterSuccess(native)
            review.payment.txid
        }
    }
    override suspend fun scanRecoveryWallet(stopGap: Int) = withElectrumOperation("user.recovery_scan") { retryContext ->
        require(stopGap in setOf(20, 1000, 10000))
        command(bitcoinKind = "recovery_scan", parentOperation = retryContext) { context ->
            val native = requireSession()
            val refreshed = trackedWalletRefresh { native.withOperation(checkNotNull(context)).scanRecoveryWallet(endpoint(), stopGap.toUInt()) }
            projectAfterSuccess(native, refreshed)
        }
    }

    override fun selectPreparedPayment(motionId: String) = synchronized(viewLock) {
        val wallet = mutableSnapshots.value as? RoundtableSnapshot.Wallet ?: error("The wallet is not ready")
        val core = checkNotNull(mutableCoreSnapshots.value)
        check(wallet.identity.walletId == core.walletId && core.phase == RoundtableSessionPhase.FORMED)
        val review = reviews[motionId] ?: error("The prepared payment review is not retained")
        val motion = review.detail?.motion ?: core.motions.singleOrNull { it.txid == motionId } ?: error("The prepared payment is no longer available")
        check(motion.details == RoundtableSessionPaymentDetails.AVAILABLE && motion.payment == review.payment) {
            "The prepared payment review is no longer current"
        }
        advanceReviewNavigation()
        selectedMotion = motionId
        selectedProposal = review.detail
        preparedReview = null
        selectedTab = WalletTab.WALLET
        renderCached()
    }

    override suspend fun openMotion(motionId: String) = withElectrumOperation("user.open") { context ->
        val navigation = advanceReviewNavigation()
        val ownerGeneration = generation.get()
        fun current() = generation.get() == ownerGeneration && reviewNavigationGeneration.get() == navigation
        command(wake = emptySet(), access = WalletAccess.REVIEW) {
            val native = requireSession().withOperation(context)
            coroutineScope {
                val openingOwner = currentCoroutineContext().job
                val navigationWatch = launch(start = CoroutineStart.UNDISPATCHED) {
                    reviewNavigationUpdates.first { it != navigation }
                    openingOwner.cancel(CancellationException("Review navigation changed"))
                }
                var unadopted: V3RoundtableReview? = null
                try {
                    if (!current()) throw CancellationException("Review owner changed")
                    val opened = native.openProposal(motionId, configuration.electrumEndpoint.orEmpty(), now())
                    unadopted = opened.review
                    currentCoroutineContext().ensureActive()
                    check(opened.txid == motionId &&
                        (opened.detail == null || opened.detail.motion.txid == motionId) &&
                        (opened.review == null || opened.review.payment.txid == motionId) &&
                        (!opened.settled || (opened.detail == null && opened.review == null))) { "Proposal opening identity mismatch" }
                    if (!current()) throw CancellationException("Review owner changed")
                    if (opened.needsWalletRefresh) requestWalletRefreshDemand()
                    synchronized(viewLock) {
                        if (!current()) throw CancellationException("Review navigation changed")
                        if (opened.settled) {
                            selectedMotion = null; selectedProposal = null
                            reviews.remove(motionId)?.close()
                        } else {
                            val review = opened.review
                            if (review != null) retainReview(review) else reviews.remove(motionId)?.close()
                            unadopted = null
                            selectedMotion = motionId
                            selectedReviewGeneration = navigation
                            selectedProposal = review?.detail ?: opened.detail
                            selectedTab = WalletTab.WALLET
                        }
                        renderCached()
                    }
                    val motion = opened.review?.detail?.motion
                    val tally = motion?.tally
                    if (motion?.needsReview == true && tally != null) {
                        // Input evidence may have expired while the payment was closed.
                        // The relay worker reuses a current Tally view when it has one.
                        relayWake.trySend(Unit)
                        if (!tally.canApprove) chainWake.trySend(Unit)
                    }
                    reachedPayment(requireSession(), motionId)
                    if (!opened.settled) projectAfterSuccess(requireSession())
                } finally {
                    navigationWatch.cancel()
                    unadopted?.close()
                }
            }
        }
    }

    /**
     * A saved preparation is kept for one thing: to bring the person back to the payment it
     * made, if the app stopped before they got there. [acknowledgePreparations] lets it go
     * when its own review can be restored from it at that moment. That can be missed (the
     * engine reports the restoring busy while an earlier read of it is still held), and once
     * the person has approved or declined the payment it can never be restored again. The
     * preparation then stayed for good, and every later one was refused as "a prior payment
     * preparation must be checked first".
     *
     * So it is also let go when the person has plainly got there: they opened the payment
     * itself, or their approval, decline or resumption of it completed.
     *
     * Only a preparation the engine records as completed with this very payment is let go.
     * One that may still be running, or made another payment, is left exactly as it was.
     */
    private suspend fun reachedPayment(native: V3RoundtableSession, motionId: String) {
        val store = preparationIntentStore ?: return
        for (intent in store.readRetained(tableId)) {
            val outcome = try { native.commandOutcome(intent.executionId) }
            catch (cancelled: CancellationException) { throw cancelled }
            // Unreadable now is not a reason to refuse the payment the person has just opened.
            catch (_: Exception) { continue }
            if (outcome.status == RoundtableSessionCommandStatus.COMPLETED && outcome.txid == motionId)
                store.forgetRetained(tableId, listOf(intent.executionId))
        }
    }

    private fun advanceReviewNavigation(): Long = reviewNavigationGeneration.incrementAndGet().also { current ->
        reviewNavigationUpdates.update { maxOf(it, current) }
    }

    override fun closeMotion() = synchronized(viewLock) {
        advanceReviewNavigation()
        selectedMotion = null
        selectedProposal = null
        trimReviews()
        renderCached()
    }

    override suspend fun approveAndSignMotion(motionId: String): RoundtableApprovalReceipt =
        approveAndSignMotion(motionId, null, synchronized(viewLock) { reviews[motionId]?.detail?.authorityFingerprint })

    override val durableCommandReceipts = true
    override suspend fun executeProposalCommand(operationId: String, request: RoundtableProposalCommand): RoundtableCommandReceipt =
        executeTrackedProposalCommand(operationId, request) {}

    override suspend fun executeTrackedProposalCommand(operationId: String, request: RoundtableProposalCommand, tracked: suspend () -> Unit): RoundtableCommandReceipt =
        command(bitcoinKind = "proposal_command") {
            val native = requireSession()
            val ownerGeneration = generation.get()
            val store = checkNotNull(commandIntentStore) { "Proposal operation recovery is unavailable" }
            val walletId = checkNotNull((mutableSnapshots.value as? RoundtableSnapshot.Wallet)?.identity?.walletId)
            val review = if (request.kind in setOf(RoundtableProposalCommandKind.APPROVE, RoundtableProposalCommandKind.DECLINE,
                    RoundtableProposalCommandKind.RESUME))
                requireReviewAuthority(request.motionId, request.authority) else null
            val nativeCommand = when (request.kind) {
                RoundtableProposalCommandKind.APPROVE -> RoundtableSessionCommand.Approve(endpoint(), request.acknowledgement)
                RoundtableProposalCommandKind.DECLINE -> RoundtableSessionCommand.Decline
                RoundtableProposalCommandKind.RESUME -> RoundtableSessionCommand.Resume(endpoint(), request.acknowledgement)
            }
            val intent = RoundtableOperationIntentStore.Intent(operationId, walletId, request.motionId,
                RoundtableOperationIntentStore.digest(walletId, request.motionId, request.kind.name, request.authority,
                    request.acknowledgement, configuration.electrumEndpoint), declining = request.kind == RoundtableProposalCommandKind.DECLINE,
                approving = request.kind == RoundtableProposalCommandKind.APPROVE)
            val result = native.executeCommand(operationId, nativeCommand, review, now()) {
                if (store.readRetained(tableId).any { it.paymentId == request.motionId && it.executionId != operationId })
                    throw BrowserException.Execution(BrowserExecutionStatus.NEEDS_RECONCILE, "A prior proposal operation must be reconciled")
                requireCommandOwner(native, ownerGeneration)
                store.rememberRetained(tableId, intent)
                requireCommandOwner(native, ownerGeneration)
                tracked()
            }
            check(result.operationId == operationId && (result.txid == null || result.txid == request.motionId))
            if (commandStatus(result) in setOf(RoundtableCommandStatus.NOT_INVOKED, RoundtableCommandStatus.DECLINE_NOT_SAVED, RoundtableCommandStatus.APPROVAL_NOT_SAVED))
                return@command proposalCommandReceipt(native, operationId, request.motionId, result).copy(declining = intent.declining, approving = intent.approving)
            if (result.status != RoundtableSessionCommandStatus.COMPLETED)
                throw BrowserException.Execution(BrowserExecutionStatus.NEEDS_RECONCILE, "The proposal operation requires reconciliation")
            check(result.txid == request.motionId)
            reachedPayment(native, request.motionId)
            val displayFailed = displayAfterReceipt(native)
            val approval = if (request.kind == RoundtableProposalCommandKind.APPROVE && result.signed != null)
                RoundtableApprovalReceipt(request.motionId, RoundtableApprovalProof.Member(result.signed ?: false, true), result.refreshPending || displayFailed) else null
            if (approval != null) lastCoreApproval = RoundtableSessionApprovalReceipt(request.motionId, result.signed ?: false, true, approval.refreshPending)
            synchronized(viewLock) { renderCached() }
            RoundtableCommandReceipt(operationId, request.motionId, RoundtableCommandStatus.COMPLETED, approval, result.refreshPending || displayFailed, result.invocation)
        }

    override suspend fun recoveredProposalCommands(): List<RoundtableCommandReceipt> = command(effectful = false, wake = emptySet()) {
        val native = requireSession()
        commandIntentStore?.readRetained(tableId).orEmpty().map { intent ->
            val result = native.commandOutcome(intent.executionId)
            check(result.operationId == intent.executionId && (result.txid == null || result.txid == intent.paymentId))
            proposalCommandReceipt(native, intent.executionId, intent.paymentId, result).copy(declining = intent.declining, approving = intent.approving)
        }.also { receipts ->
            synchronized(viewLock) {
                val uncertain = receipts.filter { it.status == RoundtableCommandStatus.NEEDS_RECONCILE }.mapTo(mutableSetOf()) { it.motionId }
                if (uncertain != unresolvedProposalCommands) {
                    unresolvedProposalCommands = uncertain
                    renderCached()
                }
            }
        }
    }
    override suspend fun acknowledgeProposalCommands(ids: List<String>) {
        val original = ids.toList()
        command(wake = emptySet()) {
            val native = requireSession()
            val ownerGeneration = generation.get()
            for (id in original) {
                val result = native.commandOutcome(id)
                check(result.operationId == id)
                requireCommandOwner(native, ownerGeneration)
                if (commandStatus(result) != RoundtableCommandStatus.NEEDS_RECONCILE) commandIntentStore?.forgetRetained(tableId, listOf(id))
            }
        }
    }
    override suspend fun proposalCommandOutcome(operationId: String, motionId: String): RoundtableCommandReceipt = command(effectful = false, wake = emptySet()) {
        val native = requireSession()
        val result = native.commandOutcome(operationId)
        check(result.operationId == operationId && (result.txid == null || result.txid == motionId))
        proposalCommandReceipt(native, operationId, motionId, result)
    }

    private suspend fun proposalCommandReceipt(native: V3RoundtableSession, operationId: String, motionId: String,
        result: RoundtableSessionCommandOutcome): RoundtableCommandReceipt {
        val status = commandStatus(result)
        val failure = if (status == RoundtableCommandStatus.NOT_INVOKED) try {
            native.commandFailure(operationId)
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            // The exact result already proves non-invocation. A diagnostic read
            // may be unavailable without erasing that result or replaying it.
            null
        } else null
        return RoundtableCommandReceipt(operationId, motionId, status,
            refreshPending = result.refreshPending, invocation = result.invocation, failure = failure)
    }

    override suspend fun approveAndSignMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String?): RoundtableApprovalReceipt = withElectrumOperation("user.approve") { retryContext ->
        command(bitcoinKind = "approve", parentOperation = retryContext) { context ->
            val review = requireReviewAuthority(motionId, authorityFingerprint)
            val native = requireSession()
            // The opaque review is necessary but never sufficient: native performs fresh preflight.
            val committed = native.withOperation(checkNotNull(context)).approveAndSign(review, endpoint(), now(), acknowledgement)
            check(committed.txid == motionId && committed.persisted)
            lastCoreApproval = committed
            val displayFailed = displayAfterReceipt(native)
            val receipt = RoundtableApprovalReceipt(motionId, RoundtableApprovalProof.Member(committed.signed, committed.persisted), committed.refreshPending || displayFailed)
            synchronized(viewLock) {
                refreshPending = receipt.refreshPending
                renderCached()
            }
            receipt
        }
    }

    private suspend fun <T> sessionQuery(effectful: Boolean = true, access: WalletAccess = WalletAccess.EXCLUSIVE,
        action: suspend (V3RoundtableSession) -> T): T {
        val ownerGeneration = generation.get()
        return command(effectful = effectful, wake = emptySet(), access = access) {
            if (generation.get() != ownerGeneration) throw CancellationException("Session query owner changed")
            val owner = requireSession()
            val result = action(owner)
            currentCoroutineContext().ensureActive()
            if (generation.get() != ownerGeneration || session !== owner) throw CancellationException("Session query owner changed")
            result
        }
    }

    override suspend fun proposalPage(cursor: String?): RoundtableProposalPage = sessionQuery { native ->
        native.commandProposalPage(cursor, 32u, now())?.let(::proposalPageToApp)
            ?: RoundtableProposalPage(native.commandSnapshot().motions.take(32).map(::summary), null, 0)
    }
    override suspend fun proposalWindow(anchor: String?, direction: RoundtablePageDirection): RoundtableProposalWindow = sessionQuery { native ->
        val value = native.commandProposalWindow(anchor, when (direction) { RoundtablePageDirection.AFTER -> RoundtableSessionPageDirection.AFTER; RoundtablePageDirection.BEFORE -> RoundtableSessionPageDirection.BEFORE }, 32u, now())
            ?: error("Anchored proposal reads are unavailable")
        synchronized(viewLock) {
            RoundtableProposalWindow(value.motions.map(::summary), value.rowCursors, value.firstCursor, value.lastCursor,
                value.hasPrevious, value.hasNext, value.revision.toLong()).validate()
        }
    }
    override suspend fun dismissedProposalWindow(anchor: String?, direction: RoundtablePageDirection): RoundtableProposalWindow = sessionQuery { native ->
        val value = native.commandDismissedProposalWindow(anchor, when (direction) { RoundtablePageDirection.AFTER -> RoundtableSessionPageDirection.AFTER; RoundtablePageDirection.BEFORE -> RoundtableSessionPageDirection.BEFORE }, 32u, now())
            ?: error("Hidden proposal reads are unavailable")
        synchronized(viewLock) {
            RoundtableProposalWindow(value.motions.map(::summary), value.rowCursors, value.firstCursor, value.lastCursor,
                value.hasPrevious, value.hasNext, value.revision.toLong()).validate()
        }
    }
    override suspend fun hideProposal(motionId: String) = command {
        val native = requireSession()
        projectAfterSuccess(native, native.hideProposal(motionId, now()))
    }
    override suspend fun restoreProposal(motionId: String) = command {
        val native = requireSession()
        projectAfterSuccess(native, native.restoreProposal(motionId, now()))
    }
    override suspend fun proposalDetail(motionId: String): RoundtableMotionDetail = sessionQuery { native ->
        native.commandProposalDetail(motionId, now())?.let {
            check(it.motion.txid == motionId) { "Proposal detail identity mismatch" }
            synchronized(viewLock) { proposalDetailToApp(it, exactObservation = true) }
        }
            ?: (mutableSnapshots.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.takeIf { it.summary.id == motionId }
            ?: error("The proposal is unavailable")
    }
    override suspend fun proposalOverlaps(motionId: String, cursor: String?): RoundtableProposalPage = sessionQuery { native ->
        proposalPageToApp(native.commandProposalOverlaps(motionId, cursor, 32u, now()))
    }
    override suspend fun declineMotion(motionId: String, authorityFingerprint: String, operationId: String) = command {
        val native = requireSession()
        val review = requireReviewAuthority(motionId, authorityFingerprint)
        projectAfterSuccess(native, native.declineMotion(review, operationId, now()))
    }
    override suspend fun resumeMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String, operationId: String) = withElectrumOperation("user.resume") { retryContext ->
        command(bitcoinKind = "resume", parentOperation = retryContext) {
            val native = requireSession()
            val review = requireReviewAuthority(motionId, authorityFingerprint)
            projectAfterSuccess(native, native.resumeMotion(review, acknowledgement, operationId, endpoint(), now()))
        }
    }
    override suspend fun discardPreparation(motionId: String, incarnation: Long) = command {
        require(incarnation >= 0)
        val native = requireSession()
        val result = native.discardPreparation(motionId, incarnation.toULong(), now())
        synchronized(viewLock) {
            reviews.remove(motionId)?.close()
            if (preparedReview == motionId) preparedReview = null
            if (selectedMotion == motionId) { selectedMotion = null; selectedProposal = null }
        }
        projectAfterSuccess(native, result)
    }
    override suspend fun stopPaymentWork(motionId: String) = command {
        val native = requireSession()
        val result = native.stopPaymentWork(motionId, now())
        synchronized(viewLock) {
            reviews.remove(motionId)?.close()
            if (preparedReview == motionId) preparedReview = null
        }
        projectAfterSuccess(native, result)
    }
    override suspend fun acknowledgeProposalClosures(highWater: Long) = command(wake = emptySet()) {
        require(highWater >= 0)
        val native = requireSession()
        projectAfterSuccess(native, native.acknowledgeProposalClosures(highWater.toULong(), now()))
    }
    private fun requireReviewAuthority(id: String, fingerprint: String?): V3RoundtableReview = synchronized(viewLock) {
        val review = reviews[id] ?: error("Open the exact proposal review")
        check(review.payment.txid == id && review.detail?.authorityFingerprint == fingerprint) { "Reopen the changed proposal review" }
        review
    }
    private fun retainReview(review: V3RoundtableReview) {
        reviews.put(review.payment.txid, review)?.close()
        trimReviews()
    }
    /** Eight idle handles plus the selected and outstanding preparation, under viewLock. */
    private fun trimReviews() {
        while (reviews.keys.count { it != selectedMotion && it != preparedReview } > 8) {
            val id = reviews.keys.first { it != selectedMotion && it != preparedReview }
            reviews.remove(id)?.close()
        }
    }

    override suspend fun driveNow() = command {
        session?.let { owner ->
            val context = factory.newOperation("user.drive").let { it.copy(rootOperationId = it.operationId) }
            projectAfterSuccess(owner, owner.withOperation(context).driveRelay(now()))
        }
        driveInvitations()
    }
    override suspend fun checkSavedSignatures(motionId: String) = command {
        val native = requireSession()
        native.checkSavedSignatures(motionId, now())
        projectAfterSuccess(native)
    }
    override suspend fun driveMotions() = driveNow()

    /** Re-delivery preserves the original authors and does not grant signing authority. */
    suspend fun republishMotion(motionId: String) = command {
        val native = requireSession()
        projectAfterSuccess(native, native.republishMotion(motionId, now()))
    }
    override suspend fun captureRelayFeedDiagnostics(): Unit = command(wake = emptySet()) {
        session?.let { project(it) }
    }
    override suspend fun captureMotionRelayFeedDiagnostics(motionId: String): NativeProtectedOperationNewEventWatermark = command(wake = emptySet()) {
        require(motionId.length == 64)
        NativeProtectedOperationNewEventWatermark.unavailable()
    }

    /** The native operation has already returned its result. Only a busy display is deferred;
     * native invocation must remain outside this catch so it can never be mistaken for success. */
    private suspend fun projectAfterSuccess(owner: V3RoundtableSession, native: RoundtableSessionSnapshot? = null, current: Long? = null) {
        try { project(owner, native, current) }
        catch (failure: Exception) {
            val status = roundtableExecutionStatus(failure)
            if (status != RoundtableExecutionStatus.DEFERRED &&
                !(status == RoundtableExecutionStatus.DEADLINE && retainedWalletId() != null)) throw failure
            // A busy native display retains the last frame and requests a later refresh.
            deferProjection(owner, current)
        }
    }

    /** Relay/chain results update scheduling immediately. The existing single
     * projection worker owns the display read; its waits never hold these loops.
     *
     * A turn that changed nothing a person can see withdraws nothing. The engine counts every
     * turn, and a table with something owed moves its next wake-up along each second, so no two
     * results are ever equal as they stand; compared without that bookkeeping
     * ([withoutBookkeeping]) most are. For those the screen and its actions stay, and the
     * display is read again behind them, for the facts a snapshot does not carry.
     *
     * A result that does differ is shown at once and read again the same way, with the
     * screen's actions kept. It used to withdraw every action and mark the payment as updating
     * until that reading, a fraction of a second later; a table with a payment open
     * changes something every second or so (its signing data is assessed against a chain
     * reading that is renewed every few seconds), so Approve and Decline went grey and the
     * card changed its words about once a second. Nothing was protected by that: an action
     * pressed in the meantime waits for the reading ([awaitTurn]), and the engine repeats its
     * checks against the exact review the person saw. A save still under way after its wait
     * ([stored]) is shown, and withdraws the actions, as before. */
    private fun queueWorkerProjection(owner: V3RoundtableSession, native: RoundtableSessionSnapshot, current: Long, refresh: Boolean = false) {
        synchronized(viewLock) {
            if (session !== owner || generation.get() != current) return
            val previous = mutableCoreSnapshots.value
            if (previous != null && previous.revision > native.revision) return
            // Identical maintenance/relay polls must not withdraw a completed
            // screen's actions again. A completed chain read can change facts
            // outside the snapshot, so it explicitly requests one refresh.
            if (previous == native && (proposalProjectionPending || !refresh)) return
            mutableCoreSnapshots.value = native
            if (previous != null && previous.withoutBookkeeping() == native.withoutBookkeeping()) {
                proposalRereadGeneration = current
            } else if (previous != null && !native.storagePending) {
                // Shown at once, with the actions kept; read again behind it.
                proposalRereadGeneration = current
                renderCached()
            } else {
                // A save that outlasted its wait ([stored]) is shown as the save it is.
                proposalProjectionPending = true
                renderCached()
            }
            // An unchanged pending frame keeps its original read/backoff. A
            // newer native result coalesces into one subsequent display turn.
            if (!native.storagePending) {
                proposalBackfillWake.trySend(Unit)
                if (native.work.signingContinuationReady) signingWake.trySend(Unit)
                if (native.work.publicInboxContinuationReady) publicInboxWake.trySend(Unit)
            }
            val becameFormed = previous?.phase != RoundtableSessionPhase.FORMED && native.phase == RoundtableSessionPhase.FORMED
            if (becameFormed) chainWake.trySend(Unit)
            if (becameFormed || (previous?.storagePending == true && !native.storagePending)) walletWake.trySend(Unit)
            noteSentPaymentsLocked(native)
        }
    }

    /**
     * The wallet looks when a payment is sent: each payment the engine lists in
     * [RoundtableSessionSnapshot.sentUnlisted] (this device's own chain reading saw it sent,
     * and the wallet does not list it) is looked for once, keyed by txid, never by comparing
     * snapshots. A payment that leaves the list without being sent is never reported (one this
     * device declined or hid that the others sent anyway is, and then the look is right).
     * The look waits, its debt left in the engine's report, while the table is not shown or owes
     * payment work the scan would hold up. With the screen away or the app in the background it
     * is recorded without a scan: the wallet's scan on return is the look. No polling is added
     * and the routine scan still runs.
     */
    private fun noteSentPaymentsLocked(native: RoundtableSessionSnapshot) {
        if (native.storagePending || native.phase != RoundtableSessionPhase.FORMED) return
        // A Post-quantum proposal held for review is settled by the same one look.
        val owed = (native.sentUnlisted + native.walletLookWanted.map { "held:$it" }).filter { it !in sentLooks }
        if (owed.isEmpty() || !selectedForDisplay) return
        val away = !foreground || uiVisible == false
        if (!away && (native.work.broadcast || native.work.signingContinuationReady)) return
        sentLooks.addAll(owed)
        while (sentLooks.size > SENT_LOOK_MEMORY) sentLooks.remove(sentLooks.first())
        if (away) return
        // Kept through a scan already under way (unlike [requestWalletRefreshDemand]): that
        // scan may have read the payment's addresses before the server had the payment.
        walletDemandPending.set(true)
        walletWake.trySend(Unit)
    }

    private fun deferProjection(owner: V3RoundtableSession, current: Long?, localBackfill: Boolean = false) {
        synchronized(viewLock) {
            if (session === owner && (current == null || generation.get() == current)) {
                proposalProjectionPending = true
                if (!localBackfill) proposalBackfillWake.trySend(Unit)
            }
        }
    }

    private suspend fun awaitScreen(owner: V3RoundtableSession, selection: String?, navigation: Long): V3ScreenProjection? = supervisorScope {
        val frame = async(start = CoroutineStart.UNDISPATCHED) { owner.projectSnapshot(selection, now()) }
        val watch = launch(start = CoroutineStart.UNDISPATCHED) {
            reviewNavigationUpdates.first { it != navigation }
            frame.cancel(CancellationException("Screen selection changed"))
        }
        try { frame.await() }
        catch (canceled: CancellationException) {
            currentCoroutineContext().ensureActive()
            if (reviewNavigationGeneration.get() != navigation) null else throw canceled
        } finally { watch.cancel() }
    }

    /** Advisory refresh cannot swallow cancellation of the command's caller. */
    private suspend fun displayAfterReceipt(owner: V3RoundtableSession): Boolean = try {
        project(owner); false
    } catch (canceled: CancellationException) { throw canceled }
    catch (_: Exception) { true }

    private fun projectPending(owner: V3RoundtableSession, native: RoundtableSessionSnapshot, current: Long) {
        // Preserve exact review/public facts and withdraw actions while the journal saves.
            synchronized(viewLock) {
                if (session === owner && generation.get() == current) {
                    val previous = mutableCoreSnapshots.value
                    mutableCoreSnapshots.value = if (previous != null && previous.revision > native.revision)
                        previous.copy(storagePending = true, execution = native.execution)
                    else native
                    proposalProjectionPending = true
                    renderCached()
                }
            }
    }

    private suspend fun project(owner: V3RoundtableSession, native: RoundtableSessionSnapshot? = null, current: Long? = null, localBackfill: Boolean = false) {
        val originalGeneration = current ?: generation.get()
        fun ownerCurrent() = session === owner && generation.get() == originalGeneration
        if (!ownerCurrent()) return
        // A reading asked for behind the screen ([queueWorkerProjection]) is not what shows a save.
        val behindTheScreen = localBackfill && synchronized(viewLock) { !proposalProjectionPending }
        if (native?.storagePending == true) {
            projectPending(owner, native, originalGeneration)
            return
        }
        val (selection, selectionGeneration, navigation) = synchronized(viewLock) {
            Triple(selectedMotion, selectedReviewGeneration, reviewNavigationGeneration.get())
        }
        fun frameCurrent() = ownerCurrent() && reviewNavigationGeneration.get() == navigation
        var overview: RoundtableSessionProposalOverview? = null
        var exact: RoundtableSessionProposalDetail? = null
        val freshnessGeneration = generation.get()
        val freshnessNetwork = networkHintGeneration.value
        val freshnessScan = walletRefreshGeneration.get()
        val screen = if (owner.supportsProjectionBundle) awaitScreen(owner, selection, navigation) else null
        val bundle = screen?.projection
        if (!ownerCurrent()) throw CancellationException("Screen wallet owner changed")
        if (frameCurrent() && screen?.snapshot?.storagePending == true) {
            if (!behindTheScreen) projectPending(owner, screen.snapshot, originalGeneration)
            return
        }
        if (!frameCurrent() || (owner.supportsProjectionBundle && bundle == null)) {
            // A deferred background reread carries no new facts about the visible
            // review. Keep its committed frame while the pending reread is retried.
            if (!behindTheScreen) deferProjection(owner, current, localBackfill)
            throw BrowserException.Execution(BrowserExecutionStatus.DEFERRED, "The display is waiting for current wallet state")
        }
        var aligned = bundle?.snapshot ?: native ?: owner.snapshot()
        if (bundle != null) {
            check(bundle.window.rowCursors.size == bundle.window.motions.size)
            aligned = bundle.snapshot
            overview = bundle.overview
            exact = bundle.selectedDetail
        }
        var coherent = bundle != null || aligned.phase != RoundtableSessionPhase.FORMED
        if (!coherent) {
            // Native workers may advance between individual read calls. Keep the overview,
            // exact detail and canonical eight-row snapshot in one revision, without a
            // redundant page query or an unbounded retry loop under sustained arrivals.
            for (attempt in 0 until 2) {
                val beforeRead = owner.snapshot().revision
                val readTime = now()
                overview = owner.proposalOverview(readTime)
                exact = selection?.let { owner.proposalDetail(it, readTime) }
                aligned = if (overview == null) aligned else owner.snapshot()
                if (overview == null || beforeRead == aligned.revision) {
                    coherent = true
                    break
                }
            }
        }
        if (!coherent) {
            synchronized(viewLock) {
                if (ownerCurrent()) {
                    proposalProjectionPending = true
                    proposalObservedRevision = maxOf(proposalObservedRevision ?: 0uL, aligned.revision)
                    if (!localBackfill) proposalBackfillWake.trySend(Unit)
                }
            }
            return
        }
        // The same for a session read without a bundle: its state may be the save itself.
        if (behindTheScreen && aligned.storagePending) return
        val diagnostic = if (screen != null) screen.diagnostics?.alignedWith(aligned) ?: memberInvitation
            else runCatching { owner.invitationDiagnostics()?.alignedWith(aligned) }.getOrElse { memberInvitation }
        val freshnessRead = runCatching { (bundle?.walletFreshness ?: owner.walletFreshness())?.let {
            RoundtableWalletFreshness(RoundtableWalletSyncState.valueOf(it.state.name), it.completedAtSeconds,
                it.executionGeneration, it.networkEpoch, it.revision)
        } }.getOrElse { walletFreshness?.copy(state = RoundtableWalletSyncState.NEEDS_RECONCILE) }
        synchronized(viewLock) {
        if (!frameCurrent()) return@synchronized
        if (mutableCoreSnapshots.value?.let { it.revision > aligned.revision } == true) {
            if (selection != null && selectedMotion == selection && reviewNavigationGeneration.get() == selectionGeneration &&
                publishedReview.value?.let { it.navigation == selectionGeneration && it.txid == selection } != true) {
                proposalProjectionPending = true
                proposalObservedRevision = maxOf(proposalObservedRevision ?: 0uL, mutableCoreSnapshots.value!!.revision)
                if (!localBackfill) proposalBackfillWake.trySend(Unit)
            }
            return@synchronized
        }
        if (freshnessRead != null && freshnessRead.revision >= (walletFreshness?.revision ?: 0uL)) {
            walletFreshness = if (walletRefreshesInFlight == 0 && walletRefreshGeneration.get() == freshnessScan && generation.get() == freshnessGeneration && networkHintGeneration.value == freshnessNetwork) freshnessRead else freshnessRead.stale()
        }
        val storageBecameReady = mutableCoreSnapshots.value?.storagePending == true && !aligned.storagePending
        val becameFormed = aligned.phase == RoundtableSessionPhase.FORMED &&
            mutableCoreSnapshots.value?.phase != RoundtableSessionPhase.FORMED
        mutableCoreSnapshots.value = aligned
        noteSentPaymentsLocked(aligned)
        // An accepted screen can be the first observer of local readiness while
        // network workers are parked. Wake the existing local continuation owners.
        if (!aligned.storagePending && aligned.work.signingContinuationReady) signingWake.trySend(Unit)
        if (!aligned.storagePending && aligned.work.publicInboxContinuationReady) publicInboxWake.trySend(Unit)
        if (!localBackfill && overview?.backfillPending == true && proposalOverview?.backfillPending != true) {
            proposalBackfillWake.trySend(Unit)
        }
        proposalOverview = overview
        proposalProjectionPending = false
        proposalRereadGeneration = null
        proposalObservedRevision = maxOf(proposalObservedRevision ?: 0uL, aligned.revision)
        if (selectedMotion == selection) {
            if (bundle != null && selection != null && exact == null) {
                reviews.remove(selection)?.close()
                selectedMotion = null
                selectedProposal = null
            } else selectedProposal = exact ?: reviews[selection]?.detail ?: selectedProposal
        }
        memberInvitation = diagnostic
        retainMemberCancellation(diagnostic)
        refreshPending = false
        renderCached()
        // Formation activates both workers. The wallet worker also parks on storage.
        // The chain worker already polls a pending receipt. Waking it for every relay
        // write can immediately repeat a successful input check on the same proposal.
        if (becameFormed) chainWake.trySend(Unit)
        if (becameFormed || storageBecameReady) walletWake.trySend(Unit)
        if (selection != null && selectedMotion == selection && reviewNavigationGeneration.get() == selectionGeneration) {
            publishedReview.value = PublishedReview(selectionGeneration, selection, aligned.revision)
        }
        }
    }

    /** The new owner remains private until its complete native and UI projections validate. */
    private suspend fun installNewSession(opened: V3RoundtableSession, admission: () -> Unit = {}, waitForWalletStorage: Boolean = false) {
        val started = monotonicMillis()
        val admitted = generation.get()
        val context = currentCoroutineContext()
        fun checkCurrent(): Long {
            context.ensureActive()
            admission()
            if (retiring || generation.get() != admitted) throw CancellationException("Table opening retired")
            val elapsed = monotonicMillis() - started
            if (elapsed < 0 || elapsed >= openingBudgetMillis) throw BrowserException.Execution(
                BrowserExecutionStatus.DEFERRED, "Saved table projection is still pending")
            return openingBudgetMillis - elapsed
        }
        suspend fun <T> localRead(read: suspend (ULong) -> T): T {
            while (true) {
                val remaining = checkCurrent().toULong()
                try { return read(remaining).also { checkCurrent() } }
                catch (busy: Exception) {
                    if (roundtableExecutionStatus(busy) == RoundtableExecutionStatus.DEADLINE) throw BrowserException.Execution(
                        BrowserExecutionStatus.DEFERRED, "Saved table projection is still pending")
                    if (roundtableExecutionStatus(busy) != RoundtableExecutionStatus.DEFERRED) throw busy
                    delay(minOf(openingRetryMillis, checkCurrent()))
                }
            }
        }
        try {
            // Contention with the original opening worker retries only its local
            // projection/completion poll. Never call the factory or registration again.
            val beforeRegistration = localRead { remaining -> opened.commandSnapshot(remaining) }
            try {
                (if (ownsInvitations) decisions ?: openDecisionOwner(!beforeRegistration.certified) else null)?.let { owner ->
                    owner.registerSession(opened, now())
                    updateNotices(owner.notifications())
                }
            } catch (failure: Exception) {
                if (!beforeRegistration.certified) throw failure
                // An unavailable invitation store cannot take a certified wallet away. Close the
                // journal before allowing wallet execution so it cannot become a second owner.
                runCatching { decisions?.pauseNotifications() }
                runCatching { decisions?.close() }
                decisions = null
                decisionStoreUnavailable = true
                pauseNoticeWork()
            }
            // Registration can import a durable cancellation or receipt union. Refresh locally
            // before publishing either the table state or its permission to run network work.
            val native = localRead { remaining ->
                val snapshot = opened.refreshExecution(now(), remaining)
                // BDK opens independently. Finish polling this local owner inside the original
                // opening budget so catalog validation sees the formed wallet on its first pass.
                if (waitForWalletStorage && snapshot.phase == RoundtableSessionPhase.FORMED && snapshot.openingWalletStorage())
                    throw BrowserException.Execution(BrowserExecutionStatus.DEFERRED, "The saved wallet's storage is opening")
                snapshot
            }
            val diagnostic = localRead { remaining -> opened.commandInvitationDiagnostics(remaining) }?.alignedWith(native)
            val freshnessNetwork = networkHintGeneration.value
            val initialFreshness = runCatching { opened.walletFreshness()?.let {
                RoundtableWalletFreshness(RoundtableWalletSyncState.valueOf(it.state.name), it.completedAtSeconds,
                    it.executionGeneration, it.networkEpoch, it.revision)
            } }.getOrElse { RoundtableWalletFreshness(RoundtableWalletSyncState.NEEDS_RECONCILE, null, null, 0u, 0u) }
            checkCurrent()
            synchronized(viewLock) {
                if (native.phase.name != "CANCELED") renderProjection(native)
            }
            synchronized(lifecycleLock) {
                checkCurrent()
                check(session == null)
                visibleExecutionGeneration++
                if (foreground && !retiring) opened.activateExecution(generation.get())
                if (foreground && !retiring && !replacingSession && !requiresReopen && uiVisible != false)
                    opened.activateVisibleExecution(visibleExecutionGeneration)
                else opened.revokeVisibleExecution()
                checkCurrent()
                synchronized(viewLock) {
                    mutableCoreSnapshots.value = native
                    noteSentPaymentsLocked(native)
                    refreshPending = false
                    session = opened
                    openingProjection = null
                    freshSetup = false
                    if (native.phase.name != "CANCELED" && invitationReview == null &&
                        (explicitCancellationContext == null || explicitCancellationContext != visibleCancellation)) {
                        visibleCancellation = null
                        explicitCancellationContext = null
                    }
                    memberInvitation = diagnostic
                    storageBlocked = false
                    retainMemberCancellation(diagnostic)
                    walletFreshness = if (networkHintGeneration.value == freshnessNetwork && walletRefreshesInFlight == 0)
                        initialFreshness else initialFreshness?.stale()
                    renderCached()
                }
            }
            // An independent notice worker may already be running while the
            // member was deferred. Wake its idle member loops for this owner.
            wakeWorkers()
        } catch (failure: Exception) {
            synchronized(lifecycleLock) {
                if (session === opened) {
                    session = null
                    synchronized(viewLock) { mutableCoreSnapshots.value = null }
                }
            }
            runCatching { opened.close() }
            throw failure
        }
    }

    private suspend fun openRetainedSession(waitForWalletStorage: Boolean = false) {
        check(session == null)
        val admitted = generation.get()
        val context = currentCoroutineContext()
        val started = monotonicMillis()
        fun remaining(): Long = (monotonicMillis() - started).let { elapsed ->
            if (elapsed < 0) 0 else (openingBudgetMillis - elapsed).coerceAtLeast(0)
        }
        fun checkAdmission() {
            context.ensureActive()
            if (retiring || generation.get() != admitted) throw CancellationException("Table opening retired")
            if (remaining() == 0L) throw BrowserException.Execution(
                BrowserExecutionStatus.DEFERRED, "Saved table opening is still pending")
        }
        synchronized(viewLock) {
            val previous = committedProjection.second as? RoundtableSnapshot.Wallet
            openingProjection = openingProjection?.copy(waiting = true) ?: RoundtableSnapshot.Opening(
                tableName = previous?.tableName, threshold = previous?.threshold, participantCount = previous?.participantCount)
            storageBlocked = false
            renderCached()
        }
        try {
            checkAdmission()
            val opened = try { factory.open(now(), remaining().toULong()) }
            catch (failure: Exception) {
                // The one native deadline ends this attempt. Preserve the
                // explicit opening retry route without renewing it here.
                if (roundtableExecutionStatus(failure) == RoundtableExecutionStatus.DEADLINE)
                    throw BrowserException.Execution(BrowserExecutionStatus.DEFERRED, "Saved table opening is still pending")
                throw failure
            }
            // The retained awaiter drains cancellation and disposes an undelivered
            // owner. Also fence lifecycle replacement and the full host budget.
            try { checkAdmission() }
            catch (failure: Exception) { opened?.let { runCatching { it.close() } }; throw failure }
            if (opened != null) installNewSession(opened, ::checkAdmission, waitForWalletStorage)
            else {
                val fresh = factory.hasFreshSetup()
                synchronized(lifecycleLock) {
                    checkAdmission()
                    synchronized(viewLock) {
                        openingProjection = null
                        storageBlocked = false
                        freshSetup = fresh
                        renderCached()
                    }
                }
            }
        } finally {
            synchronized(viewLock) {
                openingProjection = openingProjection?.copy(waiting = false)
                if (openingProjection != null) renderCached()
            }
        }
    }

    private suspend fun recoverRetainedSession() {
        try { openRetainedSession() }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (failure: Exception) { publishUnavailable(failure) }
    }

    private suspend fun invitationLoop(current: Long) {
        while (currentCoroutineContext().isActive && generation.get() == current) {
            commands.withLock {
                if (generation.get() != current) return
                driveInvitations()
            }
            val execution = invitationNotices.work.execution
            val observingReview = invitationReview != null && !invitationDecisionUncertain &&
                invitationState?.facts?.status !in setOf(RoundtableInvitationReviewStatus.CANCELED, RoundtableInvitationReviewStatus.CLOSED)
            val deadline = listOfNotNull(invitationNotices.work.retryAtSeconds, execution.nextWakeUnix, execution.serviceDeadlineUnix).minOrNull()
            // A stopped journal supplies neither a periodic poll nor a network lease. A newly
            // opened undecided review still observes normally under its own visible UI owner.
            val wait = when {
                mayDriveNetwork() && observingReview -> 1_000L
                mayDriveNetwork() && execution.relayActive && invitationNotices.work.runnable -> 100L
                mayDriveNetwork() && execution.relayActive -> 1_000L
                deadline != null -> ((deadline - clockSeconds()).coerceAtLeast(1) * 1_000).coerceAtMost(60_000)
                else -> null
            }
            if (wait == null) invitationWake.receive() else withTimeoutOrNull(wait) { invitationWake.receive() }
        }
    }

    private suspend fun driveInvitations() {
        if (!ownsInvitations) return
        // Refresh durable episode expiry before deciding whether this owner may perform I/O.
        session?.let { member -> project(member, member.refreshExecution(now())) }
        decisions?.let { owner ->
            try { updateNotices(owner.notifications()) }
            catch (_: Exception) { pauseNoticeWork() }
        }
        renderCached()
        synchronized(lifecycleLock) { adoptInvitationExecutionLocked() }
        if (!foreground || !mayDriveNetwork()) return
        val review = invitationReview
        if (review != null && uiVisible != false && !invitationSaving && !invitationDecisionUncertain && invitationState?.facts?.requiresReopen != true) {
            val before = invitationState
            var observed: V3InvitationState? = null
            try {
                invitationChecks.ensureStarted(review)
                observed = if (invitationState?.facts?.status == RoundtableInvitationReviewStatus.CANCELED)
                    invitationState else review.observe(now())
                val next = if (observed?.facts?.status == RoundtableInvitationReviewStatus.CANCELED && observed.durable != true)
                    decisionOwner().persistObservation(review, now()) else observed
                synchronized(viewLock) { invitationState = next }
                // Keep the original observed cancellation, but never await its
                // journal refresh while holding the view monitor.
                if (next?.facts?.status == RoundtableInvitationReviewStatus.CANCELED) retainReviewCancellation(next)
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) {
                synchronized(viewLock) {
                    // A failed durable observation cannot leave actionable consent controls.
                    if (observed?.facts?.status == RoundtableInvitationReviewStatus.CANCELED) {
                        invitationDecisionUncertain = true
                        invitationChecks.update(observed)
                    }
                    before?.facts?.let { invitationChecks.fail(it.reviewId, it.check.episodeId, failure) }
                }
            }
        }
        decisions?.let { owner ->
            try {
                session?.let { member ->
                    owner.reconcileSession(member, now())
                    projectAfterSuccess(member)
                }
                updateNotices(owner.driveNotifications(now()))
            }
            catch (canceled: CancellationException) { throw canceled }
            catch (_: Exception) {
                pauseNoticeWork()
            }
        }
        renderCached()
    }

    private fun pauseNoticeWork() {
        invitationNotices = invitationNotices.copy(work = invitationNotices.work.copy(
            paused = true, runnable = false, execution = RoundtableExecution(),
        ))
    }

    private suspend fun decisionOwner(): V3InvitationDecisions {
        check(ownsInvitations) { "Invitation decisions belong to the workspace" }
        return decisions ?: checkNotNull(openDecisionOwner(true)).also {
            decisionStoreUnavailable = false
            updateNotices(it.notifications())
        }
    }
    private suspend fun loadDecisions() {
        if (!ownsInvitations) return
        if (decisions == null) openDecisionOwner(false)
        synchronized(lifecycleLock) { adoptInvitationExecutionLocked() }
        decisions?.let { updateNotices(it.notifications()) }
    }
    private suspend fun openDecisionOwner(create: Boolean): V3InvitationDecisions? {
        val admitted = generation.get()
        var pending: V3InvitationDecisions? = null
        try {
            currentCoroutineContext().ensureActive()
            pending = factory.decisions(create)
            currentCoroutineContext().ensureActive()
            val result = pending
            synchronized(lifecycleLock) {
                if (generation.get() != admitted) throw CancellationException("Invitation ownership changed while opening")
                if (result != null) {
                    decisions = result
                    try { adoptInvitationExecutionLocked() } catch (failure: Throwable) { decisions = null; throw failure }
                }
                pending = null
            }
            return result
        } finally { pending?.close() }
    }

    private fun adoptInvitationExecutionLocked() {
        val current = generation.get()
        if (foreground && (uiVisible != false || invitationNotices.work.execution.serviceEligible)) decisions?.activateExecution(current) else decisions?.revokeExecution()
        if (foreground && uiVisible != false) invitationReview?.activateExecution(current) else invitationReview?.revokeExecution()
    }

    private fun updateNotices(notices: V3InvitationNotices) = synchronized(viewLock) {
        invitationNotices = notices
        notices.records.filter { it.canceled }.forEach { record ->
            val first = !retainedCancellations.containsKey(record.contextFingerprint)
            val old = retainedCancellations[record.contextFingerprint]
            val active = memberInvitation?.takeIf { it.memberPresent && it.contextFingerprint == record.contextFingerprint }
            retainedCancellations[record.contextFingerprint] = record.copy(
                memberPresent = old?.memberPresent == true || record.memberPresent,
                localDecision = if (record.localDecision == RoundtableInvitationLocalDecision.UNDECIDED)
                    old?.localDecision ?: record.localDecision else record.localDecision,
                // A passive journal mirror cannot overwrite the active native owner's current
                // delivery projection while its next reconciliation is still queued.
                delivery = active?.delivery ?: record.delivery,
                execution = active?.execution ?: record.execution,
                relayCount = active?.relayCount ?: record.relayCount,
                acknowledgedRelayCount = active?.acknowledgedRelayCount ?: record.acknowledgedRelayCount,
                notificationPending = active?.notificationPending ?: record.notificationPending,
                retryAt = if (active != null) active.retryAt else record.retryAt,
            )
            if (first && visibleCancellation == null && !freshSetup &&
                record.contextFingerprint !in dismissedCancellations) visibleCancellation = record.contextFingerprint
        }
    }

    private fun retainMemberCancellation(diagnostic: V3InvitationDiagnostics?) {
        if (diagnostic == null || !diagnostic.canceled || diagnostic.certified) return
        synchronized(viewLock) {
            retainedCancellations[diagnostic.contextFingerprint] = diagnostic
            if (diagnostic.contextFingerprint !in dismissedCancellations) visibleCancellation = diagnostic.contextFingerprint
        }
    }

    private suspend fun retainReviewCancellation(state: V3InvitationState = checkNotNull(invitationState)) {
        check(state.facts.status == RoundtableInvitationReviewStatus.CANCELED)
        // The decision/reconciliation operation has already persisted any newly owed receipt.
        // Read its committed per-context owner instead of inventing relay counters or a lease.
        decisions?.let { updateNotices(it.notifications()) }
        synchronized(viewLock) {
            val previous = retainedCancellations[state.facts.tableFingerprint]
            val record = previous?.copy(
                localDecision = if (state.facts.localDecision == RoundtableInvitationLocalDecision.UNDECIDED) previous.localDecision else state.facts.localDecision,
                delivery = previous.delivery ?: state.delivery,
            ) ?: V3InvitationDiagnostics(state.facts.tableFingerprint, state.facts.localDecision,
                true, state.canceledSeat, false, false, state.facts.formationRelayUrls.size, 0,
                false, null, state.cancellationId, state.delivery,
                tableName = state.facts.tableName, threshold = state.facts.threshold,
                participantCount = state.facts.participantCount, initialMemberName = state.facts.initialMemberName)
            retainedCancellations[record.contextFingerprint] = record
            visibleCancellation = record.contextFingerprint
        }
    }

    private fun requireReview(id: String): V3InvitationReview {
        check(!invitationSaving && !invitationDecisionUncertain && invitationState?.facts?.reviewId == id) { "This review is no longer current" }
        check(invitationState?.facts?.requiresReopen != true) { "Close and reopen this invitation" }
        check(invitationState?.facts?.localDecision == RoundtableInvitationLocalDecision.UNDECIDED &&
            invitationState?.facts?.status !in setOf(RoundtableInvitationReviewStatus.CANCELED, RoundtableInvitationReviewStatus.CLOSED)) {
            "This invitation already has a decision or a terminal outcome"
        }
        return checkNotNull(invitationReview)
    }

    private suspend fun reconcileAfterDecisionFailure(review: V3InvitationReview) {
        currentCoroutineContext().ensureActive()
        // A failed return may follow a durable commit. Reopen the authoritative decision owner;
        // a second choice is available only after its reconciliation succeeds.
        runCatching { decisions?.close() }
        decisions = null
        invitationDecisionUncertain = true
        try {
            val owner = decisionOwner()
            invitationState = owner.reconcile(review, now())
            invitationDecisionUncertain = false
            if (invitationState?.facts?.status == RoundtableInvitationReviewStatus.CANCELED) retainReviewCancellation()
            updateNotices(owner.notifications())
        } catch (_: Exception) {
            invitationState = invitationState?.let { it.copy(facts = it.facts.copy(status = RoundtableInvitationReviewStatus.UNAVAILABLE)) }
        }
    }

    private fun closeInvitationHandle() {
        invitationReview?.close()
        invitationReview = null
        invitationState = null
        invitationDecisionUncertain = false
    }

    private fun combinedWork(work: RoundtablePendingWork): RoundtablePendingWork {
        val notices = invitationNotices.work
        return work.copy(publication = work.publication || notices.runnable,
            retryAtSeconds = listOfNotNull(work.retryAtSeconds, notices.retryAtSeconds).minOrNull(),
            execution = (work.execution ?: RoundtableExecution()).combined(notices.execution))
    }

    private fun cancellation(record: V3InvitationDiagnostics) = RoundtableCancellation(
        record.contextFingerprint, configuration.network.wireName, record.rejectingSeat,
        record.localDecision == RoundtableInvitationLocalDecision.REJECTED, displayDiagnostic(record).memberPresent, record.certified,
        record.delivery,
        record.tableName, record.threshold, record.participantCount, record.initialMemberName,
    )

    private fun displayDiagnostic(record: V3InvitationDiagnostics) = record.copy(
        memberPresent = memberInvitation?.let { it.contextFingerprint == record.contextFingerprint && it.memberPresent } == true,
    )

    private fun V3InvitationDiagnostics.alignedWith(native: RoundtableSessionSnapshot) = copy(
        canceled = native.phase.name == "CANCELED", certified = native.certified,
        rejectingSeat = native.canceledSeat?.toInt(), cancellationId = native.cancellationId,
        // Keep the invitation owner's execution scope. The member's aggregate
        // execution can include wallet sends with an independent service policy.
    )

    private fun notificationFor(record: V3InvitationDiagnostics) = RoundtableInvitationNotification(
        pendingCount = if (record.notificationPending) 1 else 0,
        relayCount = record.relayCount, acknowledgedRelayCount = record.acknowledgedRelayCount,
        retryAtSeconds = record.retryAt,
        paused = record.notificationPending && mutableRuntimeState.value == RoundtableRuntimeState.PAUSED,
        runnable = record.notificationPending,
        execution = record.execution,
        delivery = record.delivery,
    )

    fun invitationDiagnostics(): V3InvitationDiagnostics? = synchronized(viewLock) {
        committedProjection.third
    }

    private fun currentInvitationDiagnostics(): V3InvitationDiagnostics? {
        val canceled = visibleCancellation?.let(retainedCancellations::get)
        val review = invitationState
        return when {
            canceled != null -> displayDiagnostic(canceled)
            review != null -> V3InvitationDiagnostics(review.facts.tableFingerprint, review.facts.localDecision,
                review.facts.status == RoundtableInvitationReviewStatus.CANCELED, review.canceledSeat,
                false, false, review.facts.formationRelayUrls.size, 0, false, null, review.cancellationId,
                tableName = review.facts.tableName, threshold = review.facts.threshold,
                participantCount = review.facts.participantCount, initialMemberName = review.facts.initialMemberName)
            else -> memberInvitation ?: retainedCancellations.values.lastOrNull()?.let(::displayDiagnostic)
        }
    }

    private fun renderCached() = synchronized(viewLock) {
        if (storageBlocked) return@synchronized
        openingProjection?.let { opening ->
            val projected = opening.copy(notificationWork = invitationNotices.work)
            committedProjection = Triple(null, projected, committedProjection.third)
            mutableSnapshots.value = projected
            return@synchronized
        }
        val native = mutableCoreSnapshots.value
        val retainingFrostRecovery = native?.formation?.frost?.retirementBlocked == true
        val underlying = if (native == null) welcome() else if (native.phase.name == "CANCELED" && !retainingFrostRecovery) {
            val memberNotice = memberInvitation
            welcome().copy(
                pendingWork = combinedWork(RoundtablePendingWork(publication = native.work.publication, retryAtSeconds = native.work.retryAt?.toLong(), execution = native.execution.toApp())),
                notification = memberNotice?.let(::notificationFor) ?: invitationNotices.work,
            )
        } else {
            if (startupProposalReads == null && native.phase == RoundtableSessionPhase.FORMED &&
                !native.openingWalletStorage() && (native.motions.isNotEmpty() ||
                    (!native.storagePending && !proposalProjectionPending && proposalOverview?.backfillPending != true))) {
                startupProposalReads = native.motions.mapTo(mutableSetOf()) { it.txid }.apply { selectedMotion?.let(::add) }
            }
            renderProjection(native)
        }
        val facts = invitationState?.facts
        val canceled = visibleCancellation?.let(retainedCancellations::get)
        val screen = when {
            canceled != null && !retainingFrostRecovery -> RoundtableSnapshot.Canceled(
                "", cancellation(canceled), notificationFor(canceled),
                canStartNewTable = !canceled.certified && (session == null ||
                    memberInvitation?.let { it.canceled && !it.certified && it.contextFingerprint == canceled.contextFingerprint } == true),
                pendingWork = combinedWork(underlying.pendingWork),
                notificationWork = invitationNotices.work,
            )
            facts != null -> RoundtableSnapshot.InvitationReview(
                if (invitationDecisionUncertain) "Decision status unavailable. Close and reopen this invitation to reconcile it." else "",
                if (invitationDecisionUncertain && facts.status != RoundtableInvitationReviewStatus.CANCELED) facts.copy(status = RoundtableInvitationReviewStatus.CLOSED) else facts, invitationSaving,
                acceptAvailable = !facts.requiresReopen && (session == null || memberInvitation?.contextFingerprint == facts.tableFingerprint),
                decisionsAvailable = !decisionStoreUnavailable && !invitationDecisionUncertain && !facts.requiresReopen,
                pendingWork = combinedWork(underlying.pendingWork),
                notificationWork = invitationNotices.work,
            )
            else -> underlying
        }
        // Diagnostics must describe this completed render, not mutable native results waiting
        // on durable work. Publish the tuple before waking any app-state observers.
        committedProjection = Triple(native, screen, currentInvitationDiagnostics())
        mutableSnapshots.value = screen
        Unit
    }

    private fun renderProjection(
        native: RoundtableSessionSnapshot,
    ): RoundtableSnapshot {
        val notice = when {
            // The table's own work met a failure it does not get past and has stopped: nothing
            // arrives, nothing is sent, and every action is refused until the table is opened
            // again. That needs a person, so it is worded to reach the top of the screen
            // (RuntimeNoticePolicy); said first, because a stopped table is not "saving".
            mutableRuntimeState.value == RoundtableRuntimeState.PAUSED ->
                "This table stopped and could not continue. Your saved progress is kept. Open it again to retry."
            native.storagePending && native.phase != RoundtableSessionPhase.FORMED -> SAVING_WALLET_NOTICE
            decisionStoreUnavailable -> "Invitation notices unavailable. Your saved wallet remains available."
            else -> AppleProjectionCopy.relayNotice(
                publicationRefused = native.publicationRefused,
                refused = native.relaysRefused.toInt(),
                down = native.relaysDown.toInt(),
                count = native.relayCount.toInt(),
                publicationPending = native.work.publication,
                retryAt = native.work.retryAt?.toLong(),
            ).ifEmpty { if (native.storagePending) SAVING_WALLET_NOTICE else "" }
        }
        val work = combinedWork(RoundtablePendingWork(native.work.formation, native.work.publication, native.work.broadcast, native.work.retryAt?.toLong(), native.execution.toApp()))
        val progress = native.formationProgress()
        val members = native.memberSeats.map { RoundtableMemberSeat(it.slot.toInt() + 1,
            it.sealPublic, it.publisherPublic, it.claimed, it.name, it.nameConflict, it.bitcoinKey?.let { key ->
                when (key) {
                    is RoundtableSessionMemberBitcoinKey.Hd -> RoundtableMemberBitcoinKey.Hd(
                        key.candidateId, key.publicKey, key.extendedPublicKey, key.masterFingerprint, key.derivationPath)
                    is RoundtableSessionMemberBitcoinKey.Frost -> RoundtableMemberBitcoinKey.Frost(key.candidateId, key.publicShare, key.groupPublicKey)
                    is RoundtableSessionMemberBitcoinKey.PostQuantum -> RoundtableMemberBitcoinKey.PostQuantum(
                        key.candidateId, key.deviceId, key.staticKeyFingerprint, key.identityKeyFingerprint)
                }
            }) }
        val mySeat = native.mySlot.toInt() + 1
        if (native.phase == RoundtableSessionPhase.STOPPED && progress.frost?.retirementBlocked != true) return RoundtableSnapshot.FormationFailed(notice, progress, work, invitationNotices.work,
            native.tableName, native.threshold.toInt(), mySeat, members)
        if (native.phase != RoundtableSessionPhase.FORMED) {
            val message = progress.message()
            return if (native.mySlot == 0u) RoundtableSnapshot.CreatorFormation(
                runtimeNotice = notice, threshold = native.threshold.toInt(), participantCount = native.participantCount.toInt(),
                admittedJoinCount = native.admittedJoinCount.toInt(),
                seats = (1 until native.participantCount.toInt()).map { slot -> InvitationSeatSnapshot(slot + 1, when {
                    slot.toUInt() !in native.formation.shareableSeats -> InvitationSeatStatus.CLAIMED
                    slot + 1 in sharesOpened -> InvitationSeatStatus.SHARE_SHEET_OPENED
                    else -> InvitationSeatStatus.READY_TO_SHARE
                }, members.firstOrNull { it.seatNumber == slot + 1 }) },
                progressMessage = message, pendingWork = work, notificationWork = invitationNotices.work, progress = progress,
                tableName = native.tableName, mySeatNumber = mySeat, memberSeats = members,
                walletType = native.walletKind.toApp(),
            ) else RoundtableSnapshot.Joining(notice, message, work, invitationNotices.work, progress,
                native.tableName, native.threshold.toInt(), mySeat, members, walletType = native.walletKind.toApp())
        }
        if (native.openingWalletStorage()) {
            // A formed protocol member can precede local BDK opening. No fabricated
            // balance, address or wallet identity is displayed during that interval.
            return RoundtableSnapshot.Opening(tableName = native.tableName,
                threshold = native.threshold.toInt(), participantCount = native.participantCount.toInt(),
                notificationWork = invitationNotices.work)
        }
        val summaries = native.motions.map(::summary)
        val detail = selectedMotion?.let { id ->
            val exact = selectedProposal?.takeIf { it.motion.txid == id } ?: reviews[id]?.detail
            exact?.let(::proposalDetailToApp) ?: summaries.firstOrNull { it.id == id }?.let {
                RoundtableMotionDetail(it, reviews[id]?.payment?.reviewFacts())
            }
        }
        return RoundtableSnapshot.Wallet(
            runtimeNotice = notice,
            role = if (native.mySlot == 0u) RoundtableParticipantRole.FOUNDER else RoundtableParticipantRole.INVITEE,
            selectedTab = selectedTab, threshold = native.threshold.toInt(), participantCount = native.participantCount.toInt(),
            confirmedBalanceSats = native.confirmedBalanceSat.toLong(), pendingBalanceSats = native.pendingBalanceSat.toLong(),
            receiveAddress = requireNotNull(native.receiveAddress),
            identity = RoundtableWalletIdentity(native.walletId,
                if (native.postQuantumKind()) native.externalDescriptorChecksum.orEmpty() else requireNotNull(native.externalDescriptorChecksum),
                if (native.postQuantumKind()) native.internalDescriptorChecksum.orEmpty() else requireNotNull(native.internalDescriptorChecksum),
                RoundtableFormationProof.Member(requireNotNull(native.draftCommitment))),
            sentAwaitingActivity = native.sentUnlisted,
            motions = summaries, selectedMotion = detail, proposalOverview = proposalOverview?.let(::proposalOverviewToApp),
            transactions = native.transactions.map { transaction -> RoundtableWalletTransaction(
                transactionId = transaction.txid, balanceChangeSats = transaction.balanceChangeSat,
                feeSats = transaction.feeSat?.toLong(), selfTransfer = transaction.selfTransfer,
                selfTransferSats = transaction.selfTransferSat?.toLong(), firstSeenSeconds = transaction.firstSeen?.toLong(),
                recipientAddress = transaction.recipientAddress,
                confirmed = transaction.confirmed, timestampSeconds = transaction.timestamp?.toLong(),
                confirmations = transaction.confirmations?.coerceAtMost(Int.MAX_VALUE.toUInt())?.toInt(),
            ) },
            statusMessage = null,
            walletUpdatesUnavailable = walletRefreshUnavailable,
            requiresReopen = requiresReopen,
            sendWaitingSeats = native.sendWaitingSeats.map { it.toInt() + 1 },
            postQuantum = native.postQuantum?.let { pq ->
                RoundtablePostQuantum(
                    receivePosition = pq.receivePosition.toInt(),
                    receiveMovedBySeat = pq.receiveMovedBy?.let { it.toInt() + 1 },
                    signsStatefully = pq.signsStatefully,
                    newKey = pq.newKey?.let { RoundtablePostQuantumNewKey.valueOf(it.name) },
                    readOnly = pq.readOnly,
                    sweepWanted = pq.sweepWanted,
                    compromisedSeats = pq.compromisedSeats.map { it.toInt() + 1 },
                )
            },
            walletFreshness = if (walletRefreshFailedAtMs != null) walletFreshness?.stale() else walletFreshness,
            backendHealth = projectedBackendHealth(native.backendHealth),
            publicationRefused = native.publicationRefused, nativePendingWork = work, notificationWork = invitationNotices.work,
            formationProgress = progress,
            tableName = native.tableName, mySeatNumber = mySeat, memberSeats = members,
            walletType = native.walletKind.toApp(), storagePending = native.storagePending || proposalProjectionPending,
        )
    }

    private fun summary(motion: RoundtableSessionMotion, exactObservation: Boolean = false): RoundtableMotionSummary {
        val phase = when (motion.phase) {
            RoundtableSessionMotionPhase.REVIEW_REQUIRED -> RoundtableMotionPhase.REVIEW_REQUIRED
            RoundtableSessionMotionPhase.WAITING_FOR_OTHERS -> RoundtableMotionPhase.WAITING_FOR_OTHERS
            RoundtableSessionMotionPhase.FINALIZING -> RoundtableMotionPhase.FINALIZING
            RoundtableSessionMotionPhase.BROADCAST -> RoundtableMotionPhase.BROADCAST
            RoundtableSessionMotionPhase.CONFIRMED -> RoundtableMotionPhase.CONFIRMED
            RoundtableSessionMotionPhase.CANNOT_COMPLETE, RoundtableSessionMotionPhase.INPUT_ALREADY_SPENT -> RoundtableMotionPhase.CANNOT_COMPLETE
            RoundtableSessionMotionPhase.STOPPED_HERE -> RoundtableMotionPhase.STOPPED_HERE
            RoundtableSessionMotionPhase.DECLINED_HERE -> RoundtableMotionPhase.DECLINED_HERE
            RoundtableSessionMotionPhase.UNKNOWN -> RoundtableMotionPhase.UNKNOWN
        }
        val payment = motion.payment
        val tally = motion.tally?.let { value ->
            val storagePending = mutableCoreSnapshots.value?.storagePending == true
            // An exact native query has its own owner/revision delivery gate.
            // Waiting for the broader screen does not expire that observation.
            // While storage or the screen is pending the status is not current. An
            // approval the engine has on offer stays on offer through that: sending it
            // waits for the table's own turn, the engine takes its own chain reading and
            // repeats every check, and a changed proposal is refused by its fingerprint.
            // A public evidence check may still be requested: its retained native
            // action waits for storage and rechecks the exact held proposal once.
            // Preserve native refusal; observation never starts that check.
            val loadingAtStartup = synchronized(viewLock) {
                if (value.work == RoundtableSessionTallyWorkState.VERIFYING) startupProposalReads?.contains(motion.txid) == true
                else {
                    startupProposalReads?.remove(motion.txid)
                    false
                }
            }
            tallyStatusToApp(if (storagePending || proposalProjectionPending)
                value.copy(projectionPending = value.projectionPending || storagePending || !exactObservation)
                else value, loadingAtStartup)
        }
        return RoundtableMotionSummary(
            id = motion.txid,
            unresolvedCommand = motion.txid in unresolvedProposalCommands,
            localDelivery = selectedProposal?.takeIf { it.motion.txid == motion.txid && it.incarnation == motion.incarnation }
                ?.delivery?.let(::deliveryToApp),
            headerSha256 = motion.headerSha256,
            direction = if (motion.proposedByMe) RoundtableMotionDirection.PROPOSED_BY_YOU else RoundtableMotionDirection.PROPOSED_BY_ANOTHER_MEMBER,
            recipientAddress = payment?.recipient.orEmpty(), amountSats = payment?.amountSat?.toLong() ?: 0,
            feeSats = payment?.feeSat?.toLong() ?: 0, selfTransferSats = payment?.selfTransferSat?.toLong(),
            status = RoundtableMotionStatus(phase, motion.signedByMe, motion.signatures.toInt(), motion.threshold.toInt(),
                motion.txid, motion.confirmations.toInt(), when (motion.phase) {
                    RoundtableSessionMotionPhase.INPUT_ALREADY_SPENT -> RoundtableMotionFailure.INPUT_ALREADY_SPENT
                    RoundtableSessionMotionPhase.CANNOT_COMPLETE -> RoundtableMotionFailure.COMPETING_MOTION
                    else -> null
                },
                musig2 = motion.musig2?.let { m -> RoundtableMusig2Status(m.state, m.approved, m.prepared, m.signatureSaved,
                    m.signatureQueued, m.signatureAccepted) },
                frost = motion.frost?.let { f -> RoundtableFrostStatus(
                    f.state, f.approved, f.prepared, f.signatureSaved,
                    f.signatureQueued, f.signatureAccepted,
                    f.commitmentsReceived.toInt(), f.signaturesReceived.toInt(),
                ) },
                tally = tally,
                nonceCollected = motion.frost?.commitmentsReceived?.toInt() ?: motion.nonceSeats.toInt(),
                nonceRequired = if (mutableCoreSnapshots.value?.walletKind in setOf(RoundtableSessionWalletKind.MUSIG2, RoundtableSessionWalletKind.FROST)) {
                    motion.threshold.toInt()
                } else {
                    0
                },
            ),
            paymentDetailsAvailable = payment != null && motion.details == RoundtableSessionPaymentDetails.AVAILABLE,
            needsReview = motion.needsReview, needsResume = motion.needsResume, incarnation = motion.incarnation.toLong(),
            isPrivateDraft = motion.isPrivateDraft, proposerSeat = motion.proposerSlot?.toInt()?.plus(1),
            dismissedNewActivity = motion.dismissedNewActivity,
            inspectionFacts = payment?.takeIf { motion.details == RoundtableSessionPaymentDetails.AVAILABLE }?.reviewFacts(),
            canApproveAndSign = (tally != null || (mutableCoreSnapshots.value?.storagePending != true && !proposalProjectionPending)) &&
                !requiresReopen && mutableRuntimeState.value != RoundtableRuntimeState.PAUSED &&
                motion.canSign && tally?.approvalAvailable != false && payment != null && reviews.containsKey(motion.txid) &&
                !(refreshPending && lastCoreApproval?.txid == motion.txid),
        )
    }

    private fun proposalPageToApp(page: RoundtableSessionProposalPage) = synchronized(viewLock) {
        RoundtableProposalPage(page.motions.map(::summary), page.nextCursor, page.revision.toLong())
    }
    private fun proposalOverviewToApp(value: RoundtableSessionProposalOverview) = RoundtableProposalOverview(
        value.totalCurrent.toInt(), value.needsReview.toInt(), value.needsResume.toInt(), value.needsAttention.toInt(),
        value.attention.map(::summary), value.revision.toLong(), value.backfillPending,
        RoundtableProposalNotices(value.notices.unread.toLong(), value.notices.highWater.toLong(), value.notices.details.map {
            RoundtableProposalClosureNotice(it.sequence.toLong(), it.txid, it.amountSat?.toLong(), it.recipient,
                closureReasonToApp(it.reason), it.decliningSlots.map { slot -> slot.toInt() + 1 })
        }))
    private fun closureReasonToApp(reason: RoundtableSessionClosureReason) = when (reason) {
        RoundtableSessionClosureReason.DECLINED -> RoundtableProposalClosureReason.DECLINED
        RoundtableSessionClosureReason.STOPPED_HERE -> RoundtableProposalClosureReason.STOPPED_HERE
    }
    private fun broadcastAttemptToApp(value: RoundtableSessionBroadcastAttempt) = RoundtableBroadcastAttempt(
        attemptedAt = value.attemptedAt?.toLong(),
        result = when (value.result) {
            RoundtableSessionBroadcastResult.PENDING -> RoundtableBroadcastResult.PENDING
            RoundtableSessionBroadcastResult.ACCEPTED -> RoundtableBroadcastResult.ACCEPTED
            RoundtableSessionBroadcastResult.REJECTED -> RoundtableBroadcastResult.REJECTED
            RoundtableSessionBroadcastResult.UNKNOWN -> RoundtableBroadcastResult.UNKNOWN
        },
        reason = value.reason?.let { reason -> when (reason) {
            RoundtableSessionBroadcastRejectReason.NON_FINAL -> RoundtableBroadcastRejectReason.NON_FINAL
            RoundtableSessionBroadcastRejectReason.FEE_POLICY -> RoundtableBroadcastRejectReason.FEE_POLICY
            RoundtableSessionBroadcastRejectReason.INPUTS_UNAVAILABLE -> RoundtableBroadcastRejectReason.INPUTS_UNAVAILABLE
            RoundtableSessionBroadcastRejectReason.OTHER -> RoundtableBroadcastRejectReason.OTHER
        } },
        priorPossiblySent = value.priorPossiblySent,
    )
    private fun deliveryToApp(delivery: RoundtableSessionPaymentDelivery) = RoundtablePaymentDelivery(
        kind = when (delivery.kind) {
            RoundtableSessionPaymentDeliveryKind.CONTRIBUTION -> RoundtablePaymentDeliveryKind.CONTRIBUTION
            RoundtableSessionPaymentDeliveryKind.DECLINE -> RoundtablePaymentDeliveryKind.DECLINE
        },
        phase = when (delivery.phase) {
            RoundtableSessionPaymentDeliveryPhase.UNAVAILABLE -> RoundtablePaymentDeliveryPhase.UNAVAILABLE
            RoundtableSessionPaymentDeliveryPhase.PREPARING -> RoundtablePaymentDeliveryPhase.PREPARING
            RoundtableSessionPaymentDeliveryPhase.SHARING -> RoundtablePaymentDeliveryPhase.SHARING
            RoundtableSessionPaymentDeliveryPhase.SHARED -> RoundtablePaymentDeliveryPhase.SHARED
            RoundtableSessionPaymentDeliveryPhase.CHECKING -> RoundtablePaymentDeliveryPhase.CHECKING
            RoundtableSessionPaymentDeliveryPhase.CHECKED -> RoundtablePaymentDeliveryPhase.CHECKED
        }, relayCount = delivery.relayCount.toInt(), minimumAcknowledgedRelays = delivery.minimumAcknowledgedRelays.toInt(),
        requiredMessages = delivery.requiredMessages.toInt(), handedOffMessages = delivery.handedOffMessages.toInt(),
        workActive = delivery.workActive)

    private fun proposalDetailToApp(value: RoundtableSessionProposalDetail, exactObservation: Boolean = false): RoundtableMotionDetail {
        val storageReady = mutableCoreSnapshots.value?.storagePending != true && !proposalProjectionPending
        val review = reviews[value.motion.txid]
        val retained = review?.detail
        val nativeAuthority = value.authorityFingerprint?.takeIf { it.isNotEmpty() }
        val retainedAuthority = retained?.authorityFingerprint?.takeIf { it.isNotEmpty() }
        // Empty native fingerprint is UnknownInput on a re-read, not a new exact
        // review. Keep the retained handle current so Decline/Sign stay offered.
        val authorityCurrent = when {
            retainedAuthority == null -> false
            nativeAuthority == null -> true
            else -> retainedAuthority == nativeAuthority
        }
        return RoundtableMotionDetail(
            summary(value.motion, exactObservation).let { it.copy(canApproveAndSign = it.canApproveAndSign && authorityCurrent) },
            review?.payment?.reviewFacts(), value.incarnation.toLong(), value.lifecycleGeneration.toLong(),
            retained?.authorityFingerprint.takeIf { authorityCurrent },
            value.memberDecisions.map { member -> RoundtableProposalMemberDecision(member.slot.toInt() + 1,
                when (member.ownContribution) {
                    RoundtableSessionOwnContribution.NONE -> RoundtableOwnContribution.NONE
                    RoundtableSessionOwnContribution.PARTIAL -> RoundtableOwnContribution.PARTIAL
                    RoundtableSessionOwnContribution.COMPLETE -> RoundtableOwnContribution.COMPLETE
                    RoundtableSessionOwnContribution.UNKNOWN -> RoundtableOwnContribution.UNKNOWN
                }, member.declined, member.preparationReceived) },
            // Like the Tally approval offer, Decline is bound to the retained review.
            // Its recorded command settles storage and checks eligibility again.
            value.canDecline && authorityCurrent && (storageReady || value.motion.tally != null),
            value.canDiscard && authorityCurrent && storageReady, value.canResume && authorityCurrent && storageReady,
            value.visible, value.pauseGeneration.toLong(), value.overlapCount.toInt(), value.overlapFingerprint,
            value.overlaps.map(::summary), value.delivery?.let(::deliveryToApp),
            value.closureReason?.let(::closureReasonToApp), reviewChanged = review != null && !authorityCurrent,
            lastBroadcastAttempt = value.lastBroadcastAttempt?.let(::broadcastAttemptToApp),
            dismissed = value.dismissed,
            dismissedNewActivity = value.dismissedNewActivity,
            comments = value.comments.map { note -> RoundtableProposalComment(note.seat.toInt(), note.text) },
            // Exact local stop eligibility does not depend on a broader screen
            // refresh. Its retained command waits for storage and rechecks the
            // original payment/deadline before mutating; it never grants consent.
            canStopWork = value.canStopWork && (storageReady || exactObservation))
    }

    private fun RoundtableSessionPayment.reviewFacts() = RoundtableMotionReviewFacts(
        totalInputSat.toLong(), changeSat.toLong(), maximumFinalizedVbytes.toLong(), maximumFeeRateSatPerKwu.toLong(), explicitlyRbf, absoluteLockTime.toLong(),
    )
    private fun closeSession() {
        val closing = synchronized(lifecycleLock) {
            visibleExecutionGeneration++
            session.also {
                // Detach before releasing the lifecycle lock, preventing a simultaneous UI
                // return from granting fresh authority to the session being closed.
                session = null
                it?.revokeVisibleExecution()
                it?.revokeExecution()
            }
        }
        synchronized(viewLock) {
            advanceReviewNavigation()
            reviews.values.forEach { it.close() }
            reviews.clear()
            preparedReview = null
            walletFreshness = walletFreshness?.stale()?.copy(revision = 0u)
            proposalOverview = null
            unresolvedProposalCommands = emptySet()
            startupProposalReads = null
            proposalProjectionPending = false
            proposalRereadGeneration = null
            proposalObservedRevision = null
            selectedProposal = null
            closing?.close()
            memberInvitation = null
            requiresReopen = false
            // A reopened native session starts its own monotonic revision sequence.
            mutableCoreSnapshots.value = null
            sentLooks.clear()
        }
    }
    private fun requireSession(): V3RoundtableSession {
        checkAvailable()
        check(!requiresReopen && mutableRuntimeState.value != RoundtableRuntimeState.PAUSED) { "Reopen the table before another protocol action" }
        return checkNotNull(session) { "Open a table first" }
    }
    private fun endpoint() = checkNotNull(configuration.electrumEndpoint) { "Configure the Bitcoin backend" }
    private fun currentWalletPollMillis() = walletPollMillis
    private fun priorityWork() = selectedForDisplay || mutableSnapshots.value.pendingWork.requiresExecution
    private suspend fun <T> scheduledRelay(
        kind: String = "relay",
        standaloneAdmission: Mutex? = null,
        action: suspend (RoundtableOperationContext) -> T,
    ): T {
        val context = factory.newOperation("worker.$kind").let { it.copy(rootOperationId = it.operationId) }
        logHost("worker.queued", "Relay work queued", context)
        val execute: suspend () -> T = {
            logHost("worker.started", "Relay work started", context)
            try { action(context).also { logHost("worker.completed", "Relay work completed", context) } }
            catch (failure: Exception) {
                if (failure !is kotlinx.coroutines.CancellationException) logHost("worker.failed", "Relay work failed (${roundtableWorkerFailureCode(failure)})", context)
                throw failure
            }
        }
        return if (scheduler != null) scheduler.relay(tableId, priorityWork(), execute)
            else if (standaloneAdmission != null) standaloneAdmission.withLock { execute() }
            else execute()
    }
    private fun logHost(event: String, message: String, context: RoundtableOperationContext? = null) {
        runCatching { factory.hostEvent(event, message, mutableCoreSnapshots.value?.walletId, context) }
    }
    private suspend fun <T> scheduledBitcoin(
        kind: String,
        context: RoundtableOperationContext = factory.newOperation("worker.$kind"),
        action: suspend (RoundtableOperationContext) -> T,
    ): T {
        // Allocate before admission and carry the same immutable identity through queue and work.
        val linked = context.copy(rootOperationId = context.rootOperationId ?: context.operationId)
        logHost("worker.queued", "Bitcoin work queued", linked)
        val execute: suspend () -> T = {
            logHost("worker.started", "Bitcoin work started", linked)
            try {
                action(linked).also { logHost("worker.completed", "Bitcoin work completed", linked) }
            } catch (failure: Exception) {
                if (failure !is kotlinx.coroutines.CancellationException) {
                    if ((kind == "wallet" || kind == "chain") && roundtableExecutionStatus(failure) == RoundtableExecutionStatus.DEFERRED)
                        logHost("worker.deferred", "$kind work deferred (execution.DEFERRED)", linked)
                    else logHost("worker.failed", "Bitcoin work failed (${roundtableWorkerFailureCode(failure)})", linked)
                }
                throw failure
            }
        }
        val role = when (kind) {
            "wallet", "refresh", "recovery_scan", "prepare" -> RoundtableWorkScheduler.BitcoinRole.BULK
            "chain", "proposal_command", "approve", "resume" -> RoundtableWorkScheduler.BitcoinRole.EVIDENCE
            else -> error("Bitcoin work requires an explicit admission role: $kind")
        }
        val priority = if (kind == "wallet") selectedForDisplay else priorityWork()
        return if (scheduler == null) execute() else scheduler.bitcoin(tableId, role, priority, execute)
    }
    private fun now() = clockSeconds().also { check(it > 0) }.toULong()
    private fun checkAvailable() {
        if (mutableSnapshots.value is RoundtableSnapshot.Opening) throw BrowserException.Execution(
            BrowserExecutionStatus.DEFERRED, "Saved table opening is still pending")
        (mutableSnapshots.value as? RoundtableSnapshot.Unavailable)?.let { throw RoundtableStorageUnavailable(it.reason) }
    }
    private fun publishUnavailable(failure: Exception) = synchronized(viewLock) {
        if (roundtableExecutionStatus(failure) == RoundtableExecutionStatus.DEFERRED && openingProjection != null) {
            openingProjection = openingProjection?.copy(waiting = false)
            mutableRuntimeState.value = RoundtableRuntimeState.STOPPED
            mutablePauseReason.value = null
            renderCached()
            return@synchronized
        }
        openingProjection = null
        storageBlocked = true
        reviews.values.forEach { runCatching { it.close() } }
        reviews.clear()
        mutableCoreSnapshots.value = null
        val unavailable = RoundtableSnapshot.Unavailable(
            (failure as? RoundtableStorageUnavailable)?.reason ?: RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE,
        )
        committedProjection = Triple(null, unavailable, committedProjection.third)
        mutableSnapshots.value = unavailable
        mutableRuntimeState.value = RoundtableRuntimeState.STOPPED
        mutablePauseReason.value = null
    }
    private suspend fun <T> command(allowUnavailable: Boolean = false, effectful: Boolean = true, wake: Set<WakeReason> = setOf(WakeReason.PROTOCOL, WakeReason.INVITATION, WakeReason.PROJECTION), bitcoinKind: String? = null, parentOperation: RoundtableOperationContext? = null, access: WalletAccess = WalletAccess.EXCLUSIVE, action: suspend (RoundtableOperationContext?) -> T): T {
        // A command requested against advisory opening facts must not wait in the
        // queue and acquire authority from a subsequently opened owner.
        if (!allowUnavailable && mutableSnapshots.value is RoundtableSnapshot.Opening) checkAvailable()
        val admittedGeneration = generation.get()
        val context = bitcoinKind?.let { kind ->
            factory.newOperation("user.$kind", parentOperation?.operationId, parentOperation?.rootOperationId ?: parentOperation?.operationId)
        }?.let { it.copy(rootOperationId = it.rootOperationId ?: it.operationId) }
        return withContext(dispatcher) {
        // Opening a proposal has its own retained job that drains a pending local save.
        // Waiting for unrelated background turns here can keep that job from ever starting.
        if (effectful && access != WalletAccess.REVIEW) awaitTurn()
        commands.withLock(access) {
            if (effectful) check(!retiring) { "This table is closing" }
            // Every effectful command is fenced after its command wait, including local
            // signing-state changes. Native begin adds the atomic fence.
            if (effectful && !allowUnavailable) check(!retiring && generation.get() == admittedGeneration) {
                "This table command is no longer current"
            }
            if (!allowUnavailable) checkAvailable()
            val execute: suspend () -> T = {
                if (effectful) check(!retiring) { "This table is closing" }
                if (effectful && !allowUnavailable) check(!retiring && generation.get() == admittedGeneration) {
                    "This table command is no longer current"
                }
                try { action(context) } catch (failure: RoundtableStorageUnavailable) { publishUnavailable(failure); throw failure }
            }
            // A queued role waiter holds only this command mutex, never a native lock.
            val result = if (bitcoinKind == null) execute()
                else scheduledBitcoin(bitcoinKind, checkNotNull(context)) { execute() }
            wakeWorkers(*wake.toTypedArray())
            result
        }
        }
    }
    /**
     * Holds a person's action until the table's own turn is over: stored ([stored]) and read
     * back ([queueWorkerProjection]).
     *
     * While every turn withdrew the screen's actions, nothing could be pressed during one, and
     * so no action met a turn half done. An action that does can be refused or run out of time
     * (a payment's preparation did, two times in four, once the buttons stayed). The buttons
     * stay now, and the action waits instead, where no one sees it: outside the command lock,
     * which the reading back needs. Only the turns the screen no longer shows are waited for;
     * one it does show has withdrawn its actions as before. A table that is never quiet is
     * not waited for beyond [TURN_WAIT_MILLIS]; the action then goes ahead as it would have.
     */
    private suspend fun awaitTurn() {
        // A retained browser wallet is revalidated after its worker has drained. No queued
        // screen reread can progress until that verification lets the worker start again.
        if (retainWalletsInBackground && turnsStoring.get() == 0 &&
            synchronized(lifecycleLock) { worker?.isActive != true }) return
        withTimeoutOrNull(TURN_WAIT_MILLIS) {
            while (turnsStoring.get() > 0 || synchronized(viewLock) { proposalRereadGeneration == generation.get() }) {
                delay(TURN_WAIT_STEP_MILLIS)
            }
        }
    }

    private fun wakeWorkers(vararg reasons: WakeReason = WakeReason.entries.toTypedArray()) {
        reasons.forEach { reason -> when (reason) {
            WakeReason.PROTOCOL -> { relayWake.trySend(Unit); signingWake.trySend(Unit); publicInboxWake.trySend(Unit) }
            WakeReason.EVIDENCE -> chainWake.trySend(Unit)
            WakeReason.WALLET -> walletWake.trySend(Unit)
            WakeReason.INVITATION -> invitationWake.trySend(Unit)
            WakeReason.PROJECTION -> proposalBackfillWake.trySend(Unit)
        } }
    }
    private fun welcome(): RoundtableSnapshot.Welcome {
        val ready = retainedCancellations.isEmpty() || freshSetup
        val selected = memberInvitation?.takeIf { it.canceled && !it.certified }?.contextFingerprint
            ?: homeCancellationContext?.takeIf(retainedCancellations::containsKey)
            ?: retainedCancellations.keys.singleOrNull()
        return RoundtableSnapshot.Welcome("", true, if (ready) proposedWalletRelays.toList() else null,
            retainedCancellations.values.map(::cancellation), invitationNotices.work, combinedWork(RoundtablePendingWork()), invitationNotices.work,
            freshSetupReady = ready, setupCancellationContext = if (ready) null else selected)
    }

    private fun projectedBackendHealth(health: RoundtableSessionBackendHealth): RoundtableBackendHealth {
        if (health != RoundtableSessionBackendHealth.UNAVAILABLE) {
            backendUnavailableAtMs = null
            return when (health) {
                RoundtableSessionBackendHealth.NOT_CONFIGURED -> RoundtableBackendHealth.NOT_CONFIGURED
                RoundtableSessionBackendHealth.UNKNOWN -> RoundtableBackendHealth.UNKNOWN
                RoundtableSessionBackendHealth.READY -> RoundtableBackendHealth.READY
                RoundtableSessionBackendHealth.UNAVAILABLE -> RoundtableBackendHealth.UNAVAILABLE
            }
        }
        val nowMs = System.nanoTime() / 1_000_000L
        backendUnavailableAtMs = backendUnavailableAtMs ?: nowMs
        return if (nowMs - backendUnavailableAtMs!! >= connectivityGraceMillis) {
            RoundtableBackendHealth.UNAVAILABLE
        } else {
            RoundtableBackendHealth.UNKNOWN
        }
    }

    private suspend fun <T> withElectrumOperation(trigger: String, action: suspend (RoundtableOperationContext) -> T): T {
        val context = factory.newOperation(trigger).let { it.copy(rootOperationId = it.operationId) }
        // Native readiness may retry before protected begin. Once invoked, the enclosing
        // prepare/sign/resume operation is never replayed by the host.
        return try { action(context) }
        catch (failure: Exception) {
            if (roundtableOperationFailure(failure) == RoundtableOperationFailure.Electrum) throw WalletServerUnreachable()
            throw failure
        }
    }
}

/** Generated API types stop at this adapter; common UI receives typed values. */
internal fun tallyStatusToApp(value: RoundtableSessionTallyStatus, loadingAtStartup: Boolean = false): RoundtableTallyStatus {
    val draft = value.draft?.let { raw -> RoundtableTallyReadiness.entries.firstOrNull { it.name == raw.name } ?: RoundtableTallyReadiness.UNKNOWN }
    val sessions = value.sessions.map { s -> RoundtableTallySession(
        s.manifest, s.proposer.toInt() + 1,
        RoundtableTallyWorkState.entries.firstOrNull { it.name == s.state.name } ?: RoundtableTallyWorkState.UNKNOWN,
        s.groups.map { g -> RoundtableTallyGroup(g.members, g.verified, g.blocked, g.unknown) },
        s.authors.map { a -> RoundtableTallyAuthor(a.owner.toInt() + 1, a.unavailable, a.unknown,
            a.reasons.map { raw -> RoundtableTallyReason.entries.firstOrNull { it.name == raw.name } ?: RoundtableTallyReason.UNKNOWN }) },
    ) }
    val supported = RoundtableTallyWorkState.entries.any { it.name == value.work.name } &&
        value.sessions.all { raw -> RoundtableTallyWorkState.entries.any { it.name == raw.state.name } } &&
        RoundtableTallyRepairState.entries.any { it.name == value.repair.state.name } &&
        draft != RoundtableTallyReadiness.UNKNOWN && sessions.none { s -> s.authors.any { a -> RoundtableTallyReason.UNKNOWN in a.reasons } }
    return RoundtableTallyStatus(
        value.revision, value.projectionPending, draft,
        RoundtableTallyWorkState.entries.firstOrNull { it.name == value.work.name } ?: RoundtableTallyWorkState.UNKNOWN,
        value.approved, value.prepared, value.signatureSaved, value.signatureQueued, value.signatureAccepted,
        value.completionKnown, value.inputs.toInt(), value.threshold.toInt(), value.displayManifest, value.displayGroup,
        // The engine keeps an approval on offer while only its chain reading has run out
        // (projectionPending). The approval takes a reading of its own, so pass the offer on.
        value.signatures.toInt(), value.canApprove && supported,
        value.canCheckSavedSignatures && supported, sessions,
        RoundtableTallyRepairStatus(RoundtableTallyRepairState.entries.firstOrNull { it.name == value.repair.state.name } ?: RoundtableTallyRepairState.UNKNOWN, value.repair.evidence.toInt()),
        canReviewReplacement = value.canReviewReplacement && supported && !value.projectionPending && !value.completionKnown && value.work == RoundtableSessionTallyWorkState.BLOCKED,
        loadingAtStartup = loadingAtStartup,
    )
}

/** How long a worker's turn waits to see the table store what the turn gave it before the save
 * is shown as one: a second, asked at the pace the loops keep for a pending save. An ordinary
 * save answers within a tenth of that; one that falls beside a wallet refresh took about
 * 0.6 s in a browser on a laptop. A save still unanswered after a second is worth showing. */
private const val STORED_POLL_MILLIS = 25L
/** How many payments [V3RoundtableRepository] remembers for the wallet's look when one is sent. */
private const val SENT_LOOK_MEMORY = 32
private const val STORED_POLLS = 40

/** How long a person's action waits for the table's own turn to be over, looking every few
 * milliseconds: two seconds, several turns of a working table. */
private const val TURN_WAIT_MILLIS = 2_000L
private const val TURN_WAIT_STEP_MILLIS = 5L

internal const val SAVING_WALLET_NOTICE = "Saving wallet progress. Actions will be available shortly."

private enum class WalletAccess { EXCLUSIVE, SCAN, REVIEW }

/** An address scan can overlap an exact proposal review or the local recovery checklist read.
 * Signing, checklist writes and close wait for both. Acquire the scan lock first so a waiting
 * mutation cannot hold the review lock while a scan is running. */
private class WalletCommandLocks {
    private val scan = Mutex()
    private val review = Mutex()

    suspend inline fun <T> withLock(access: WalletAccess = WalletAccess.EXCLUSIVE, action: () -> T): T =
        when (access) {
            WalletAccess.SCAN -> scan.withLock { action() }
            WalletAccess.REVIEW -> review.withLock { action() }
            WalletAccess.EXCLUSIVE -> scan.withLock { review.withLock { action() } }
        }
}

/** A table's state without the engine's own bookkeeping: its count of turns, and the times at
 * which it next means to wake or to try a relay again. Two states equal in this show a person
 * the same table. */
private fun RoundtableSessionSnapshot.withoutBookkeeping() = copy(
    revision = 0uL, relayRetryAt = null, execution = execution.copy(nextWakeUnix = null), work = work.copy(retryAt = null))

/** What of a payment a reading of its coins bears on: which payment it is, how far it has got,
 * how many have signed, and whether it waits to be resumed. Not its readiness to be signed or a
 * MuSig2 or FROST payment's signing status, which move without the chain's doing. */
private fun evidenceFacts(motion: RoundtableSessionMotion) =
    listOf(motion.txid, motion.incarnation, motion.phase, motion.signatures, motion.needsResume)

/** A payment still on its way to being sent, or whose state is not known. */
private val OPEN_PAYMENT_PHASES = setOf(
    RoundtableSessionMotionPhase.REVIEW_REQUIRED, RoundtableSessionMotionPhase.WAITING_FOR_OTHERS,
    RoundtableSessionMotionPhase.FINALIZING, RoundtableSessionMotionPhase.UNKNOWN,
)
