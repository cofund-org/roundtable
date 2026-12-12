/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(ExperimentalAtomicApi::class)
package org.roundtable

import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** One process owner of invitation consent and retained journal delivery, across all tables. */
internal class RoundtableInvitationOwner(
    private val factory: V3RoundtableSessionFactory,
    private val scope: CoroutineScope,
    private val scheduler: RoundtableWorkScheduler = RoundtableWorkScheduler(),
    private val clockSeconds: () -> Long = { hostEpochMillis() / 1_000L },
    private val dispatcher: CoroutineDispatcher = hostIoDispatcher,
    monotonicMillis: () -> Long = { hostMonotonicNanos() / 1_000_000 },
    checkDeadlineWait: suspend (Long) -> Unit = { delay(it) },
) {
    private val commands = Mutex()
    private val imports = Mutex()
    private val lifecycleLock = Any()
    private val generation = AtomicLong(0L)
    private val reviewGeneration = AtomicLong(0L)
    private val wake = Channel<Unit>(Channel.CONFLATED)
    private val generations = mutableSetOf<Job>()
    private var worker: Job? = null
    private var commandOwner: Job? = null // canceled before draining a retained command
    private var decisionOpening: Job? = null // original caller during journal construction
    private var opening: Job? = null // guarded by lifecycleLock; drained before source lend ends
    private var closed = false // permanent workspace disposal, not backgrounding
    @Volatile private var decisions: V3InvitationDecisions? = null
    @Volatile private var review: V3InvitationReview? = null
    private var eligible = false
    @Volatile private var uiVisible = false
    private val checks = RoundtableInvitationChecks(scope, clockSeconds, monotonicMillis, checkDeadlineWait)
    private var reviewProjection: V3InvitationState?
        get() = checks.value
        set(value) { checks.update(value) }
    private val mutableNotices = MutableStateFlow(V3InvitationNotices())
    private val mutableUnavailable = MutableStateFlow(false)
    private val mutableSaving = MutableStateFlow(false)
    private val mutableUncertain = MutableStateFlow(false)
    val reviewState: StateFlow<V3InvitationState?> = checks.states
    val notices: StateFlow<V3InvitationNotices> = mutableNotices.asStateFlow()
    val unavailable: StateFlow<Boolean> = mutableUnavailable.asStateFlow()
    val saving: StateFlow<Boolean> = mutableSaving.asStateFlow()
    val decisionUncertain: StateFlow<Boolean> = mutableUncertain.asStateFlow()

    /** Loads local authority only. The workspace, never this owner, chooses an installation target. */
    suspend fun resume() = command {
        try {
            loadDecisions()
            decisions?.let { owner ->
                if (decisionEligible()) review?.let { reviewProjection = owner.reconcile(it, now()); mutableUncertain.value = false }
                mutableNotices.value = owner.notifications()
            }
            mutableUnavailable.value = false
        } catch (failure: Exception) {
            pauseProjection()
            throw failure
        }
    }

    suspend fun pendingAcceptance(): V3PendingAcceptance? = command {
        loadDecisions()
        decisions?.pendingAcceptance()
    }

    suspend fun openReview(fileDescriptor: Int): InvitationAdmission {
        val ticket = reviewGeneration.load()
        return withContext(dispatcher) {
            imports.withLock {
                val openingOwner = currentCoroutineContext().job
                synchronized(lifecycleLock) {
                    if (closed) return@withLock InvitationAdmission.Invalid("This workspace is closed")
                    opening = openingOwner
                }
                try {
                    val opened = try { factory.openInvitation(fileDescriptor) }
                    catch (cancelled: CancellationException) { throw cancelled }
                    catch (failure: Exception) { return@withLock invitationOpenFailure(failure) }
                    var keep = false
                    try {
                        commands.withLock admission@ {
                            currentCoroutineContext().ensureActive()
                            if (ticket != reviewGeneration.load()) return@admission InvitationAdmission.Invalid("This invitation opening is no longer current")
                            val current = review
                            if (current != null) return@admission if (current.attachmentDigest == opened.attachmentDigest) InvitationAdmission.Valid
                                else InvitationAdmission.Invalid("Finish or close the current invitation first")
                            loadDecisions()
                            val state = if (decisionEligible()) decisions?.reconcile(opened, now()) ?: opened.snapshot() else opened.snapshot()
                            synchronized(lifecycleLock) {
                                check(!closed && ticket == reviewGeneration.load()) { "This invitation opening is no longer current" }
                                review = opened; applyAuthorityLocked()
                            }
                            keep = true
                            checks.attach(state)
                            synchronized(lifecycleLock) { startVisibleCheckLocked() }
                            mutableUncertain.value = false
                            mutableUnavailable.value = false
                            refreshNotices()
                            wake.trySend(Unit)
                            InvitationAdmission.Valid
                        }
                    } catch (cancelled: CancellationException) { throw cancelled }
                    catch (failure: Exception) { invitationOpenFailure(failure) }
                    finally { if (!keep) opened.close() }
                } finally {
                    synchronized(lifecycleLock) { if (opening === openingOwner) opening = null }
                }
            }
        }
    }

    suspend fun accept(reviewId: String, initialMemberName: String?): V3InvitationState = decide(reviewId) { owner, current ->
        require(initialMemberNameProblem(initialMemberName) == null)
        owner.acceptNamed(current, initialMemberName, now())
    }

    suspend fun reject(reviewId: String): V3InvitationState = decide(reviewId) { owner, current -> owner.reject(current, now()) }

    private suspend fun decide(reviewId: String, decision: suspend (V3InvitationDecisions, V3InvitationReview) -> V3InvitationState): V3InvitationState = command(effectful = true) {
        val current = requireReview(reviewId)
        mutableSaving.value = true
        reviewGeneration.incrementAndFetch()
        try {
            val owner = owner()
            val reconciled = owner.reconcile(current, now())
            reviewProjection = reconciled
            if (reconciled.facts.status == RoundtableInvitationReviewStatus.CANCELED) return@command reconciled
            val result = decision(owner, current)
            reviewProjection = result
            refreshNotices()
            result
        } catch (cancelled: CancellationException) {
            mutableUncertain.value = true
            throw cancelled
        } catch (failure: Exception) {
            mutableUncertain.value = true
            runCatching { decisions?.close() }
            decisions = null
            try {
                reviewProjection = owner().reconcile(current, now())
                mutableUncertain.value = false
                refreshNotices()
            } catch (_: Exception) { mutableUnavailable.value = true }
            throw failure
        } finally { mutableSaving.value = false; wake.trySend(Unit) }
    }

    suspend fun completeAcceptance(target: V3RoundtableSessionTarget, decisionId: String): V3RoundtableSession = command(effectful = true) {
        try { owner().completeAcceptance(target, decisionId, now()) }
        finally {
            runCatching { review?.let { reviewProjection = owner().reconcile(it, now()) }; refreshNotices() }
            wake.trySend(Unit)
        }
    }

    suspend fun closeReview(reviewId: String) = command {
        check(reviewProjection?.facts?.reviewId == reviewId && !mutableSaving.value)
        reviewGeneration.incrementAndFetch()
        review?.close()
        review = null
        reviewProjection = null
        mutableUncertain.value = false
    }

    suspend fun registerSession(session: V3RoundtableSession) = command { owner().registerSession(session, now()); refreshNotices() }
    suspend fun reconcileSession(session: V3RoundtableSession) = command { owner().reconcileSession(session, now()); refreshNotices() }
    suspend fun retire(session: V3RoundtableSession): V3RetirementReceipt = command(effectful = true) {
        owner().retire(session, now()).also { refreshNotices(); wake.trySend(Unit) }
    }
    suspend fun retry(contextFingerprint: String) = command(effectful = true) {
        mutableNotices.value = owner().retryNotifications(contextFingerprint, now())
        wake.trySend(Unit)
    }

    fun onUiVisibilityChanged(visible: Boolean) = synchronized(lifecycleLock) {
        if (uiVisible != visible) {
            uiVisible = visible
            if (visible) startVisibleCheckLocked() else checks.pause()
            applyAuthorityLocked(); wake.trySend(Unit)
        }
    }

    /** The workspace calls this before waiting for an older lifecycle drain; no authority is granted. */
    fun beginVisibleActivation(visible: Boolean) = synchronized(lifecycleLock) {
        if (visible && !mutableSaving.value && !mutableUncertain.value) review?.let { checks.activate(it, retry = checks.canRetry, startNative = false) }
    }

    private fun startVisibleCheckLocked() {
        if (eligible && uiVisible && !mutableSaving.value && !mutableUncertain.value) review?.let {
            checks.activate(it)
            checks.ensureStarted(it)
        }
    }

    fun networkHint() = synchronized(lifecycleLock) {
        if (eligible && uiVisible && !mutableSaving.value && !mutableUncertain.value && checks.canRetry) {
            review?.let { checks.activate(it, retry = true) }
        }
        if (worker?.isActive == true) wake.trySend(Unit)
        Unit
    }

    /** Legal owner adoption may precede local recovery; it does not start a relay worker. */
    fun adoptExecution() = synchronized(lifecycleLock) {
        check(!closed) { "The invitation workspace is closed" }
        if (!eligible) { eligible = true; generation.incrementAndFetch() }
        startVisibleCheckLocked()
        applyAuthorityLocked()
    }

    fun onForeground() = synchronized(lifecycleLock) {
        adoptExecution()
        if (worker?.isActive == true) return@synchronized
        val token = generation.load()
        applyAuthorityLocked()
        generations.removeAll { it.isCompleted }
        val retiring = generations.toList()
        worker = scope.launch(dispatcher) {
            retiring.joinAll()
            try {
                resume()
                command { if (decisionEligible()) decisions?.let { mutableNotices.value = it.resumeNotifications(now()) } }
                while (currentCoroutineContext().isActive && generation.load() == token) {
                    wake.tryReceive()
                    try { drive() }
                    catch (local: Exception) {
                        val status = roundtableExecutionStatus(local) ?: throw local
                        if (status == RoundtableExecutionStatus.NEEDS_RECONCILE) throw local
                        if (status == RoundtableExecutionStatus.CANCELED && generation.load() != token) return@launch
                        // Admission/deadline/budget refusal is local; retain connectivity and consent facts.
                    }
                    val execution = mutableNotices.value.work.execution
                    val deadline = listOfNotNull(execution.nextWakeUnix, execution.serviceDeadlineUnix,
                        mutableNotices.value.work.retryAtSeconds).minOrNull()
                    val observing = uiVisible && review != null && reviewProjection?.facts?.status !in setOf(
                        RoundtableInvitationReviewStatus.CANCELED, RoundtableInvitationReviewStatus.CLOSED)
                    val waitMillis = when {
                        observing -> 1_000L
                        (uiVisible || execution.serviceEligible) && execution.relayActive -> 100L
                        deadline != null -> ((deadline - clockSeconds()).coerceAtLeast(1) * 1_000).coerceAtMost(60_000)
                        else -> null
                    }
                    if (waitMillis == null) wake.receive() else withTimeoutOrNull(waitMillis) { wake.receive() }
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { synchronized(lifecycleLock) {
                if (generation.load() == token) { worker = null; pauseProjection() }
            } }
        }.also { generations.add(it) }
    }

    /** Native borrowing and journal handoff are serialized by commands, including network turns. */
    suspend fun drive() = withContext(dispatcher) {
        val admitted = generation.load()
        scheduler.relay(JOURNAL_OWNER, priority = mutableNotices.value.work.execution.serviceEligible) {
            command {
                if (generation.load() != admitted) return@command
                refreshNotices()
                val execution = mutableNotices.value.work.execution
                val active = execution.serviceEligible && (execution.serviceDeadlineUnix?.let { it > clockSeconds() } != false)
                if (!decisionEligible() || (!uiVisible && !active)) return@command
                review?.takeIf { uiVisible && !mutableSaving.value && !mutableUncertain.value }?.let { current ->
                    val before = reviewProjection ?: return@let
                    if (before.facts.requiresReopen) return@let
                    try {
                        checks.ensureStarted(current)
                        val observed = current.observe(now())
                        // Publish verified refusal before attempting its durable retention.
                        checks.update(observed)
                        if (observed.facts.status == RoundtableInvitationReviewStatus.CANCELED && !observed.durable) {
                            try { checks.update(owner().persistObservation(current, now())) }
                            catch (failure: Exception) { mutableUncertain.value = true; throw failure }
                        }
                    } catch (cancelled: CancellationException) { throw cancelled }
                    catch (failure: Exception) { checks.fail(before.facts.reviewId, before.facts.check.episodeId, failure) }
                }
                decisions?.let { mutableNotices.value = it.driveNotifications(now()) }
            }
        }
    }

    fun onBackground() {
        checks.pause()
        val (token, retiring) = stopWorkers()
        scope.launch(dispatcher) { finishStop(token, retiring) }
    }

    suspend fun stopAndDrain() {
        val (token, retiring) = stopWorkers()
        withContext(dispatcher) { finishStop(token, retiring) }
    }

    /** Permanent disposal also owns an external caller's pending attachment read. */
    suspend fun shutdown() = withContext(NonCancellable + dispatcher) {
        val retiringOpen = synchronized(lifecycleLock) {
            closed = true
            reviewGeneration.incrementAndFetch()
            opening
        }
        retiringOpen?.cancel(CancellationException("The invitation workspace is closing"))
        val (token, retiring) = stopWorkers()
        imports.withLock {
            finishStop(token, retiring)
            commands.withLock {
                review?.close()
                review = null
                reviewProjection = null
            }
        }
    }

    private fun stopWorkers(): Pair<Long, List<Job>> = synchronized(lifecycleLock) {
        eligible = false
        review?.revokeExecution()
        decisions?.revokeExecution()
        val token = generation.incrementAndFetch()
        decisionOpening?.cancel(CancellationException("Invitation work is suspended"))
        commandOwner?.cancel(CancellationException("Invitation work is suspended"))
        generations.forEach { it.cancel() }
        worker = null
        token to generations.toList()
    }

    private suspend fun finishStop(token: Long, retiring: List<Job>) {
        retiring.joinAll()
        commands.withLock {
            if (generation.load() != token) return@withLock
            review?.pauseObservation()
            val closing = decisions
            decisions = null
            closing?.let { try { it.pauseNotifications() } finally { it.close() } }
        }
    }

    private suspend fun owner(): V3InvitationDecisions = decisions ?: checkNotNull(openDecisions(true))
    private suspend fun loadDecisions() { if (decisions == null) openDecisions(false) }
    private suspend fun openDecisions(create: Boolean): V3InvitationDecisions? {
        currentCoroutineContext().ensureActive()
        val admitted = generation.load()
        val caller = currentCoroutineContext().job
        synchronized(lifecycleLock) { check(!closed); decisionOpening = caller }
        var pending: V3InvitationDecisions? = null
        try {
            pending = factory.decisions(create)
            currentCoroutineContext().ensureActive()
            val result = pending
            synchronized(lifecycleLock) {
                if (closed || generation.load() != admitted) throw CancellationException("Invitation ownership changed while opening")
                if (result != null) {
                    decisions = result
                    try { applyAuthorityLocked() } catch (failure: Throwable) { decisions = null; throw failure }
                }
                pending = null
            }
            return result
        } finally {
            pending?.close()
            synchronized(lifecycleLock) { if (decisionOpening === caller) decisionOpening = null }
        }
    }
    private fun decisionEligible(): Boolean = synchronized(lifecycleLock) {
        eligible && (uiVisible || mutableNotices.value.work.execution.let {
            it.serviceEligible && it.serviceDeadlineUnix?.let { deadline -> deadline > clockSeconds() } != false
        })
    }
    private fun applyAuthorityLocked() {
        val token = generation.load()
        if (eligible && uiVisible) review?.activateExecution(token) else review?.revokeExecution()
        if (decisionEligible()) decisions?.activateExecution(token) else decisions?.revokeExecution()
    }
    private fun now(): ULong = clockSeconds().also { check(it > 0) }.toULong()
    private suspend fun refreshNotices() {
        decisions?.let { mutableNotices.value = it.notifications() }
        synchronized(lifecycleLock) { applyAuthorityLocked() }
    }
    private fun requireReview(id: String): V3InvitationReview {
        check(!mutableSaving.value && !mutableUncertain.value && reviewProjection?.facts?.reviewId == id)
        check(reviewProjection?.facts?.localDecision == RoundtableInvitationLocalDecision.UNDECIDED)
        check(reviewProjection?.facts?.requiresReopen != true) { "Close and reopen this invitation" }
        check(reviewProjection?.facts?.status !in setOf(RoundtableInvitationReviewStatus.CANCELED, RoundtableInvitationReviewStatus.CLOSED))
        return checkNotNull(review)
    }
    private fun pauseProjection() {
        mutableUnavailable.value = true
        mutableNotices.value = mutableNotices.value.let { it.copy(work = it.work.copy(paused = true, runnable = false, execution = RoundtableExecution())) }
    }
    private suspend fun <T> command(effectful: Boolean = false, action: suspend () -> T): T {
        val admitted = generation.load()
        return withContext(dispatcher) { commands.withLock {
            val caller = currentCoroutineContext().job
            synchronized(lifecycleLock) {
                check(!closed) { "The invitation workspace is closed" }
                if (effectful) check(generation.load() == admitted && decisionEligible()) { "Invitation work is suspended" }
                commandOwner = caller
            }
            try { currentCoroutineContext().ensureActive(); action() }
            finally { synchronized(lifecycleLock) { if (commandOwner === caller) commandOwner = null } }
        } }
    }
    private companion object { const val JOURNAL_OWNER = "invitation-journal" }
}

/** An invitation for a table on another Bitcoin network than this workspace's. A page that holds
 * several networks opens it in the right one; a page on one network shows this notice. */
internal const val INVITATION_WRONG_NETWORK_NOTICE = "This invitation is for a table on another Bitcoin network."

/** An invitation the engine refused because it names another network than the workspace's. */
internal class RoundtableInvitationWrongNetwork : IllegalArgumentException(INVITATION_WRONG_NETWORK_NOTICE)

internal fun invitationOpenFailure(failure: Throwable): InvitationAdmission {
    if (failure is RoundtableInvitationWrongNetwork || failure.cause is RoundtableInvitationWrongNetwork) {
        return InvitationAdmission.Invalid(INVITATION_WRONG_NETWORK_NOTICE)
    }
    val wrong = roundtableNativeFailure(failure) as? RoundtableOperationFailure.WrongRoundtableFile
        ?: roundtableNativeFailure(failure.cause) as? RoundtableOperationFailure.WrongRoundtableFile
    val shared = (failure as? RoundtableOperationException)?.failure
        ?: (failure.cause as? RoundtableOperationException)?.failure
    return if (wrong?.foundTable == true || (shared is RoundtableOperationFailure.WrongRoundtableFile && shared.foundTable)) {
        InvitationAdmission.Invalid("This is a table file, not an invitation.")
    } else {
        InvitationAdmission.Invalid("This invitation could not be opened")
    }
}
