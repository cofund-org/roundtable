/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(ExperimentalAtomicApi::class)
package org.roundtable

import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Local deadline projection of the native episode. Never borrows a network/command lock. */
internal class RoundtableInvitationChecks(
    private val scope: CoroutineScope,
    private val clockSeconds: () -> Long,
    private val monotonicMillis: () -> Long = { hostMonotonicNanos() / 1_000_000 },
    private val deadlineWait: suspend (Long) -> Unit = { delay(it) },
    private val changed: () -> Unit = {},
) {
    private val lock = Any()
    private val mutable = MutableStateFlow<V3InvitationState?>(null)
    val states = mutable.asStateFlow()
    val value: V3InvitationState? get() = mutable.value
    private var activated = false
    private var paused = false
    private var deadline: Long? = null
    private var timer: Job? = null
    private var pendingStart = false
    private var previous: Pair<V3InvitationState, Long?>? = null

    fun attach(state: V3InvitationState?) {
        synchronized(lock) {
            timer?.cancel(); timer = null; deadline = null; activated = false; paused = false; pendingStart = false; previous = null
            mutable.value = state
        }
        changed()
    }

    /** Stale attempts cannot overwrite newer activity. Verified cancellation always wins. */
    fun update(next: V3InvitationState?) {
        if (next == null) { attach(null); return }
        synchronized(lock) {
            val old = mutable.value ?: return
            if (next.facts.reviewId != old.facts.reviewId) return
            val terminal = next.facts.status in setOf(RoundtableInvitationReviewStatus.CANCELED, RoundtableInvitationReviewStatus.CLOSED)
            val keepCheck = (old.facts.status == RoundtableInvitationReviewStatus.CANCELED && next.facts.status != old.facts.status) ||
                (!terminal && (old.facts.requiresReopen || next.facts.check.episodeId != old.facts.check.episodeId ||
                    (old.facts.status == RoundtableInvitationReviewStatus.NO_REJECTION_OBSERVED && next.facts.status == RoundtableInvitationReviewStatus.CHECKING)))
            if (keepCheck) {
                // The episode fence applies to observation, never to an independently durable
                // consent receipt. Preserve terminal proof/current check while retaining that choice.
                if (next.durable && next.facts.localDecision != RoundtableInvitationLocalDecision.UNDECIDED &&
                    (old.facts.localDecision == RoundtableInvitationLocalDecision.UNDECIDED || old.facts.localDecision == next.facts.localDecision)) {
                    mutable.value = old.copy(facts = old.facts.copy(localDecision = next.facts.localDecision,
                        initialMemberName = next.facts.initialMemberName ?: old.facts.initialMemberName),
                        durable = if (old.facts.status == RoundtableInvitationReviewStatus.CANCELED) old.durable else true)
                } else return
            } else {
                val retainedChoice = if (old.facts.localDecision != RoundtableInvitationLocalDecision.UNDECIDED &&
                    next.facts.localDecision == RoundtableInvitationLocalDecision.UNDECIDED)
                    next.copy(facts = next.facts.copy(localDecision = old.facts.localDecision,
                        initialMemberName = old.facts.initialMemberName)) else next
                mutable.value = project(retainedChoice)
            }
        }
        changed()
    }

    val canRetry: Boolean
        get() = synchronized(lock) {
            mutable.value?.facts?.status in setOf(RoundtableInvitationReviewStatus.INCOMPLETE,
                RoundtableInvitationReviewStatus.UNAVAILABLE, RoundtableInvitationReviewStatus.PAUSED)
        }

    fun activate(review: V3InvitationReview, retry: Boolean = false, startNative: Boolean = true) {
        synchronized(lock) {
            val state = mutable.value ?: return
            if (state.facts.status in setOf(RoundtableInvitationReviewStatus.CANCELED, RoundtableInvitationReviewStatus.CLOSED) ||
                state.facts.check.reason == RoundtableInvitationCheckReason.REOPEN_REQUIRED) return
            if (activated && !retry) return
            if (activated && state.facts.status == RoundtableInvitationReviewStatus.CHECKING) return
            previous = state to deadline
            activated = true; paused = false; pendingStart = true
            val id = ids.incrementAndFetch().toULong()
            val requested = clockSeconds().coerceAtLeast(0)
            deadline = monotonicMillis() + BUDGET_MILLIS
            mutable.value = state.copy(facts = state.facts.copy(status = RoundtableInvitationReviewStatus.CHECKING,
                check = state.facts.check.copy(episodeId = id, requestedAtSeconds = requested,
                    remainingMillis = BUDGET_MILLIS, reason = RoundtableInvitationCheckReason.HISTORY_PENDING)))
            armTimer(id)
        }
        changed()
        if (startNative) ensureStarted(review)
    }

    private fun armTimer(id: ULong) {
        timer?.cancel()
        // Independent of worker dispatch, network admission, commands and retiring JNI jobs.
        timer = scope.launch(Dispatchers.Default) {
            while (isActive) {
                val remaining = synchronized(lock) {
                    if (mutable.value?.facts?.check?.episodeId != id) return@launch
                    ((deadline ?: return@launch) - monotonicMillis()).coerceAtLeast(0)
                }
                if (remaining == 0L) { expire(id); return@launch }
                deadlineWait(remaining)
            }
        }
    }

    /** Installs previously captured intent after lifecycle retirement, with its original deadline. */
    fun ensureStarted(review: V3InvitationReview) {
        val request = synchronized(lock) {
            if (!pendingStart || paused) return
            val facts = mutable.value?.facts ?: return
            pendingStart = false
            Triple(checkNotNull(facts.check.episodeId), checkNotNull(facts.check.requestedAtSeconds).toULong(), facts.reviewId)
        }
        try {
            val remaining = synchronized(lock) { ((deadline ?: monotonicMillis()) - monotonicMillis()).coerceIn(0, BUDGET_MILLIS) }
            val response = review.startCheck(request.first, request.second, remaining.toULong())
            synchronized(lock) {
                val prior = previous
                if (mutable.value?.facts?.check?.episodeId == request.first &&
                    response.facts.reviewId == request.third && prior != null &&
                    response.facts.check.episodeId == prior.first.facts.check.episodeId &&
                    response.facts.check.episodeId != null) {
                    // Native may coalesce a retry arriving just before its original deadline.
                    // Keep the original host budget; never manufacture another ten seconds.
                    deadline = prior.second
                    mutable.value = project(response)
                    armTimer(checkNotNull(response.facts.check.episodeId))
                }
                if (mutable.value?.facts?.reviewId == request.third) previous = null
            }
            update(response)
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (failure: Exception) {
            // startCheck records the episode before its snapshot may encounter a local borrower.
            if (roundtableExecutionStatus(failure) == RoundtableExecutionStatus.DEFERRED) {
                synchronized(lock) { if (mutable.value?.facts?.check?.episodeId == request.first && !paused) pendingStart = true }
            } else fail(request.third, request.first, failure)
        }
    }

    fun pause() {
        synchronized(lock) {
            activated = false; paused = true; pendingStart = false; timer?.cancel(); timer = null
            mutable.value = mutable.value?.let(::project)
        }
        changed()
    }

    fun fail(reviewId: String, episodeId: ULong?, failure: Exception) {
        synchronized(lock) {
            val state = mutable.value ?: return
            if (state.facts.reviewId != reviewId || state.facts.check.episodeId != episodeId ||
                state.facts.status in setOf(RoundtableInvitationReviewStatus.CANCELED, RoundtableInvitationReviewStatus.CLOSED)) return
            if (roundtableExecutionStatus(failure) == RoundtableExecutionStatus.DEFERRED) return
            val reason = when (roundtableExecutionStatus(failure)) {
                RoundtableExecutionStatus.CANCELED -> RoundtableInvitationCheckReason.EXECUTION_PAUSED
                RoundtableExecutionStatus.DEFERRED -> RoundtableInvitationCheckReason.HISTORY_PENDING
                RoundtableExecutionStatus.DEADLINE -> RoundtableInvitationCheckReason.DEADLINE
                RoundtableExecutionStatus.LIMITED -> RoundtableInvitationCheckReason.LOCAL_LIMITED
                RoundtableExecutionStatus.NEEDS_RECONCILE -> RoundtableInvitationCheckReason.REOPEN_REQUIRED
                null -> RoundtableInvitationCheckReason.REOPEN_REQUIRED
            }
            val status = when (reason) {
                RoundtableInvitationCheckReason.EXECUTION_PAUSED -> RoundtableInvitationReviewStatus.PAUSED
                RoundtableInvitationCheckReason.HISTORY_PENDING, RoundtableInvitationCheckReason.LOCAL_LIMITED, RoundtableInvitationCheckReason.DEADLINE -> RoundtableInvitationReviewStatus.INCOMPLETE
                else -> RoundtableInvitationReviewStatus.FAILED
            }
            mutable.value = project(state.copy(facts = state.facts.copy(status = status, check = state.facts.check.copy(reason = reason))))
        }
        changed()
    }

    internal fun expire(episodeId: ULong? = value?.facts?.check?.episodeId) {
        synchronized(lock) {
            if (mutable.value?.facts?.check?.episodeId != episodeId) return
            mutable.value = mutable.value?.let(::project)
        }
        changed()
    }

    private fun project(state: V3InvitationState): V3InvitationState {
        val facts = state.facts
        if (facts.status in setOf(RoundtableInvitationReviewStatus.CANCELED, RoundtableInvitationReviewStatus.CLOSED, RoundtableInvitationReviewStatus.FAILED)) return state
        val remaining = deadline?.let { (it - monotonicMillis()).coerceIn(0, BUDGET_MILLIS) } ?: facts.check.remainingMillis
        return when {
            paused && facts.check.episodeId != null -> state.copy(facts = facts.copy(status = RoundtableInvitationReviewStatus.PAUSED,
                check = facts.check.copy(remainingMillis = 0, reason = RoundtableInvitationCheckReason.EXECUTION_PAUSED)))
            facts.status == RoundtableInvitationReviewStatus.CHECKING && remaining == 0L ->
                state.copy(facts = facts.copy(status = RoundtableInvitationReviewStatus.INCOMPLETE,
                    check = facts.check.copy(remainingMillis = 0, reason = RoundtableInvitationCheckReason.DEADLINE)))
            else -> state.copy(facts = facts.copy(check = facts.check.copy(remainingMillis = remaining)))
        }
    }
    companion object {
        const val BUDGET_MILLIS = 10_000L
        private val ids = AtomicLong(0L)
    }
}
