/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job

/** Runs the host's storage effects. Each platform supplies `RoundtableHostEffects`: worker
 * threads on the JVM; in the browser's one worker, the effect runs when it is submitted.
 * No queue or executor is shared with device signing, protocol completion or chain work.
 */
internal fun interface RoundtableHostEffectDispatcher {
    /** False means capacity was unavailable and no work was invoked or queued. */
    fun submit(effect: () -> Unit): Boolean
}
/** Pure elapsed-time bound. It has no wallet, network or command ownership. */
internal fun interface RoundtableHostBudget : AutoCloseable {
    fun isExpired(): Boolean
    override fun close() = Unit
}

/** One admitted effect, retaining its exact inputs until completion. Cancellation
 * before invocation refuses it. Once invoked, its writes run to completion and
 * its caller retains the admission slot until isFinished proves that duty ended.
 * Capacity waits retain the original request/clock/budget; they never replay work.
 */
internal class RoundtableHostEffectJob<T : Any>(
    private val dispatcher: RoundtableHostEffectDispatcher = RoundtableHostEffects,
    private val clock: () -> Long = System::nanoTime,
    budgetMillis: Long? = 10_000,
    private val current: () -> Boolean,
    private val discard: (T) -> Unit,
    private val effect: () -> T,
    budgetFactory: (Long) -> RoundtableHostBudget = ::nativeRoundtableHostBudget,
) : RoundtableRetainedJob<T> {
    private val lock = Any()
    // No deadline is permitted only for mandatory owner cleanup, never a new command.
    private val budget = budgetMillis?.let { TimeUnit.MILLISECONDS.toNanos(it.also { require(it in 0..60_000) }) }
    // Capture before any serial/worker wait. Native elapsed time includes sleep;
    // the additional uptime check retains existing discontinuity refusal.
    private val deadline = budgetMillis?.let(budgetFactory)
    private val began = try { if (budget != null) clock() else 0L }
    catch (failure: Throwable) {
        try { deadline?.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
        throw failure
    }
    private var clockRefusal: TimeoutException? = null
    private var canceled = false
    private var started = false
    private var finished = false
    private var consumed = false
    private var closed = false
    private var outcome: Result<T>? = null

    private fun refusal(): Throwable? {
        if (canceled || !current()) return CancellationException("The original storage request ended")
        clockRefusal?.let { return it }
        if (budget == null) return null // Cleanup must not depend on a readable clock.
        val refused = try {
            val elapsed = clock() - began
            if (elapsed < 0 || elapsed >= budget || checkNotNull(deadline).isExpired())
                TimeoutException("The storage request expired") else null
        } catch (failure: Throwable) {
            TimeoutException("The storage request clock is unavailable").apply { initCause(failure) }
        }
        clockRefusal = refused
        return refused
    }
    /** Recheck the same captured owner/budget at a later irreversible boundary.
     * This never resets the request clock or grants a replacement owner.
     */
    fun checkCurrent() = synchronized(lock) { refusal()?.let { throw it }; Unit }

    private fun runEffect() {
        val refused = synchronized(lock) { refusal() }
        val result = if (refused != null) Result.failure(refused) else runCatching(effect)
        val abandoned = synchronized(lock) {
            if (closed) true else { outcome = result; finished = true; false }
        }
        if (abandoned) {
            try { result.getOrNull()?.let(discard) }
            finally { synchronized(lock) { finished = true } }
        }
    }
    override fun poll(): T? {
        val result: Result<T>
        val refused: Throwable?
        synchronized(lock) {
            check(!consumed && !closed) { "Storage operation already consumed" }
            if (!started) {
                refusal()?.let { finished = true; consumed = true; throw it }
                // Set first: the submitted worker may begin immediately. A
                // rejected dispatch owns no effect and may be tried again.
                started = true
                try { if (!dispatcher.submit(::runEffect)) started = false }
                catch (failure: Throwable) { finished = true; consumed = true; throw failure }
            }
            if (!finished) return null
            result = checkNotNull(outcome)
            outcome = null
            consumed = true
            refused = refusal()
        }
        if (refused != null) {
            try { result.getOrNull()?.let(discard) }
            catch (cleanup: Throwable) { refused.addSuppressed(cleanup) }
            throw refused
        }
        return result.getOrThrow()
    }
    override fun cancel() { synchronized(lock) { canceled = true } }
    override fun isFinished(): Boolean = synchronized(lock) { finished }
    override fun close() {
        val abandoned = synchronized(lock) {
            if (closed) return
            closed = true; canceled = true
            if (!started) finished = true
            outcome.also { outcome = null }
        }
        deadline.use { abandoned?.getOrNull()?.let(discard) }
    }
}

internal suspend fun <T : Any> awaitRoundtableHostEffect(
    discard: (T) -> Unit = {},
    effect: () -> T,
): T {
    val context = currentCoroutineContext()
    context.ensureActive()
    val original = context.job
    return awaitRoundtableRetainedJob(RoundtableHostEffectJob(
        current = { original.isActive }, discard = discard, effect = effect,
    ), discard)
}

/** Mandatory cleanup owns no new command. Drain it even after the caller ends;
 * a deadline cannot establish that the original resource has been released.
 */
internal suspend fun awaitRoundtableHostCleanup(effect: () -> Unit) {
    kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
        awaitRoundtableRetainedJob(RoundtableHostEffectJob(
            budgetMillis = null, current = { true }, discard = {}, effect = effect,
        )) {}
    }
}
