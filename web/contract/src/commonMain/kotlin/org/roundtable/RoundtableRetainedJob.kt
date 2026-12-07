/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

/** One original host operation. Poll never redispatches a request. Cancellation
 * stops future work; the terminal flag proves invoked work has drained. Errors
 * alone do not prove completion. Close releases the handle after that duty.
 */
interface RoundtableRetainedJob<T : Any> {
    fun poll(): T?
    fun cancel()
    fun isFinished(): Boolean
    fun close()
}

/** Suspend without releasing the caller's admission slot during cancellation.
 * A late value is discarded, while its durable facts remain available to lookup.
 * Unknown completion retains the slot; elapsed time cannot prove absence.
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
suspend fun <T : Any> awaitRoundtableRetainedJob(job: RoundtableRetainedJob<T>, discard: (T) -> Unit): T {
    var undelivered: T? = null
    var closed = false
    fun closeOnce() {
        if (!closed) { closed = true; job.close() }
    }
    try {
        while (true) {
            currentCoroutineContext().ensureActive()
            val value = job.poll()
            if (value != null) {
                // Close can fail. Keep the result owned until resource release
                // succeeds, before transferring it to the cancellation-aware return.
                undelivered = value
                closeOnce()
                undelivered = null
                return suspendCancellableCoroutine { continuation ->
                    // Prompt cancellation while resuming must dispose the undelivered owner.
                    continuation.resume(value, onCancellation = { discard(value) })
                }
            }
            delay(10)
        }
    } catch (failure: Throwable) {
        if (!closed) {
            job.cancel()
            withContext(NonCancellable) {
                while (!job.isFinished()) {
                    try { job.poll()?.let(discard) }
                    catch (_: Exception) { /* Only the host's terminal flag proves the duty drained. */ }
                    if (!job.isFinished()) delay(10)
                }
            }
        }
        try { undelivered?.let(discard) }
        catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
        throw failure
    } finally {
        closeOnce()
    }
}
