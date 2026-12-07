/*
 * Copyright 2026 Bitcoin MDK contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package org.roundtable

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Keeps cleanup ownership registered across an IO-to-lifecycle dispatcher cancellation. */
internal suspend fun <H : Any> runOwnedInvitationShareFlow(
    prepare: suspend (registerOwnership: (H) -> Unit) -> H,
    share: suspend (H, releaseOwnership: () -> Unit) -> Unit,
    cleanup: suspend (H) -> Unit,
    onFailure: (handedOff: Boolean) -> Unit,
) {
    var owned: H? = null
    var handedOff = false
    try {
        val prepared = prepare { created -> owned = created }
        check(owned === prepared) { "Invitation handoff ownership was not registered exactly" }
        currentCoroutineContext().ensureActive()
        share(prepared) {
            // The chooser has accepted the artifact. Local status updates cannot revoke it.
            owned = null
            handedOff = true
        }
        check(handedOff) { "Invitation handoff completion was not registered" }
    } catch (cancelled: CancellationException) {
        cleanupPreservingFailure(owned, cleanup, cancelled)
        throw cancelled
    } catch (failure: Exception) {
        cleanupPreservingFailure(owned, cleanup, failure)
        onFailure(handedOff)
    }
}

private suspend fun <H : Any> cleanupPreservingFailure(
    owned: H?,
    cleanup: suspend (H) -> Unit,
    failure: Exception,
) {
    try { withContext(NonCancellable + hostIoDispatcher) { owned?.let { cleanup(it) } } }
    catch (cleanupFailure: Exception) { failure.addSuppressed(cleanupFailure) }
}

internal enum class InvitationHandoffCleanupFailure { REVOKE, UNLINK }

/** Each successful step stays complete while the exact handoff is retried. */
internal data class InvitationHandoffCleanupPending(
    val revoke: Boolean = true,
    val unlink: Boolean = true,
) {
    val complete: Boolean get() = !revoke && !unlink
    /** A failed revoke alone is diagnostic once the bearer file is gone. */
    val blocksNextExport: Boolean get() = unlink
}

internal fun attemptInvitationHandoffCleanup(
    pending: InvitationHandoffCleanupPending,
    revoke: () -> Unit,
    unlink: () -> Boolean,
    report: (InvitationHandoffCleanupFailure) -> Unit,
): InvitationHandoffCleanupPending {
    val revokePending = pending.revoke && try {
        revoke()
        false
    } catch (_: Exception) {
        runCatching { report(InvitationHandoffCleanupFailure.REVOKE) }
        true
    }
    val unlinkPending = pending.unlink && try {
        if (unlink()) false else {
            runCatching { report(InvitationHandoffCleanupFailure.UNLINK) }
            true
        }
    } catch (_: Exception) {
        runCatching { report(InvitationHandoffCleanupFailure.UNLINK) }
        true
    }
    return InvitationHandoffCleanupPending(revokePending, unlinkPending)
}

/** Process-local admission gate for failed cleanup, independent of wallet availability. */
internal class InvitationExportHealth {
    private val lock = Any()
    private val blockers = mutableSetOf<String>()
    private val mutableReady = MutableStateFlow(true)
    val ready: StateFlow<Boolean> = mutableReady.asStateFlow()

    fun block(key: String) = synchronized(lock) {
        blockers.add(key)
        mutableReady.value = false
    }

    fun release(key: String) = synchronized(lock) {
        blockers.remove(key)
        mutableReady.value = blockers.isEmpty()
    }

    fun requireReady() {
        check(ready.value) { "Private invitation cleanup is pending. Try again." }
    }
}

/** A cleanup result cannot slip between checked preflight and chooser dispatch. */
internal class InvitationShareAdmissionGate(private val health: InvitationExportHealth) {
    private val mutex = Mutex()

    suspend fun <T> withAdmission(preflight: suspend () -> Unit, block: suspend () -> T): T =
        mutex.withLock {
            preflight()
            health.requireReady()
            block()
        }

    suspend fun <T> withCleanup(block: suspend () -> T): T = mutex.withLock { block() }
}
