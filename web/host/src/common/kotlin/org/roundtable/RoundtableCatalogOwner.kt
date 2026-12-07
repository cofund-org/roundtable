/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Owns one native/JVM catalogue lease. Disk work and its cancellation drain are
 * serialized; UI observations never enter the file store's monitor. A display
 * observation is not reservation or member authority. Commands use snapshot()
 * only inside the workspace admission, and still validate against the real store.
 */
internal class RoundtableCatalogOwner(
    private val create: () -> RoundtableTableCatalog,
    private val dispatcher: RoundtableHostEffectDispatcher = RoundtableHostEffects,
    private val clock: () -> Long = System::nanoTime,
    private val budgetMillis: Long = 10_000,
    private val budgetFactory: (Long) -> RoundtableHostBudget = ::nativeRoundtableHostBudget,
) {
    private val serial = Mutex()
    private var store: RoundtableTableCatalog? = null // accessed only by the serialized effect
    private data class Published(val snapshot: RoundtableCatalogSnapshot? = null, val usable: Boolean = false)
    @Volatile private var published = Published()
    @Volatile private var busy = false
    @Volatile private var closing = false

    // An unrelated catalogue write cannot revoke an existing authenticated engine
    // or lose its sole reconciliation wake. New catalogue commands remain serial.
    val usable: Boolean get() = !closing && published.usable
    val available: Boolean get() = usable && !busy

    /** Last confirmed facts, including during a write; never used to authorize a command. */
    fun observation(): RoundtableCatalogSnapshot {
        val read = published
        check(!closing && read.usable) { "The table catalog requires reopening" }
        return checkNotNull(read.snapshot).detached()
    }

    /** Immediate refusal rather than a UI thread waiting for storage. */
    fun snapshot(): RoundtableCatalogSnapshot {
        check(available) { "The table catalog is not ready for this command" }
        return observation()
    }

    suspend fun open() = execute {
        if (store == null) store = create()
        checkNotNull(store).snapshot() // Propagate an uncertain original owner; never silently reopen.
        Unit
    }

    private suspend fun <T : Any> execute(effect: () -> T): T {
        val original = currentCoroutineContext().also { it.ensureActive() }.job
        // Capture the original clock before waiting for this owner's serial slot.
        val job = RoundtableHostEffectJob(dispatcher, clock, budgetMillis,
            current = { original.isActive && !closing }, discard = {}, effect = {
                try { effect() }
                finally {
                    // Publish even if the waiter was canceled after invocation. The durable
                    // result must never be mistaken for an unused reservation on the next call.
                    val read = store?.let { runCatching { it.snapshot() }.getOrNull() }
                    published = if (read == null) Published(published.snapshot, false) else Published(read, true)
                }
            }, budgetFactory = budgetFactory)
        try {
            return serial.withLock {
                check(!closing) { "The table catalog is closed" }
                busy = true
                try { awaitRoundtableRetainedJob(job) {} }
                finally { busy = false }
            }
        } finally { job.close() } // also closes a dormant request canceled while waiting for serial
    }

    private suspend fun <T : Any> access(effect: RoundtableTableCatalog.() -> T): T = execute {
        val owner = checkNotNull(store) { "Open the table catalog first" }
        // A prior uncertain write never becomes an empty or freshly opened catalogue.
        owner.snapshot()
        owner.effect()
    }

    suspend fun close() = withContext(NonCancellable) {
        closing = true
        serial.withLock {
            // Cleanup cannot expire while waiting for a storage slot: it owns the lease
            // until the previous admitted write and the close both finish.
            awaitRoundtableRetainedJob(RoundtableHostEffectJob(dispatcher, clock, budgetMillis = null,
                current = { true }, discard = {}, effect = {
                    try { store?.close(); store = null }
                    finally { published = Published(published.snapshot, false) }
                    Unit
                }, budgetFactory = budgetFactory)) {}
        }
    }

    suspend fun discoverLegacyTargets() = access { discoverLegacyTargets() }
    suspend fun initializeMigration(entries: List<RoundtableCatalogEntry>, installation: RoundtableInstallation?, lastSelectedId: String?) {
        val captured = RoundtableCatalogSnapshot(entries, installation, lastSelectedId).detached()
        access { initializeMigration(captured.entries, captured.installation, captured.lastSelectedId) }
    }
    suspend fun reserveCreate(draft: RoundtableTableDraft, walletRelayUrls: List<String>, formationRelayUrls: List<String>): RoundtableInstallation {
        val wallets = walletRelayUrls.toList(); val formation = formationRelayUrls.toList()
        return access { reserveCreate(draft, wallets, formation) }.detached()
    }
    suspend fun reserveAcceptance(contextFingerprint: String, seatNumber: Int) =
        access { reserveAcceptance(contextFingerprint, seatNumber) }.detached()
    suspend fun reserveRestore() = access { reserveRestore() }.detached()
    suspend fun prepareTarget(target: RoundtableStoreTarget): File = access { prepareTarget(target) }
    suspend fun completeInstallation(localId: String, contextFingerprint: String, seatNumber: Int, walletId: String?, tableName: String?) =
        access { completeInstallation(localId, contextFingerprint, seatNumber, walletId, tableName) }
    suspend fun completeRestoredInstallation(localId: String, contextFingerprint: String, seatNumber: Int, walletId: String?, tableName: String?, verifiedDigest: String? = null) =
        access { completeRestoredInstallation(localId, contextFingerprint, seatNumber, walletId, tableName, verifiedDigest) }
    suspend fun completeCanceledInstallation(localId: String, contextFingerprint: String, seatNumber: Int, tableName: String?) =
        access { completeCanceledInstallation(localId, contextFingerprint, seatNumber, tableName) }
    suspend fun retainNotice(contextFingerprint: String, tableName: String?) = access { retainNotice(contextFingerprint, tableName) }
    suspend fun bindVerifiedMember(localId: String, contextFingerprint: String, seatNumber: Int, walletId: String?, tableName: String?) =
        access { bindVerifiedMember(localId, contextFingerprint, seatNumber, walletId, tableName) }
    suspend fun recordVerifiedRecovery(localId: String, walletId: String, digest: String) = access { recordVerifiedRecovery(localId, walletId, digest) }
    suspend fun beginUnload(localId: String, revision: Long) = access { beginUnload(localId, revision) }
    suspend fun beginReload(localId: String, revision: Long) = access { beginReload(localId, revision) }
    suspend fun finishLoadChange(localId: String, revision: Long, activate: Boolean, digest: String? = null) = access { finishLoadChange(localId, revision, activate, digest) }
    suspend fun beginRetirement(localId: String) = access { beginRetirement(localId) }
    suspend fun completeRetirement(localId: String) = access { completeRetirement(localId) }
    suspend fun select(localId: String?) = access { select(localId) }
    suspend fun abandonCleanInstallation(localId: String, verifyNoAuthority: (RoundtableStoreTarget) -> Boolean) =
        access { abandonCleanInstallation(localId, verifyNoAuthority) }
}

private fun RoundtableInstallation.detached() = copy(walletRelayUrls = walletRelayUrls.toList(), formationRelayUrls = formationRelayUrls.toList())
private fun RoundtableCatalogSnapshot.detached() = copy(entries = entries.toList(), installation = installation?.detached())
