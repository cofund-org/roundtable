/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Shared admission only: no native/session lock is held while another table waits. */
internal class RoundtableWorkScheduler(
    relayPermits: Int = RELAY_PERMITS,
    bulkPermits: Int = BULK_PERMITS,
    evidencePermits: Int = EVIDENCE_PERMITS,
) {
    private val relays = Lane(relayPermits)
    private val bulk = Lane(bulkPermits)
    private val evidence = Lane(evidencePermits)

    enum class BitcoinRole { BULK, EVIDENCE }

    suspend fun <T> relay(ownerId: String, priority: Boolean = false, action: suspend () -> T): T =
        relays.run(ownerId, priority, action)

    // These bound host callers, not sockets. Two Bulk callers can alternate native groups;
    // neither can consume the admission reserved for Evidence. A compound Bulk -> Evidence
    // command remains in Bulk admission while native owns its individual role transitions.
    suspend fun <T> bitcoin(ownerId: String, role: BitcoinRole, priority: Boolean = false, action: suspend () -> T): T =
        (if (role == BitcoinRole.BULK) bulk else evidence).run(ownerId, priority, action)

    internal fun queuedRelayTurns(): Int = relays.queued()
    internal fun queuedBitcoinTurns(): Int = bulk.queued() + evidence.queued()
    internal fun registeredOwners(): Int = relays.registeredOwners() + bulk.registeredOwners() + evidence.registeredOwners()

    private class Lane(private val capacity: Int) {
        init { require(capacity > 0) }
        private val lock = Any()
        private class Owner {
            val mutex = Mutex()
            var references = 0
        }
        private val owners = mutableMapOf<String, Owner>()
        private val waiting = ArrayDeque<Request>()
        private var running = 0
        private var priorityStreak = 0
        private class Request(val priority: Boolean) {
            val ready = CompletableDeferred<Unit>()
            var admitted = false
        }

        suspend fun <T> run(key: String, priority: Boolean, action: suspend () -> T): T {
            val owner = synchronized(lock) { owners.getOrPut(key) { Owner() }.also { it.references++ } }
            try { return owner.mutex.withLock {
                val request = Request(priority)
                synchronized(lock) { waiting.addLast(request); admit() }
                try {
                    request.ready.await()
                    action()
                } finally {
                    synchronized(lock) {
                        if (request.admitted) running-- else waiting.remove(request)
                        admit()
                    }
                }
            } } finally {
                synchronized(lock) {
                    owner.references--
                    if (owner.references == 0 && owners[key] === owner) owners.remove(key)
                }
            }
        }

        fun queued(): Int = synchronized(lock) { waiting.size }
        fun registeredOwners(): Int = synchronized(lock) { owners.size }

        private fun admit() {
            while (running < capacity && waiting.isNotEmpty()) {
                val ordinary = waiting.firstOrNull { !it.priority }
                val priority = waiting.firstOrNull { it.priority }
                val chosen = if (priority != null && (ordinary == null || priorityStreak < MAX_PRIORITY_STREAK)) priority
                    else ordinary ?: waiting.first()
                waiting.remove(chosen)
                priorityStreak = if (chosen.priority) (priorityStreak + 1).coerceAtMost(MAX_PRIORITY_STREAK) else 0
                chosen.admitted = true
                running++
                chosen.ready.complete(Unit)
            }
        }
    }

    companion object {
        const val RELAY_PERMITS = 4
        const val BULK_PERMITS = 2
        const val EVIDENCE_PERMITS = 1
        const val MAX_PRIORITY_STREAK = 2
        const val SELECTED_WALLET_POLL_MILLIS = 10_000L
    }
}
