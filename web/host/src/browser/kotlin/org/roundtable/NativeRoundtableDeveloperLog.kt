/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import java.util.UUID
import org.roundtable.engine.EngineDeveloperLog

/**
 * The browser side of the developer log's owner. On Android and the desktop this name wraps the
 * engine's own log object and carries each read through the application envelope inside the
 * host. Here the engine is the other end of that envelope: every read is a request the engine
 * answers (`EngineDeveloperLog`). A separate diagnostics owner: reads never acquire custody or
 * drive a wallet, and a log that cannot be opened never stops the wallet.
 */
internal class NativeRoundtableDeveloperLog(registryHome: File) {
    private val directory = File(registryHome, "developer-log-v2")
    /** The engine's log for this folder, or none while its storage cannot be opened. */
    private fun log(): EngineDeveloperLog? = runCatching { EngineDeveloperLog.open(directory.absolutePath) }.getOrNull()
    private fun required(): EngineDeveloperLog = checkNotNull(log()) { "Dev logs are unavailable" }

    suspend fun readRetained(query: RoundtableDeveloperLogQuery): RoundtableDeveloperLogPage =
        required().page(query.copy(categories = query.categories.toList()))

    suspend fun captureRetained(level: RoundtableDeveloperLogLevel, table: String?, categories: List<RoundtableDeveloperLogCategory>): RoundtableDeveloperLogCapture {
        require(level in listOf(RoundtableDeveloperLogLevel.INFO, RoundtableDeveloperLogLevel.DEBUG, RoundtableDeveloperLogLevel.TRACE))
        return required().capture(level, table, categories.toList())
    }

    /** The matched history as files the engine wrote. The caller owns them: `deleteDeveloperLogExport`. */
    suspend fun exportRetained(query: RoundtableDeveloperLogQuery): RoundtableDeveloperLogExport =
        browserDeveloperLogExport(required().export(query.withoutCursors().copy(categories = query.categories.toList())))

    suspend fun flushRetained(timeoutMs: Int = 1_000): Boolean = required().flush(timeoutMs.coerceIn(0, 2_000).toUInt())

    /** What a table message said, decrypted, while the engine still holds it in memory. Never from the journal. */
    fun rawRelayEvent(eventId: String): String? =
        runCatching { org.roundtable.engine.browserRecentRelayMessage(eventId) }.getOrNull()

    // Operation IDs are correlation labels, never authority.
    fun newOperation(trigger: String, parent: String? = null, root: String? = null) =
        RoundtableOperationContext(UUID.randomUUID().toString(), parent, trigger, root)

    fun hostEvent(event: String, message: String, table: String? = null, context: RoundtableOperationContext? = null,
        network: String? = null, build: String? = null) {
        val characters = listOf(event, message, table, context?.operationId, context?.parentOperationId, context?.rootOperationId,
            context?.trigger, network, build).sumOf { it?.length?.toLong() ?: 0L }
        if (characters > 4096) return
        if (event == "app.started" && !reportedStarts.add(directory.absolutePath)) return
        runCatching { log()?.hostEvent(event, message, table, context?.operationId, context?.parentOperationId,
            context?.rootOperationId, context?.trigger, network, build) }
    }

    fun reportStartup(network: String, build: String) =
        hostEvent("app.started", "Reference wallet started", context = RoundtableOperationContext(
            UUID.randomUUID().toString(), null, "startup", null), network = network, build = build)

    // Attaching gives an engine object this log to write its own events to. A log that cannot
    // be opened or attached leaves the object as it was.
    suspend fun attachRetained(session: org.roundtable.engine.BrowserTableSession) =
        session.also { owner -> runCatching { log()?.attach(owner) } }
    suspend fun attachRetained(review: org.roundtable.engine.BrowserTableInvitationReview) =
        review.also { owner -> runCatching { log()?.attach(owner) } }
    suspend fun attachRetained(decisions: org.roundtable.engine.BrowserTableInvitationDecisions) =
        decisions.also { owner -> runCatching { log()?.attach(owner) } }

    fun flush(timeoutMs: Int = 1_000): Boolean =
        runCatching { log()?.flush(timeoutMs.coerceIn(0, 2_000).toUInt()) ?: false }.getOrDefault(false)

    private companion object {
        /** The folders whose start has been recorded by this worker: one "started" per run. */
        val reportedStarts = HashSet<String>()
    }
}
