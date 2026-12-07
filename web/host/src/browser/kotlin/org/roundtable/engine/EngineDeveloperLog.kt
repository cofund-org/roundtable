/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.engine

import org.roundtable.RoundtableDeveloperLogCapture
import org.roundtable.RoundtableDeveloperLogCategory
import org.roundtable.RoundtableDeveloperLogLevel
import org.roundtable.RoundtableDeveloperLogPage
import org.roundtable.RoundtableDeveloperLogQuery
import org.roundtable.RoundtableDiagnosticAction
import org.roundtable.RoundtableDiagnosticResult
import org.roundtable.RoundtableEnvelopeRequestBody
import org.roundtable.RoundtableEnvelopeResponseBody

private fun jsLogOpen(directory: String): Int = js("globalThis.roundtableEngine.logOpen(directory)")
private fun jsLogHostEvent(log: Int, event: String, message: String, table: String?, operation: String?, parent: String?,
    root: String?, trigger: String?, network: String?, build: String?): Unit =
    js("globalThis.roundtableEngine.logHostEvent(log, event, message, table ?? undefined, operation ?? undefined, parent ?? undefined, root ?? undefined, trigger ?? undefined, network ?? undefined, build ?? undefined)")
private fun jsDiagnostic(request: JsAny, log: Int): Int = js("globalThis.roundtableEngine.diagnostic(request, log)")
private fun jsSessionSetDeveloperLog(session: Int, log: Int): Unit = js("globalThis.roundtableEngine.sessionSetDeveloperLog(session, log)")
private fun jsInvitationSetDeveloperLog(invitation: Int, log: Int): Unit = js("globalThis.roundtableEngine.invitationSetDeveloperLog(invitation, log)")
private fun jsDecisionsSetDeveloperLog(decisions: Int, log: Int): Unit = js("globalThis.roundtableEngine.decisionsSetDeveloperLog(decisions, log)")

/**
 * The engine's developer log for one folder: diagnostic history the engine keeps on its own. It
 * holds no custody and no wallet authority, and reading it drives no table.
 *
 * On Android and the desktop this is a generated class whose methods call the engine's library.
 * Here its reads are requests in the application envelope, which the engine answers at once: a
 * page comes back as frames checked against the request that asked for it, and an export as the
 * files the engine wrote, which the caller then owns.
 */
internal class EngineDeveloperLog private constructor(private val id: Int) {
    /** Where an export's files are. The caller owns them and deletes them when done. */
    class Exported(val textPath: String, val jsonlPath: String, val metadataPath: String,
        val recordCount: ULong, val highWater: ULong)

    private fun <T> ask(action: RoundtableDiagnosticAction, read: (EngineRequest, RoundtableDiagnosticResult) -> T): T {
        val request = channel.sendWithResources(true, { resources -> RoundtableEnvelopeRequestBody.Diagnostic(action, checkNotNull(resources)) }) {
            jsDiagnostic(it, id)
        }
        try {
            val body = checkNotNull(request.poll()) { "Dev logs did not respond" }
            return read(request, (body as RoundtableEnvelopeResponseBody.Diagnostic).result)
        } finally { request.close() }
    }

    fun page(query: RoundtableDeveloperLogQuery): RoundtableDeveloperLogPage =
        ask(RoundtableDiagnosticAction.Query(query)) { request, _ -> request.developerLogPage() }

    fun capture(level: RoundtableDeveloperLogLevel, table: String?, categories: List<RoundtableDeveloperLogCategory>): RoundtableDeveloperLogCapture =
        ask(RoundtableDiagnosticAction.Capture(level, table, categories)) { _, result -> (result as RoundtableDiagnosticResult.Capture).capture }

    fun export(query: RoundtableDeveloperLogQuery): Exported = ask(RoundtableDiagnosticAction.Export(query)) { request, result ->
        result as RoundtableDiagnosticResult.Export
        val paths = checkNotNull(request.exportPaths()) { "The export's files did not come with its reply" }
        check(paths.size == 3)
        Exported(paths[0], paths[1], paths[2], result.recordCount, result.highWater)
    }

    fun flush(timeoutMs: UInt): Boolean =
        ask(RoundtableDiagnosticAction.Flush(timeoutMs)) { _, result -> (result as RoundtableDiagnosticResult.Flushed).completed }

    /** One of the host's own lifecycle events. The engine keeps only the event names it knows. */
    fun hostEvent(event: String, message: String, table: String?, operation: String?, parent: String?, root: String?,
        trigger: String?, network: String?, build: String?) =
        engineCall { jsLogHostEvent(id, event, message, table, operation, parent, root, trigger, network, build) }

    // Attaching gives an engine object this log to write its own events to.
    fun attach(session: BrowserTableSession) = engineCall { jsSessionSetDeveloperLog(session.id, id) }
    fun attach(review: BrowserTableInvitationReview) = engineCall { jsInvitationSetDeveloperLog(review.id, id) }
    fun attach(decisions: BrowserTableInvitationDecisions) = engineCall { jsDecisionsSetDeveloperLog(decisions.id, id) }

    companion object {
        private val channel = EngineChannel()
        private val opened = HashMap<String, EngineDeveloperLog>()
        /** The log kept in `directory`. Opening the same folder again gives the same log. */
        fun open(directory: String): EngineDeveloperLog =
            opened.getOrPut(directory) { EngineDeveloperLog(engineCall { jsLogOpen(directory) }) }
    }
}
