/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

sealed interface RoundtableDiagnosticAction {
    data class Query(val query: RoundtableDeveloperLogQuery) : RoundtableDiagnosticAction
    data class Capture(val level: RoundtableDeveloperLogLevel, val tableContext: String?, val categories: List<RoundtableDeveloperLogCategory>) : RoundtableDiagnosticAction
    data class Export(val query: RoundtableDeveloperLogQuery) : RoundtableDiagnosticAction
    data class Flush(val timeoutMs: UInt) : RoundtableDiagnosticAction
}
sealed interface RoundtableDiagnosticResult {
    /** Declaration only; a matching complete transfer is required for page delivery. */
    data class PageFrames(val transfer: String, val frameCount: UInt) : RoundtableDiagnosticResult
    data class Capture(val capture: RoundtableDeveloperLogCapture) : RoundtableDiagnosticResult
    /** Counts cannot recreate the original host-owned export or its cleanup duty. */
    data class Export(val recordCount: ULong, val highWater: ULong) : RoundtableDiagnosticResult
    /** Diagnostic flush only, never wallet durability or a surviving witness. */
    data class Flushed(val completed: Boolean) : RoundtableDiagnosticResult
}
private val captureLevels = setOf(RoundtableDeveloperLogLevel.INFO, RoundtableDeveloperLogLevel.DEBUG, RoundtableDeveloperLogLevel.TRACE)
internal const val MAX_DIAGNOSTIC_PAGE_FRAMES = 2 + RoundtableDiagnosticCodec.MAX_ENTRIES + 2 * RoundtableDiagnosticCodec.MAX_FACETS
internal fun RoundtableDiagnosticAction.validate(resources: String) {
    if (RoundtableBridgeValues.transactionId(resources) == null) EnvelopeJson.identity()
    val query = when (this) {
        is RoundtableDiagnosticAction.Query -> query
        is RoundtableDiagnosticAction.Export -> query
        else -> null
    }
    if (query != null) {
        if (query.limit !in 1..100 || (query.before != null && query.after != null)) EnvelopeJson.malformed()
        if (this is RoundtableDiagnosticAction.Export && (query.before != null || query.after != null)) EnvelopeJson.malformed()
    }
    if (this is RoundtableDiagnosticAction.Capture) {
        if (level !in captureLevels) EnvelopeJson.malformed()
        if (categories.size > 8) EnvelopeJson.size()
    }
    if (this is RoundtableDiagnosticAction.Flush && timeoutMs > 2000u) EnvelopeJson.malformed()
}
internal fun RoundtableDiagnosticResult.validate() {
    when (this) {
        is RoundtableDiagnosticResult.PageFrames -> {
            if (RoundtableBridgeValues.transactionId(transfer) == null) EnvelopeJson.identity()
            if (frameCount !in 2u..MAX_DIAGNOSTIC_PAGE_FRAMES.toUInt()) EnvelopeJson.size()
        }
        is RoundtableDiagnosticResult.Capture -> {
            if (capture.level !in captureLevels) EnvelopeJson.malformed()
            if (capture.categories.size > 8) EnvelopeJson.size()
        }
        else -> Unit
    }
}
fun RoundtableDiagnosticAction.matches(result: RoundtableDiagnosticResult, digest: String): Boolean = when (this) {
    is RoundtableDiagnosticAction.Query -> result is RoundtableDiagnosticResult.PageFrames && result.transfer == digest
    // Native Info clears scope; Debug/Trace clean the table and set expiry.
    is RoundtableDiagnosticAction.Capture -> result is RoundtableDiagnosticResult.Capture && result.capture.level == level
    is RoundtableDiagnosticAction.Export -> result is RoundtableDiagnosticResult.Export
    is RoundtableDiagnosticAction.Flush -> result is RoundtableDiagnosticResult.Flushed
}

/** A single admitted query's volatile assembly. Metadata cannot manufacture a
 * page, including an empty one. The host still checks owner/caller before delivery.
 */
class RoundtableDiagnosticPageDelivery(call: RoundtableAppChannel.Call<*>) {
    private val request = call.request
    private val digest = call.requestDigest
    private var receiver: RoundtableDiagnosticReceiver? = RoundtableDiagnosticReceiver(digest)
    private var page: RoundtableDeveloperLogPage? = null
    private var terminal = false
    var frameCount: UInt = 0u
        private set
    init {
        RoundtableEnvelopeCodec.encodeRequest(request)
        if ((request.body as? RoundtableEnvelopeRequestBody.Diagnostic)?.action !is RoundtableDiagnosticAction.Query)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.CORRELATION)
    }
    private fun discard() { terminal = true; receiver = null; page = null }
    fun acceptFrame(bytes: ByteArray): Boolean {
        if (terminal) throw RoundtableEnvelopeException(RoundtableEnvelopeError.CONSUMED)
        try {
            if (page != null || frameCount >= MAX_DIAGNOSTIC_PAGE_FRAMES.toUInt())
                throw RoundtableEnvelopeException(RoundtableEnvelopeError.CONSUMED)
            page = checkNotNull(receiver).accept(bytes)
            frameCount++
            return page != null
        } catch (failure: Throwable) { discard(); throw failure }
    }
    fun finish(response: RoundtableEnvelopeResponse): RoundtableDeveloperLogPage {
        if (terminal) throw RoundtableEnvelopeException(RoundtableEnvelopeError.CONSUMED)
        try {
            RoundtableEnvelopeCodec.encodeResponse(response)
            val result = (response.body as? RoundtableEnvelopeResponseBody.Diagnostic)?.result as? RoundtableDiagnosticResult.PageFrames
            if (response.version != request.version || response.channel != request.channel || response.message != request.message ||
                response.request != digest || result?.transfer != digest || result.frameCount != frameCount)
                throw RoundtableEnvelopeException(RoundtableEnvelopeError.CORRELATION)
            return page ?: throw RoundtableEnvelopeException(RoundtableEnvelopeError.CORRELATION)
        } finally { discard() }
    }
}
