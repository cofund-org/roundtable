/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.Serializable

/** Diagnostic observations are never wallet authority. */
enum class RoundtableDeveloperLogChannel { NOSTR, BITCOIN }
enum class RoundtableDeveloperLogLevel(val label: String) {
    TRACE("TRACE"), DEBUG("DEBUG"), INFO("INFO"), WARN("WARN"), ERROR("ERROR"),
}
enum class RoundtableDeveloperLogCategory(val code: String) {
    NOSTR_CONNECTION("nostr.connection"), NOSTR_SUBSCRIPTION("nostr.subscription"), NOSTR_DELIVERY("nostr.delivery"),
    ROUNDTABLE_FORMATION("roundtable.formation"), ROUNDTABLE_SIGNING("roundtable.signing"),
    BITCOIN_WALLET("bitcoin.wallet"), BITCOIN_BACKEND("bitcoin.backend"), APP_RUNTIME("app.runtime"),
}
enum class RoundtableDeveloperLogView(val label: String, val categories: List<RoundtableDeveloperLogCategory>) {
    ALL("All", emptyList()),
    NOSTR("Nostr", listOf(RoundtableDeveloperLogCategory.NOSTR_CONNECTION, RoundtableDeveloperLogCategory.NOSTR_SUBSCRIPTION, RoundtableDeveloperLogCategory.NOSTR_DELIVERY)),
    BITCOIN("Bitcoin", listOf(RoundtableDeveloperLogCategory.BITCOIN_WALLET, RoundtableDeveloperLogCategory.BITCOIN_BACKEND)),
    FORMATION("Formation", listOf(RoundtableDeveloperLogCategory.ROUNDTABLE_FORMATION)),
    SIGNING("Signing", listOf(RoundtableDeveloperLogCategory.ROUNDTABLE_SIGNING)),
    APP("App", listOf(RoundtableDeveloperLogCategory.APP_RUNTIME)),
}
enum class RoundtableDeveloperLogFormat(val extension: String) { JSONL("jsonl"), TEXT("log"), BUNDLE("zip") }

@Serializable data class RoundtableDeveloperLogEntry(
    val sequence: ULong,
    val timestampUnixMs: ULong,
    val channel: RoundtableDeveloperLogChannel,
    val tableContext: String?,
    val endpoint: String?,
    val direction: String,
    val operation: String,
    val status: String,
    val summary: String,
    val fieldsJson: String,
    val schemaVersion: UInt = 2u,
    val timestamp: String = "",
    val runId: String = "",
    val category: RoundtableDeveloperLogCategory = if (channel == RoundtableDeveloperLogChannel.NOSTR) RoundtableDeveloperLogCategory.NOSTR_DELIVERY else RoundtableDeveloperLogCategory.BITCOIN_WALLET,
    val level: RoundtableDeveloperLogLevel = RoundtableDeveloperLogLevel.INFO,
    val event: String = operation,
    val outcome: String? = null,
    val evidence: String? = null,
    val operationId: String? = null,
    val parentOperationId: String? = null,
    val rootOperationId: String? = null,
    val trigger: String? = null,
    val scheme: String? = null,
    val txid: String? = null,
    val signingSessionId: String? = null,
    val formationCandidateId: String? = null,
    val nostrEventId: String? = null,
    val subscriptionId: String? = null,
    val connectionId: String? = null,
    val revision: ULong? = null,
    val truncatedFields: List<String> = emptyList(),
) {
    val key: String get() = "$schemaVersion:$runId:$sequence"
}

@Serializable data class RoundtableDeveloperLogQuery(
    val categories: List<RoundtableDeveloperLogCategory> = emptyList(),
    val minimumLevel: RoundtableDeveloperLogLevel? = null,
    val tableContext: String? = null,
    val endpoint: String? = null,
    val search: String? = null,
    val operationId: String? = null,
    val txid: String? = null,
    val scheme: String? = null,
    val runId: String? = null,
    val sinceUnixMs: ULong? = null,
    val untilUnixMs: ULong? = null,
    val before: ULong? = null,
    val after: ULong? = null,
    val limit: Int = 100,
) {
    fun withoutCursors() = copy(before = null, after = null)
}

@Serializable data class RoundtableDeveloperLogCapture(
    val level: RoundtableDeveloperLogLevel = RoundtableDeveloperLogLevel.INFO,
    val tableContext: String? = null,
    val categories: List<RoundtableDeveloperLogCategory> = emptyList(),
    val expiresUnixMs: ULong? = null,
)

data class RoundtableDeveloperLogPage(
    val entries: List<RoundtableDeveloperLogEntry>,
    val oldestRetainedSequence: ULong?,
    val latestSequence: ULong,
    val nextBefore: ULong?,
    val persistenceHealthy: Boolean,
    val totalMatching: ULong = entries.size.toULong(),
    val oldestTimestampUnixMs: ULong? = null,
    val latestTimestampUnixMs: ULong? = null,
    val tables: List<String> = emptyList(),
    val categories: List<RoundtableDeveloperLogCategory> = emptyList(),
    val endpoints: List<String> = emptyList(),
    val queueDrops: ULong = 0u,
    val suppressedRecords: ULong = 0u,
    val writeFailures: ULong = 0u,
    val invalidRecords: ULong = 0u,
    val capture: RoundtableDeveloperLogCapture = RoundtableDeveloperLogCapture(),
    val droppedRecords: ULong = 0u,
)

/** Opaque, retained host export. Shared code may display metadata and return the
 * same object to its host's save adapter. Paths, bytes and cleanup authority are
 * host-owned; decoded metadata cannot reconstruct an export capability.
 */
interface RoundtableDeveloperLogExport {
    val recordCount: ULong
    val highWater: ULong
}

/** An immutable explicit context follows queued work rather than a shared mutable session field. */
data class RoundtableOperationContext(val operationId: String, val parentOperationId: String? = null, val trigger: String? = null, val rootOperationId: String? = null)

@Serializable sealed interface RoundtableDeveloperLogCommand {
    @Serializable data object Open : RoundtableDeveloperLogCommand
    @Serializable data object Close : RoundtableDeveloperLogCommand
    @Serializable data class Filter(val query: RoundtableDeveloperLogQuery) : RoundtableDeveloperLogCommand
    @Serializable data class Search(val text: String) : RoundtableDeveloperLogCommand
    @Serializable data class TimeRange(val since: String, val until: String) : RoundtableDeveloperLogCommand
    @Serializable data class Pause(val value: Boolean) : RoundtableDeveloperLogCommand
    @Serializable data class Resumed(val value: Boolean) : RoundtableDeveloperLogCommand
    @Serializable data class Related(val key: String) : RoundtableDeveloperLogCommand
    @Serializable data class Inspect(val key: String?) : RoundtableDeveloperLogCommand
    @Serializable data class Capture(val level: RoundtableDeveloperLogLevel) : RoundtableDeveloperLogCommand
    @Serializable data class Export(val format: RoundtableDeveloperLogFormat) : RoundtableDeveloperLogCommand
    @Serializable data object Older : RoundtableDeveloperLogCommand
    @Serializable data object Refresh : RoundtableDeveloperLogCommand
    @Serializable data object CopyVisible : RoundtableDeveloperLogCommand
    @Serializable data class CopyEntry(val key: String) : RoundtableDeveloperLogCommand
    /** The entry as the journal holds it, for pasting into a report. */
    @Serializable data class CopyJson(val key: String) : RoundtableDeveloperLogCommand
    /** Show what the table message behind a line said, decrypted; null puts it away. */
    @Serializable data class RawEvent(val key: String?) : RoundtableDeveloperLogCommand
    @Serializable data object CopyRawEvent : RoundtableDeveloperLogCommand
}

/**
 * One table message a person asked to see. [json] is what it said, decrypted, or null when it
 * is no longer held. A message's contents include what the journal never records (a proposal's
 * PSBT and memo, signatures, nonces), so they are kept in memory for the current session only
 * and are never part of the journal or an export.
 */
@Serializable data class RoundtableDeveloperLogRawEvent(val key: String, val eventId: String, val json: String?)

@Serializable data class RoundtableDeveloperLogUiState(
    val visible: Boolean = false,
    val filter: RoundtableDeveloperLogQuery = DEFAULT_DEVELOPER_LOG_QUERY,
    val paused: Boolean = false,
    val entries: List<RoundtableDeveloperLogEntry> = emptyList(),
    val loading: Boolean = false,
    val initialized: Boolean = false,
    val latestSequence: ULong = 0u,
    val nextBefore: ULong? = null,
    val oldestRetainedSequence: ULong? = null,
    val totalMatching: ULong = 0u,
    val oldestTimestampUnixMs: ULong? = null,
    val latestTimestampUnixMs: ULong? = null,
    val tables: List<String> = emptyList(),
    val categories: List<RoundtableDeveloperLogCategory> = emptyList(),
    val endpoints: List<String> = emptyList(),
    val queueDrops: ULong = 0u,
    val suppressedRecords: ULong = 0u,
    val writeFailures: ULong = 0u,
    val invalidRecords: ULong = 0u,
    val persistenceHealthy: Boolean = true,
    val capture: RoundtableDeveloperLogCapture = RoundtableDeveloperLogCapture(),
    val capturePending: Boolean = false,
    val exportPending: Boolean = false,
    val inspectedKey: String? = null,
    val rawEvent: RoundtableDeveloperLogRawEvent? = null,
    val error: String? = null,
    val notice: String? = null,
    val generation: Long = 0,
) {
    val quickView get() = RoundtableDeveloperLogView.entries.firstOrNull { it.categories == filter.categories }
    val inspectedEntry get() = entries.firstOrNull { it.key == inspectedKey }
    /** Native history is the only search/filter authority. Never filter just the visible buffer. */
    fun reset(query: RoundtableDeveloperLogQuery = filter) = copy(visible = true, filter = query.withoutCursors(),
        entries = emptyList(), loading = false, initialized = false, latestSequence = 0u, nextBefore = null,
        totalMatching = 0u, inspectedKey = null, rawEvent = null, error = null, notice = null, generation = generation + 1)
    fun close() = copy(visible = false, loading = false, inspectedKey = null, rawEvent = null, generation = generation + 1)
    fun request(older: Boolean = false): RoundtableDeveloperLogRequest? {
        if (!visible || loading || (older && nextBefore == null)) return null
        return RoundtableDeveloperLogRequest(generation,
            filter.copy(before = if (older) nextBefore else null, after = if (!older && initialized) latestSequence else null), older)
    }
    fun accepts(request: RoundtableDeveloperLogRequest) = visible && generation == request.generation && filter == request.query.withoutCursors()
    fun receive(request: RoundtableDeveloperLogRequest, page: RoundtableDeveloperLogPage): RoundtableDeveloperLogUiState {
        if (!accepts(request)) return this
        val merged = (entries + page.entries).associateBy { it.key }.values.sortedByDescending { it.sequence }
        val kept = if (request.older) merged.takeLast(MAX_VISIBLE_DEVELOPER_LOG_ENTRIES) else merged.take(MAX_VISIBLE_DEVELOPER_LOG_ENTRIES)
        // Accepting history does not dismiss an error raised after this request began.
        return copy(entries = kept, loading = false, initialized = true,
            latestSequence = if (request.older) latestSequence else maxOf(latestSequence, page.latestSequence),
            nextBefore = when {
                !initialized || request.older -> page.nextBefore
                merged.size > MAX_VISIBLE_DEVELOPER_LOG_ENTRIES -> kept.lastOrNull()?.sequence
                else -> nextBefore
            }, oldestRetainedSequence = page.oldestRetainedSequence, totalMatching = page.totalMatching,
            oldestTimestampUnixMs = page.oldestTimestampUnixMs, latestTimestampUnixMs = page.latestTimestampUnixMs,
            tables = page.tables, categories = page.categories, endpoints = page.endpoints,
            queueDrops = page.queueDrops, suppressedRecords = page.suppressedRecords,
            writeFailures = page.writeFailures, invalidRecords = page.invalidRecords,
            persistenceHealthy = page.persistenceHealthy, capture = page.capture)
    }
}
const val MAX_VISIBLE_DEVELOPER_LOG_ENTRIES = 500
/** What the log opens on: everything but verbose lines, which a person switches on when they want them. */
val DEFAULT_DEVELOPER_LOG_QUERY = RoundtableDeveloperLogQuery(minimumLevel = RoundtableDeveloperLogLevel.INFO)
data class RoundtableDeveloperLogRequest(val generation: Long, val query: RoundtableDeveloperLogQuery, val older: Boolean)

/** Readable copies include all selected diagnostic fields; full retained exports come from native. */
fun developerLogCopyText(entries: List<RoundtableDeveloperLogEntry>, includeDetails: Boolean = true): String = entries.joinToString("\n") { entry ->
    buildString {
        append("${entry.timestamp.ifEmpty { entry.timestampUnixMs.toString() }} ${entry.level.label} [${entry.category.code}] ${entry.event} ${entry.summary}")
        entry.tableContext?.let { append(" table=$it") }
        entry.operationId?.let { append(" op=$it") }
        entry.txid?.let { append(" txid=$it") }
        entry.endpoint?.let { append(" endpoint=$it") }
        entry.outcome?.let { append(" outcome=$it") }
        entry.evidence?.let { append(" evidence=$it") }
        append(" run=${entry.runId} seq=${entry.sequence}")
        if (includeDetails) {
            entry.parentOperationId?.let { append(" parent=$it") }
            entry.rootOperationId?.let { append(" root=$it") }
            entry.nostrEventId?.let { append(" nostr_event=$it") }
            entry.signingSessionId?.let { append(" signing_session=$it") }
            entry.formationCandidateId?.let { append(" formation_candidate=$it") }
            entry.subscriptionId?.let { append(" subscription=$it") }
            entry.connectionId?.let { append(" connection=$it") }
            entry.scheme?.let { append(" scheme=$it") }
            entry.trigger?.let { append(" trigger=$it") }
            entry.revision?.let { append(" revision=$it") }
            if (entry.fieldsJson.isNotBlank()) append(" fields=${entry.fieldsJson}")
            if (entry.truncatedFields.isNotEmpty()) append(" truncated=${entry.truncatedFields.joinToString(",")}")
        }
    }
}
