/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.u16
import org.roundtable.EnvelopeJson.u32
import org.roundtable.EnvelopeJson.u64
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.EnvelopeJson.identity
import org.roundtable.EnvelopeJson.record
import org.roundtable.EnvelopeJson.size
import org.roundtable.EnvelopeJson.finish
import org.roundtable.EnvelopeJson.parse
import org.roundtable.EnvelopeJson.items

/** One captured log page, never authority to query a journal or open an export.
 * The host supplies a fresh label per original query and retains its caller/owner.
 * Framing does not redact raw diagnostic text or qualify browser disclosure.
 */
data class RoundtableDiagnosticFrame(val version: UShort, val transfer: String, val index: UInt, val body: RoundtableDiagnosticPart)
sealed interface RoundtableDiagnosticPart {
    data class Header(val entries: UInt, val tables: UInt, val endpoints: UInt, val page: RoundtableDeveloperLogPage) : RoundtableDiagnosticPart
    data class Entry(val entry: RoundtableDeveloperLogEntry) : RoundtableDiagnosticPart
    data class Tables(val values: List<String>) : RoundtableDiagnosticPart
    data class Endpoints(val values: List<String>) : RoundtableDiagnosticPart
    data object End : RoundtableDiagnosticPart
}
object RoundtableDiagnosticCodec {
    const val VERSION: UShort = 1u
    const val MAX_FRAME_BYTES = 128 * 1024
    const val MAX_TRANSFER_BYTES = 32 * 1024 * 1024
    const val MAX_ENTRIES = 100
    const val MAX_FACETS = 65536
    const val FACETS_PER_FRAME = 64
    private const val MAX_TEXT_BYTES = 32 * 1024
    internal fun validate(frame: RoundtableDiagnosticFrame) {
        if (frame.version != VERSION) throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (RoundtableBridgeValues.transactionId(frame.transfer) == null) identity()
        when (val body = frame.body) {
            is RoundtableDiagnosticPart.Header -> {
                if (body.entries > MAX_ENTRIES.toUInt() || body.tables > MAX_FACETS.toUInt() || body.endpoints > MAX_FACETS.toUInt() ||
                    body.page.categories.size > 8 || body.page.capture.categories.size > 8) size()
                if (body.page.entries.isNotEmpty() || body.page.tables.isNotEmpty() || body.page.endpoints.isNotEmpty()) malformed()
            }
            is RoundtableDiagnosticPart.Tables -> if (body.values.isEmpty() || body.values.size > FACETS_PER_FRAME) size()
            is RoundtableDiagnosticPart.Endpoints -> if (body.values.isEmpty() || body.values.size > FACETS_PER_FRAME) size()
            else -> Unit
        }
    }
    fun encode(frame: RoundtableDiagnosticFrame): ByteArray {
        validate(frame)
        val b = Budget(MAX_FRAME_BYTES)
        val body = when (val p = frame.body) {
            is RoundtableDiagnosticPart.Header -> record(b, "Header" to writeHeader(p,b))
            is RoundtableDiagnosticPart.Entry -> record(b, "Entry" to writeEntry(p.entry,b))
            is RoundtableDiagnosticPart.Tables -> record(b, "Tables" to items(p.values,b) { text(it,b) })
            is RoundtableDiagnosticPart.Endpoints -> record(b, "Endpoints" to items(p.values,b) { text(it,b) })
            RoundtableDiagnosticPart.End -> record(b, "End" to record(b))
        }
        return finish(record(b,"version" to u16(frame.version,b),"transfer" to text(frame.transfer,b),"index" to u32(frame.index,b),"body" to body),MAX_FRAME_BYTES)
    }
    fun decode(bytes: ByteArray): RoundtableDiagnosticFrame {
        val v=fields(parse(bytes,MAX_FRAME_BYTES),"version","transfer","index","body")
        val (kind,data)=variant(v.getValue("body"))
        val body=when(kind) {
            "Header" -> readHeader(data)
            "Entry" -> RoundtableDiagnosticPart.Entry(readEntry(data))
            "Tables" -> RoundtableDiagnosticPart.Tables(items(data).map(::text))
            "Endpoints" -> RoundtableDiagnosticPart.Endpoints(items(data).map(::text))
            "End" -> { fields(data);RoundtableDiagnosticPart.End }
            else -> malformed()
        }
        return RoundtableDiagnosticFrame(u16(v.getValue("version")),text(v.getValue("transfer")),u32(v.getValue("index")),body).also(::validate)
    }
    internal fun readLevel(v: JsonElement) = RoundtableDeveloperLogLevel.entries.firstOrNull { it.name.lowercase()==text(v) } ?: malformed()
    internal fun readCategory(v: JsonElement) = RoundtableDeveloperLogCategory.entries.firstOrNull { it.code==text(v) } ?: malformed()
    private fun readChannel(v: JsonElement) = when(text(v)) { "Nostr" -> RoundtableDeveloperLogChannel.NOSTR; "Bitcoin" -> RoundtableDeveloperLogChannel.BITCOIN; else -> malformed() }
    private fun writeChannel(v: RoundtableDeveloperLogChannel,b: Budget) = text(when(v) { RoundtableDeveloperLogChannel.NOSTR -> "Nostr"; RoundtableDeveloperLogChannel.BITCOIN -> "Bitcoin" },b)
    internal fun writeLevel(v: RoundtableDeveloperLogLevel,b: Budget) = text(v.name.lowercase(),b)
    internal fun writeCategory(v: RoundtableDeveloperLogCategory,b: Budget) = text(v.code,b)
    internal fun readCapture(value: JsonElement): RoundtableDeveloperLogCapture {
        val v=fields(value,"level","table_context","categories","expires_unix_ms")
        return RoundtableDeveloperLogCapture(readLevel(v.getValue("level")),optional(v.getValue("table_context"),::text),items(v.getValue("categories")).map(::readCategory),optional(v.getValue("expires_unix_ms"),::u64))
    }
    internal fun writeCapture(v: RoundtableDeveloperLogCapture,b: Budget): JsonElement = record(b,
        "level" to writeLevel(v.level,b),"table_context" to optional(v.tableContext,b){text(it,b)},
        "categories" to items(v.categories,b){writeCategory(it,b)},"expires_unix_ms" to optional(v.expiresUnixMs,b){u64(it,b)})
    private fun writeParts(v: String,b: Budget): JsonElement {
        if(v.length>MAX_TEXT_BYTES) size()
        val bytes=try { v.encodeToByteArray(throwOnInvalidSequence=true) } catch(_: CharacterCodingException) { malformed() }
        if(bytes.size>MAX_TEXT_BYTES) size()
        val parts=mutableListOf<String>();var offset=0
        while(offset<bytes.size) {
            var end=minOf(offset+4096,bytes.size)
            while(end<bytes.size && (bytes[end].toInt() and 0xc0)==0x80) end--
            parts+=bytes.decodeToString(offset,end,throwOnInvalidSequence=true);offset=end
        }
        return items(parts,b){text(it,b)}
    }
    private fun readParts(v: JsonElement): String {
        val result=StringBuilder();var count=0
        for(part in items(v)) {
            val value=text(part);val bytes=value.encodeToByteArray().size
            if(value.isEmpty() || bytes>4096 || bytes>MAX_TEXT_BYTES-count) malformed()
            count+=bytes;result.append(value)
        }
        return result.toString()
    }
    private fun readEntry(value: JsonElement): RoundtableDeveloperLogEntry {
        val v=fields(value,"sequence","timestamp_unix_ms","channel","table_context","endpoint","direction","operation","status","summary","schema_version","timestamp","run_id","category","level","event","outcome","evidence","operation_id","parent_operation_id","root_operation_id","trigger","scheme","txid","signing_session_id","formation_candidate_id","nostr_event_id","subscription_id","connection_id","revision","fields_json","truncated_fields")
        return RoundtableDeveloperLogEntry(
            sequence = u64(v.getValue("sequence")),
            timestampUnixMs = u64(v.getValue("timestamp_unix_ms")),
            channel = readChannel(v.getValue("channel")),
            tableContext = optional(v.getValue("table_context"),::text),
            endpoint = optional(v.getValue("endpoint"),::text),
            direction = text(v.getValue("direction")),
            operation = text(v.getValue("operation")),
            status = text(v.getValue("status")),
            summary = text(v.getValue("summary")),
            schemaVersion = u32(v.getValue("schema_version")),
            timestamp = text(v.getValue("timestamp")),
            runId = text(v.getValue("run_id")),
            category = readCategory(v.getValue("category")),
            level = readLevel(v.getValue("level")),
            event = text(v.getValue("event")),
            outcome = optional(v.getValue("outcome"),::text),
            evidence = optional(v.getValue("evidence"),::text),
            operationId = optional(v.getValue("operation_id"),::text),
            parentOperationId = optional(v.getValue("parent_operation_id"),::text),
            rootOperationId = optional(v.getValue("root_operation_id"),::text),
            trigger = optional(v.getValue("trigger"),::text),
            scheme = optional(v.getValue("scheme"),::text),
            txid = optional(v.getValue("txid"),::text),
            signingSessionId = optional(v.getValue("signing_session_id"),::text),
            formationCandidateId = optional(v.getValue("formation_candidate_id"),::text),
            nostrEventId = optional(v.getValue("nostr_event_id"),::text),
            subscriptionId = optional(v.getValue("subscription_id"),::text),
            connectionId = optional(v.getValue("connection_id"),::text),
            revision = optional(v.getValue("revision"),::u64),
            fieldsJson = readParts(v.getValue("fields_json")),
            truncatedFields = items(v.getValue("truncated_fields")).map(::text),
        )
    }
    private fun writeEntry(v: RoundtableDeveloperLogEntry,b: Budget): JsonElement = record(b,
        "sequence" to u64(v.sequence,b),
        "timestamp_unix_ms" to u64(v.timestampUnixMs,b),
        "channel" to writeChannel(v.channel,b),
        "table_context" to optional(v.tableContext,b){text(it,b)},
        "endpoint" to optional(v.endpoint,b){text(it,b)},
        "direction" to text(v.direction,b),
        "operation" to text(v.operation,b),
        "status" to text(v.status,b),
        "summary" to text(v.summary,b),
        "schema_version" to u32(v.schemaVersion,b),
        "timestamp" to text(v.timestamp,b),
        "run_id" to text(v.runId,b),
        "category" to writeCategory(v.category,b),
        "level" to writeLevel(v.level,b),
        "event" to text(v.event,b),
        "outcome" to optional(v.outcome,b){text(it,b)},
        "evidence" to optional(v.evidence,b){text(it,b)},
        "operation_id" to optional(v.operationId,b){text(it,b)},
        "parent_operation_id" to optional(v.parentOperationId,b){text(it,b)},
        "root_operation_id" to optional(v.rootOperationId,b){text(it,b)},
        "trigger" to optional(v.trigger,b){text(it,b)},
        "scheme" to optional(v.scheme,b){text(it,b)},
        "txid" to optional(v.txid,b){text(it,b)},
        "signing_session_id" to optional(v.signingSessionId,b){text(it,b)},
        "formation_candidate_id" to optional(v.formationCandidateId,b){text(it,b)},
        "nostr_event_id" to optional(v.nostrEventId,b){text(it,b)},
        "subscription_id" to optional(v.subscriptionId,b){text(it,b)},
        "connection_id" to optional(v.connectionId,b){text(it,b)},
        "revision" to optional(v.revision,b){u64(it,b)},
        "fields_json" to writeParts(v.fieldsJson,b),
        "truncated_fields" to items(v.truncatedFields,b){text(it,b)},
    )
    private fun readHeader(value: JsonElement): RoundtableDiagnosticPart.Header {
        val v=fields(value,"entries","tables","endpoints","oldest_retained_sequence","latest_sequence","next_before","dropped_records","persistence_healthy","total_matching","oldest_timestamp_unix_ms","latest_timestamp_unix_ms","categories","queue_drops","suppressed_records","write_failures","invalid_records","capture")
        val page=RoundtableDeveloperLogPage(entries=emptyList(),
            oldestRetainedSequence = optional(v.getValue("oldest_retained_sequence"),::u64),
            latestSequence = u64(v.getValue("latest_sequence")),
            nextBefore = optional(v.getValue("next_before"),::u64),
            droppedRecords = u64(v.getValue("dropped_records")),
            persistenceHealthy = bool(v.getValue("persistence_healthy")),
            totalMatching = u64(v.getValue("total_matching")),
            oldestTimestampUnixMs = optional(v.getValue("oldest_timestamp_unix_ms"),::u64),
            latestTimestampUnixMs = optional(v.getValue("latest_timestamp_unix_ms"),::u64),
            categories = items(v.getValue("categories")).map(::readCategory),
            queueDrops = u64(v.getValue("queue_drops")),
            suppressedRecords = u64(v.getValue("suppressed_records")),
            writeFailures = u64(v.getValue("write_failures")),
            invalidRecords = u64(v.getValue("invalid_records")),
            capture = readCapture(v.getValue("capture")),
        )
        return RoundtableDiagnosticPart.Header(u32(v.getValue("entries")),u32(v.getValue("tables")),u32(v.getValue("endpoints")),page)
    }
    private fun writeHeader(h: RoundtableDiagnosticPart.Header,b: Budget): JsonElement {
        val v=h.page
        return record(b,"entries" to u32(h.entries,b),"tables" to u32(h.tables,b),"endpoints" to u32(h.endpoints,b),
            "oldest_retained_sequence" to optional(v.oldestRetainedSequence,b){u64(it,b)},
            "latest_sequence" to u64(v.latestSequence,b),
            "next_before" to optional(v.nextBefore,b){u64(it,b)},
            "dropped_records" to u64(v.droppedRecords,b),
            "persistence_healthy" to bool(v.persistenceHealthy,b),
            "total_matching" to u64(v.totalMatching,b),
            "oldest_timestamp_unix_ms" to optional(v.oldestTimestampUnixMs,b){u64(it,b)},
            "latest_timestamp_unix_ms" to optional(v.latestTimestampUnixMs,b){u64(it,b)},
            "categories" to items(v.categories,b){writeCategory(it,b)},
            "queue_drops" to u64(v.queueDrops,b),
            "suppressed_records" to u64(v.suppressedRecords,b),
            "write_failures" to u64(v.writeFailures,b),
            "invalid_records" to u64(v.invalidRecords,b),
            "capture" to writeCapture(v.capture,b),
        )
    }
}

/** Captures detached values once. No chunk invokes or requeries a journal. */
class RoundtableDiagnosticSender(private val label: String, original: RoundtableDeveloperLogPage) {
    private var page: RoundtableDeveloperLogPage?
    private var index=0u
    private var entry=0;private var table=0;private var endpoint=0;private var bytes=0;private var ended=false
    init {
        if(original.entries.size>RoundtableDiagnosticCodec.MAX_ENTRIES || original.tables.size>RoundtableDiagnosticCodec.MAX_FACETS || original.endpoints.size>RoundtableDiagnosticCodec.MAX_FACETS || original.categories.size>8 || original.capture.categories.size>8) size()
        page=original.copy(entries=original.entries.map{it.copy(truncatedFields=it.truncatedFields.toList())},tables=original.tables.toList(),endpoints=original.endpoints.toList(),categories=original.categories.toList(),capture=original.capture.copy(categories=original.capture.categories.toList()))
    }
    fun nextFrame(): ByteArray {
        if(ended) throw RoundtableEnvelopeException(RoundtableEnvelopeError.CONSUMED)
        try {
            val p=checkNotNull(page)
            val part=when {
                index==0u -> RoundtableDiagnosticPart.Header(p.entries.size.toUInt(),p.tables.size.toUInt(),p.endpoints.size.toUInt(),p.copy(entries=emptyList(),tables=emptyList(),endpoints=emptyList()))
                entry<p.entries.size -> RoundtableDiagnosticPart.Entry(p.entries[entry++])
                table<p.tables.size -> RoundtableDiagnosticPart.Tables(p.tables.subList(table,minOf(table+RoundtableDiagnosticCodec.FACETS_PER_FRAME,p.tables.size)).toList()).also{table+=it.values.size}
                endpoint<p.endpoints.size -> RoundtableDiagnosticPart.Endpoints(p.endpoints.subList(endpoint,minOf(endpoint+RoundtableDiagnosticCodec.FACETS_PER_FRAME,p.endpoints.size)).toList()).also{endpoint+=it.values.size}
                else -> RoundtableDiagnosticPart.End.also{ended=true;page=null}
            }
            val result=RoundtableDiagnosticCodec.encode(RoundtableDiagnosticFrame(RoundtableDiagnosticCodec.VERSION,label,index,part))
            if(result.size>RoundtableDiagnosticCodec.MAX_TRANSFER_BYTES-bytes) size()
            index++;bytes+=result.size;return result
        } catch(failure: Exception) { ended=true;page=null;throw failure }
    }
}
/** No partially received page is observable. Errors and successful completion are terminal. */
class RoundtableDiagnosticReceiver(private val label: String) {
    private var header: RoundtableDiagnosticPart.Header?=null
    private val entries=mutableListOf<RoundtableDeveloperLogEntry>()
    private val tables=mutableListOf<String>();private val endpoints=mutableListOf<String>()
    private var index=0u;private var bytes=0;private var ended=false
    private fun refuse(): Nothing = throw RoundtableEnvelopeException(RoundtableEnvelopeError.CORRELATION)
    fun accept(frame: ByteArray): RoundtableDeveloperLogPage? {
        if(ended) throw RoundtableEnvelopeException(RoundtableEnvelopeError.CONSUMED)
        try { return acceptInner(frame) }
        catch(failure: Exception) { ended=true;header=null;entries.clear();tables.clear();endpoints.clear();throw failure }
    }
    private fun acceptInner(bytes: ByteArray): RoundtableDeveloperLogPage? {
        if(bytes.size>RoundtableDiagnosticCodec.MAX_TRANSFER_BYTES-this.bytes) size()
        val frame=RoundtableDiagnosticCodec.decode(bytes)
        if(frame.transfer!=label || frame.index!=index) refuse()
        index++;this.bytes+=bytes.size
        val part=frame.body
        if(part is RoundtableDiagnosticPart.Header) {
            if(header!=null || frame.index!=0u) refuse()
            header=part;return null
        }
        val h=header ?: refuse()
        when(part) {
            is RoundtableDiagnosticPart.Entry -> {
                if(entries.size.toUInt()>=h.entries || tables.isNotEmpty() || endpoints.isNotEmpty()) refuse()
                entries+=part.entry
            }
            is RoundtableDiagnosticPart.Tables -> {
                if(entries.size.toUInt()!=h.entries || endpoints.isNotEmpty() || part.values.size.toUInt()>h.tables-tables.size.toUInt()) refuse()
                tables+=part.values
            }
            is RoundtableDiagnosticPart.Endpoints -> {
                if(entries.size.toUInt()!=h.entries || tables.size.toUInt()!=h.tables || part.values.size.toUInt()>h.endpoints-endpoints.size.toUInt()) refuse()
                endpoints+=part.values
            }
            RoundtableDiagnosticPart.End -> {
                if(entries.size.toUInt()!=h.entries || tables.size.toUInt()!=h.tables || endpoints.size.toUInt()!=h.endpoints) refuse()
                val page=h.page.copy(entries=entries.toList(),tables=tables.toList(),endpoints=endpoints.toList())
                ended=true;header=null;entries.clear();tables.clear();endpoints.clear();return page
            }
            else -> refuse()
        }
        return null
    }
}
