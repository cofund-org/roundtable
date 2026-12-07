/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.record
import org.roundtable.EnvelopeJson.u64
import org.roundtable.EnvelopeJson.u32
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.items
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.RoundtableDiagnosticCodec.readLevel
import org.roundtable.RoundtableDiagnosticCodec.writeLevel
import org.roundtable.RoundtableDiagnosticCodec.readCategory
import org.roundtable.RoundtableDiagnosticCodec.writeCategory
import org.roundtable.RoundtableDiagnosticCodec.readCapture
import org.roundtable.RoundtableDiagnosticCodec.writeCapture

internal object RoundtableEnvelopeDiagnostic {
    private fun readQuery(value: JsonElement): RoundtableDeveloperLogQuery {
        val v = fields(value,"categories","minimum_level","table_context","endpoint","search","operation_id","txid","scheme","run_id","since_unix_ms","until_unix_ms","before","after","limit")
        val limit = u32(v.getValue("limit")); if (limit !in 1u..100u) malformed()
        return RoundtableDeveloperLogQuery(
            categories=items(v.getValue("categories")).map(::readCategory), minimumLevel=optional(v.getValue("minimum_level"),::readLevel),
            tableContext=optional(v.getValue("table_context"),::text), endpoint=optional(v.getValue("endpoint"),::text), search=optional(v.getValue("search"),::text),
            operationId=optional(v.getValue("operation_id"),::text), txid=optional(v.getValue("txid"),::text), scheme=optional(v.getValue("scheme"),::text), runId=optional(v.getValue("run_id"),::text),
            sinceUnixMs=optional(v.getValue("since_unix_ms"),::u64), untilUnixMs=optional(v.getValue("until_unix_ms"),::u64), before=optional(v.getValue("before"),::u64), after=optional(v.getValue("after"),::u64),
            limit=limit.toInt())
    }
    private fun writeQuery(v: RoundtableDeveloperLogQuery,b: Budget): JsonElement = record(b,
        "categories" to items(v.categories,b){writeCategory(it,b)}, "minimum_level" to optional(v.minimumLevel,b){writeLevel(it,b)},
        "table_context" to optional(v.tableContext,b){text(it,b)}, "endpoint" to optional(v.endpoint,b){text(it,b)}, "search" to optional(v.search,b){text(it,b)},
        "operation_id" to optional(v.operationId,b){text(it,b)}, "txid" to optional(v.txid,b){text(it,b)}, "scheme" to optional(v.scheme,b){text(it,b)}, "run_id" to optional(v.runId,b){text(it,b)},
        "since_unix_ms" to optional(v.sinceUnixMs,b){u64(it,b)}, "until_unix_ms" to optional(v.untilUnixMs,b){u64(it,b)}, "before" to optional(v.before,b){u64(it,b)}, "after" to optional(v.after,b){u64(it,b)},
        "limit" to u32(v.limit.toUInt(),b))
    fun readAction(value: JsonElement): RoundtableDiagnosticAction {
        val (kind,data) = variant(value)
        return when(kind) {
            "Query" -> fields(data,"query").let { RoundtableDiagnosticAction.Query(readQuery(it.getValue("query"))) }
            "Export" -> fields(data,"query").let { RoundtableDiagnosticAction.Export(readQuery(it.getValue("query"))) }
            "Capture" -> fields(data,"level","table_context","categories").let { RoundtableDiagnosticAction.Capture(readLevel(it.getValue("level")),optional(it.getValue("table_context"),::text),items(it.getValue("categories")).map(::readCategory)) }
            "Flush" -> fields(data,"timeout_ms").let { RoundtableDiagnosticAction.Flush(u32(it.getValue("timeout_ms"))) }
            else -> malformed()
        }
    }
    fun writeAction(v: RoundtableDiagnosticAction,b: Budget): JsonElement = when(v) {
        is RoundtableDiagnosticAction.Query -> record(b,"Query" to record(b,"query" to writeQuery(v.query,b)))
        is RoundtableDiagnosticAction.Export -> record(b,"Export" to record(b,"query" to writeQuery(v.query,b)))
        is RoundtableDiagnosticAction.Capture -> record(b,"Capture" to record(b,"level" to writeLevel(v.level,b),"table_context" to optional(v.tableContext,b){text(it,b)},"categories" to items(v.categories,b){writeCategory(it,b)}))
        is RoundtableDiagnosticAction.Flush -> record(b,"Flush" to record(b,"timeout_ms" to u32(v.timeoutMs,b)))
    }
    fun readResult(value: JsonElement): RoundtableDiagnosticResult {
        val (kind,data) = variant(value)
        return when(kind) {
            "PageFrames" -> fields(data,"transfer","frame_count").let { RoundtableDiagnosticResult.PageFrames(text(it.getValue("transfer")),u32(it.getValue("frame_count"))) }
            "Capture" -> fields(data,"capture").let { RoundtableDiagnosticResult.Capture(readCapture(it.getValue("capture"))) }
            "Export" -> fields(data,"record_count","high_water").let { RoundtableDiagnosticResult.Export(u64(it.getValue("record_count")),u64(it.getValue("high_water"))) }
            "Flushed" -> fields(data,"completed").let { RoundtableDiagnosticResult.Flushed(bool(it.getValue("completed"))) }
            else -> malformed()
        }
    }
    fun writeResult(v: RoundtableDiagnosticResult,b: Budget): JsonElement = when(v) {
        is RoundtableDiagnosticResult.PageFrames -> record(b,"PageFrames" to record(b,"transfer" to text(v.transfer,b),"frame_count" to u32(v.frameCount,b)))
        is RoundtableDiagnosticResult.Capture -> record(b,"Capture" to record(b,"capture" to writeCapture(v.capture,b)))
        is RoundtableDiagnosticResult.Export -> record(b,"Export" to record(b,"record_count" to u64(v.recordCount,b),"high_water" to u64(v.highWater,b)))
        is RoundtableDiagnosticResult.Flushed -> record(b,"Flushed" to record(b,"completed" to bool(v.completed,b)))
    }
}
