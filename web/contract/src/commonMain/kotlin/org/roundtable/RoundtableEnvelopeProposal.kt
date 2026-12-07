/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.u32
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.EnvelopeJson.record

/** Public observations; original host lifetime and deadline remain off the wire. */
sealed interface RoundtableProposalQuery {
    data class Page(val cursor: String?, val limit: UInt) : RoundtableProposalQuery
    data class Window(val anchor: String?, val direction: RoundtableSessionPageDirection, val limit: UInt) : RoundtableProposalQuery
    data class DismissedWindow(val anchor: String?, val direction: RoundtableSessionPageDirection, val limit: UInt) : RoundtableProposalQuery
    data class Detail(val txid: String) : RoundtableProposalQuery
    data class Overlaps(val txid: String, val cursor: String?, val limit: UInt) : RoundtableProposalQuery
}
sealed interface RoundtableProposalQueryResult {
    data class Page(val page: RoundtableSessionProposalPage) : RoundtableProposalQueryResult
    data class Window(val window: RoundtableSessionProposalWindow) : RoundtableProposalQueryResult
    data class Detail(val detail: RoundtableSessionProposalDetail) : RoundtableProposalQueryResult
}
fun RoundtableProposalQuery.matches(result: RoundtableProposalQueryResult): Boolean = when (this) {
    is RoundtableProposalQuery.Page, is RoundtableProposalQuery.Overlaps -> result is RoundtableProposalQueryResult.Page
    is RoundtableProposalQuery.Window, is RoundtableProposalQuery.DismissedWindow -> result is RoundtableProposalQueryResult.Window
    is RoundtableProposalQuery.Detail -> result is RoundtableProposalQueryResult.Detail && result.detail.motion.txid == txid
}
internal object RoundtableEnvelopeProposal {
    fun readQuery(value: JsonElement): RoundtableProposalQuery {
        val (kind, data) = variant(value)
        return when (kind) {
            "Page" -> fields(data, "cursor", "limit").let { RoundtableProposalQuery.Page(optional(it.getValue("cursor"), ::text), u32(it.getValue("limit"))) }
            "Window", "DismissedWindow" -> fields(data, "anchor", "direction", "limit").let {
                val anchor = optional(it.getValue("anchor"), ::text)
                val direction = RoundtableEnvelopeProjection.readPageDirection(it.getValue("direction"))
                val limit = u32(it.getValue("limit"))
                if (kind == "Window") RoundtableProposalQuery.Window(anchor, direction, limit)
                else RoundtableProposalQuery.DismissedWindow(anchor, direction, limit)
            }
            "Detail" -> RoundtableProposalQuery.Detail(text(fields(data, "txid").getValue("txid")))
            "Overlaps" -> fields(data, "txid", "cursor", "limit").let { RoundtableProposalQuery.Overlaps(text(it.getValue("txid")), optional(it.getValue("cursor"), ::text), u32(it.getValue("limit"))) }
            else -> malformed()
        }
    }
    fun writeQuery(v: RoundtableProposalQuery, b: Budget): JsonElement = when (v) {
        is RoundtableProposalQuery.Page -> record(b, "Page" to record(b, "cursor" to optional(v.cursor, b) { text(it,b) }, "limit" to u32(v.limit,b)))
        is RoundtableProposalQuery.Window -> record(b, "Window" to window(v.anchor,v.direction,v.limit,b))
        is RoundtableProposalQuery.DismissedWindow -> record(b, "DismissedWindow" to window(v.anchor,v.direction,v.limit,b))
        is RoundtableProposalQuery.Detail -> record(b, "Detail" to record(b, "txid" to text(v.txid,b)))
        is RoundtableProposalQuery.Overlaps -> record(b, "Overlaps" to record(b, "txid" to text(v.txid,b), "cursor" to optional(v.cursor,b) { text(it,b) }, "limit" to u32(v.limit,b)))
    }
    private fun window(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, b: Budget) = record(b,
        "anchor" to optional(anchor,b) { text(it,b) }, "direction" to RoundtableEnvelopeProjection.writePageDirection(direction,b), "limit" to u32(limit,b))
    fun readResult(value: JsonElement): RoundtableProposalQueryResult {
        val (kind,data) = variant(value)
        return when (kind) {
            "Page" -> RoundtableProposalQueryResult.Page(RoundtableEnvelopeProjection.readProposalPage(fields(data,"page").getValue("page")))
            "Window" -> RoundtableProposalQueryResult.Window(RoundtableEnvelopeProjection.readProposalWindow(fields(data,"window").getValue("window")))
            "Detail" -> RoundtableProposalQueryResult.Detail(RoundtableEnvelopeProjection.readProposalDetail(fields(data,"detail").getValue("detail")))
            else -> malformed()
        }
    }
    fun writeResult(v: RoundtableProposalQueryResult,b: Budget): JsonElement = when (v) {
        is RoundtableProposalQueryResult.Page -> record(b,"Page" to record(b,"page" to RoundtableEnvelopeProjection.writeProposalPage(v.page,b)))
        is RoundtableProposalQueryResult.Window -> record(b,"Window" to record(b,"window" to RoundtableEnvelopeProjection.writeProposalWindow(v.window,b)))
        is RoundtableProposalQueryResult.Detail -> record(b,"Detail" to record(b,"detail" to RoundtableEnvelopeProjection.writeProposalDetail(v.detail,b)))
    }
}
