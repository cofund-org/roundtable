/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.JsonElement
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.record
import org.roundtable.EnvelopeJson.malformed

internal object RoundtableEnvelopeOpening {
    fun readAction(value: JsonElement): String {
        val (kind, data) = variant(value)
        if (kind != "OpenProposal") malformed()
        return text(fields(data, "txid").getValue("txid"))
    }
    fun writeAction(txid: String, b: Budget): JsonElement =
        record(b, "OpenProposal" to record(b, "txid" to text(txid, b)))
    fun read(value: JsonElement): RoundtableOpeningFacts {
        val v = fields(value, "txid", "settled", "detail", "review", "needs_wallet_refresh")
        return RoundtableOpeningFacts(text(v.getValue("txid")), bool(v.getValue("settled")),
            optional(v.getValue("detail"), RoundtableEnvelopeProjection::readProposalDetail),
            optional(v.getValue("review"), RoundtableEnvelopeScreen::readReview), bool(v.getValue("needs_wallet_refresh")))
    }
    fun write(value: RoundtableOpeningFacts, b: Budget): JsonElement = record(b,
        "txid" to text(value.txid, b), "settled" to bool(value.settled, b),
        "detail" to optional(value.detail, b) { RoundtableEnvelopeProjection.writeProposalDetail(it, b) },
        "review" to optional(value.review, b) { RoundtableEnvelopeScreen.writeReview(it, b) },
        "needs_wallet_refresh" to bool(value.needsWalletRefresh, b))
}
