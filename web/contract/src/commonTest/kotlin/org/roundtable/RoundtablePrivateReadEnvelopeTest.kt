/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtablePrivateReadEnvelopeTest {
    private fun rows() = Json.parseToJsonElement(EnvelopeGoldenData.read("app-private-read-v11")).jsonArray
    private fun raw(i: Int, key: String) = rows()[i].jsonObject.getValue(key).jsonPrimitive.content
    private fun request(i: Int) = RoundtableEnvelopeCodec.decodeRequest(raw(i, "request").encodeToByteArray())
    private fun response(i: Int) = RoundtableEnvelopeCodec.decodeResponse(raw(i, "response").encodeToByteArray())
    private fun refused(block: () -> Unit) = assertFailsWith<RoundtableEnvelopeException>(block = block)

    @Test fun privateMetadataKeepsExactCorrelationAndContainsNoWordPayload() {
        for (i in rows().indices) {
            assertEquals(raw(i, "request"), RoundtableEnvelopeCodec.encodeRequest(request(i)).decodeToString())
            assertEquals(raw(i, "response"), RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString())
            assertSame(RoundtableEnvelopeResponseBody.PrivateReady, response(i).body)
            for (v in 1..10) {
                refused { RoundtableEnvelopeCodec.encodeRequest(request(i).copy(version = v.toUShort())) }
                refused { RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version = v.toUShort())) }
            }
        }
        val q = request(1).body as RoundtableEnvelopeRequestBody.PrivateRead
        assertEquals(9_007_199_254_740_993uL, q.now); assertEquals(ULong.MAX_VALUE, q.budgetMs)
    }

    @Test fun privateMarkersCannotContainWordsRetrievalReferencesOrDeliveryClaims() {
        for (field in listOf("words", "seed", "reference", "file", "owner", "delivered")) {
            for (value in listOf(JsonPrimitive("not-a-real-secret"), JsonArray(emptyList()), JsonPrimitive(true))) {
                for (reply in listOf(false, true)) {
                    val row = Json.parseToJsonElement(raw(0, if (reply) "response" else "request")).jsonObject
                    val kind = if (reply) "PrivateReady" else "PrivateRead"
                    val data = row.getValue("body").jsonObject.getValue(kind).jsonObject
                    val changed = JsonObject(row + ("body" to JsonObject(mapOf(kind to JsonObject(data + (field to value))))))
                    refused { if (reply) RoundtableEnvelopeCodec.decodeResponse(changed.toString().encodeToByteArray()) else RoundtableEnvelopeCodec.decodeRequest(changed.toString().encodeToByteArray()) }
                }
            }
        }
        for (body in listOf(JsonPrimitive("PrivateReady"), JsonObject(mapOf("PrivateReady" to JsonNull)))) {
            val row = Json.parseToJsonElement(raw(0, "response")).jsonObject
            refused { RoundtableEnvelopeCodec.decodeResponse(JsonObject(row + ("body" to body)).toString().encodeToByteArray()) }
        }
    }

    @Test fun onlyThePrivateReadActionAndOriginalFieldsAreAccepted() {
        for (action in listOf("Snapshot", "PublicAgreement", "ReconcileHardware", "SignPayment")) {
            refused { RoundtableEnvelopeCodec.decodeRequest(raw(0, "request").replace("SoftwareCustodyWords", action).encodeToByteArray()) }
        }
        val row = Json.parseToJsonElement(raw(0, "request")).jsonObject
        val data = row.getValue("body").jsonObject.getValue("PrivateRead").jsonObject
        for (field in listOf("action", "now", "budget_ms")) {
            val changed = JsonObject(row + ("body" to JsonObject(mapOf("PrivateRead" to JsonObject(data - field)))))
            refused { RoundtableEnvelopeCodec.decodeRequest(changed.toString().encodeToByteArray()) }
        }
        val canonical = raw(0, "request")
        val alternative = canonical.replace("\"action\":\"SoftwareCustodyWords\"", "\"action\":{\"SoftwareCustodyWords\":null}")
        assertEquals(canonical, RoundtableEnvelopeCodec.encodeRequest(RoundtableEnvelopeCodec.decodeRequest(alternative.encodeToByteArray())).decodeToString())
    }

    @Test fun aPrivateMarkerCannotRenewAReadCompleteAnotherFamilyOrSurviveRetirement() {
        fun host() = RoundtableAppChannel<Any>("23".repeat(32), { "b".repeat(64) }, { true })
        val h = host(); val call = h.admit(h.issue(request(0).body)); var starts = 0
        h.start(call) { starts++ }
        val ready = h.response(call, RoundtableEnvelopeResponseBody.PrivateReady)
        refused { h.accept(call, ready.copy(request = "c".repeat(64))) }
        h.accept(call, ready); refused { h.accept(call, ready) }; refused { h.start(call) { starts++ } }
        assertEquals(1, starts)
        val other = h.admit(h.issue(RoundtableEnvelopeRequestBody.PublicRead(RoundtablePublicRead.AGREEMENT, 0u, 10000u)))
        h.start(other) {}; refused { h.accept(other, h.response(other, RoundtableEnvelopeResponseBody.PrivateReady)) }
        h.releaseAfterDrain(other)
        val owner = host(); val pending = owner.admit(owner.issue(request(0).body)); owner.start(pending) {}
        owner.retire(); refused { owner.accept(pending, owner.response(pending, RoundtableEnvelopeResponseBody.PrivateReady)) }
        owner.releaseAfterDrain(pending)
    }
}
