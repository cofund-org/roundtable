/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableFaultEnvelopeTest {
    private fun frames() = Json.parseToJsonElement(EnvelopeGoldenData.read("app-failures-v5")).jsonArray
    private fun raw(row: JsonElement, field: String) = row.jsonObject.getValue(field).jsonPrimitive.content
    private fun host() = RoundtableAppChannel<Any>("a".repeat(64), { "b".repeat(64) }, { true })
    private fun rejected(reason: RoundtableEnvelopeError, block: () -> Unit) = assertEquals(reason, assertFailsWith<RoundtableEnvelopeException>(block = block).reason)
    @Test fun canonicalFailuresKeepEveryCategoryAndExecutionStatusWithoutPrivateText() {
        assertEquals(16, frames().size)
        val statuses = mutableSetOf<RoundtableExecutionStatus>()
        for (row in frames()) {
            val request = RoundtableEnvelopeCodec.decodeRequest(raw(row, "request").encodeToByteArray())
            val reply = RoundtableEnvelopeCodec.decodeResponse(raw(row, "response").encodeToByteArray())
            assertEquals(raw(row, "request"), RoundtableEnvelopeCodec.encodeRequest(request).decodeToString())
            assertEquals(raw(row, "response"), RoundtableEnvelopeCodec.encodeResponse(reply).decodeToString())
            val failure = (reply.body as RoundtableEnvelopeResponseBody.Fault).failure
            failure.executionStatus?.let(statuses::add)
            val error = RoundtableOperationException(failure)
            assertNull(error.cause)
            assertEquals("RoundTable operation failed (${failure.diagnosticCode})", error.message)
            for (version in listOf<UShort>(1u, 2u, 3u, 4u)) {
                rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeResponse(reply.copy(version = version)) }
                rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.decodeResponse(raw(row, "response").replace("\"version\":5", "\"version\":$version").encodeToByteArray()) }
            }
        }
        assertEquals(RoundtableExecutionStatus.entries.toSet(), statuses)
    }
    @Test fun missingFieldsUnknownKindsAndInjectedPrivateTextOrAuthorityRefuse() {
        val original = Json.parseToJsonElement(raw(frames()[0], "response")).jsonObject
        val invalid = listOf("\"private text\"", "{\"Database\":\"private\"}", "{\"Execution\":{}}",
            "{\"Execution\":{\"status\":\"NotStarted\"}}", "{\"Execution\":{\"status\":\"Deferred\",\"retry\":true}}",
            "{\"Execution\":{\"status\":\"Deadline\",\"details\":\"private\"}}", "{\"Execution\":{\"status\":\"Canceled\",\"invocation\":\"NotInvoked\"}}",
            "{\"WrongRoundtableFile\":{}}", "{\"WrongRoundtableFile\":{\"found_table\":1}}",
            "{\"WrongRoundtableFile\":{\"found_table\":true,\"path\":\"private\"}}")
        for (fault in invalid) {
            val bytes = JsonObject(original + ("body" to JsonObject(mapOf("Fault" to Json.parseToJsonElement(fault))))).toString().encodeToByteArray()
            rejected(RoundtableEnvelopeError.MALFORMED) { RoundtableEnvelopeCodec.decodeResponse(bytes) }
        }
    }
    @Test fun errorsRequireStartedOriginalCallsAndCannotBeReplayedOrCrossChannels() {
        val h = host(); val other = host()
        val request = h.issue(RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.Drive, 1u))
        val call = h.admit(request); var constructions = 0
        val fault = RoundtableEnvelopeResponseBody.Fault(RoundtableOperationFailure.Execution(RoundtableExecutionStatus.CANCELED))
        val reply = h.response(call, fault)
        rejected(RoundtableEnvelopeError.CORRELATION) { h.accept(call, reply) }
        h.start(call) { constructions++ }
        for (wrong in listOf(reply.copy(channel = "c".repeat(64)), reply.copy(message = 2u), reply.copy(request = "d".repeat(64))))
            rejected(RoundtableEnvelopeError.CORRELATION) { h.accept(call, wrong) }
        rejected(RoundtableEnvelopeError.CORRELATION) { other.accept(call, reply) }
        assertEquals(1, h.pendingCount)
        assertEquals(fault, h.accept(call, reply))
        rejected(RoundtableEnvelopeError.CONSUMED) { h.accept(call, reply) }
        rejected(RoundtableEnvelopeError.CONSUMED) { h.admit(request) }
        assertEquals(1, constructions); assertEquals(0, h.pendingCount)
        val retained = h.admit(h.issue(request.body)); h.start(retained) { constructions++ }; h.retire()
        rejected(RoundtableEnvelopeError.RETIRED) { h.accept(retained, h.response(retained, fault)) }
        assertEquals(1, h.pendingCount); h.releaseAfterDrain(retained)
        assertEquals(0, h.pendingCount); assertEquals(2, constructions)
    }
    @Test fun allRequestFamiliesCanFailWithoutCreatingACommandReceipt() {
        for (name in listOf("envelopes-v1", "commands-v1", "app-reads-v2", "app-archives-v3", "app-network-v4")) {
            for (row in Json.parseToJsonElement(EnvelopeGoldenData.read(name)).jsonArray) {
                val original = RoundtableEnvelopeCodec.decodeRequest(raw(row, "request").encodeToByteArray())
                // Codec correlation applies to every family. Live file/review
                // registries still have their own admission requirements.
                val reply = RoundtableEnvelopeResponse(5u, original.channel, original.message, "b".repeat(64),
                    RoundtableEnvelopeResponseBody.Fault(RoundtableOperationFailure.Execution(RoundtableExecutionStatus.NEEDS_RECONCILE)))
                val bytes = RoundtableEnvelopeCodec.encodeResponse(reply)
                assertEquals(reply, RoundtableEnvelopeCodec.decodeResponse(bytes))
                assertFalse(bytes.decodeToString().contains("invocation"))
            }
        }
    }
}
