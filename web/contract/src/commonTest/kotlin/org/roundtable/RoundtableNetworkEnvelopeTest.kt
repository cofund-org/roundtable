/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableNetworkEnvelopeTest {
    private fun frames() = Json.parseToJsonElement(EnvelopeGoldenData.read("app-network-v4")).jsonArray
    private fun raw(index: Int, field: String) = frames()[index].jsonObject.getValue(field).jsonPrimitive.content
    private fun request(index: Int) = RoundtableEnvelopeCodec.decodeRequest(raw(index, "request").encodeToByteArray())
    private fun response(index: Int) = RoundtableEnvelopeCodec.decodeResponse(raw(index, "response").encodeToByteArray())
    private fun host() = RoundtableAppChannel<Any>("a".repeat(64), { "b".repeat(64) }, { true })
    private fun rejected(reason: RoundtableEnvelopeError, block: () -> Unit) = assertEquals(reason, assertFailsWith<RoundtableEnvelopeException>(block = block).reason)
    @Test fun frozenFramesPreserveExactRequestsAndCompleteSnapshots() {
        assertEquals(8, frames().size)
        for (index in frames().indices) {
            assertEquals(raw(index, "request"), RoundtableEnvelopeCodec.encodeRequest(request(index)).decodeToString())
            assertEquals(raw(index, "response"), RoundtableEnvelopeCodec.encodeResponse(response(index)).decodeToString())
        }
        assertEquals(UInt.MAX_VALUE, ((request(3).body as RoundtableEnvelopeRequestBody.Wallet).operation as RoundtableWalletOperation.Recovery).stopGap)
        assertEquals(9007199254740993uL, ((request(4).body as RoundtableEnvelopeRequestBody.Wallet).operation as RoundtableWalletOperation.Chain).currentTimeSeconds)
        assertEquals(ULong.MAX_VALUE, ((request(7).body as RoundtableEnvelopeRequestBody.Relay).operation as RoundtableRelayOperation.Deliver).budgetMs)
    }
    @Test fun oldVersionsMissingFieldsNumericCoercionAndWireAuthorityRefuse() {
        for (index in listOf(0, 7)) for (version in listOf<UShort>(1u, 2u, 3u)) {
            rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeRequest(request(index).copy(version = version)) }
            rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeResponse(response(index).copy(version = version)) }
        }
        val raw = raw(6, "request")
        for (bad in listOf(raw.replace("\"budget_ms\":\"0\"", "\"budget_ms\":0"),
            raw.replace("\"budget_ms\":\"0\"", "\"budget_ms\":\"01\""),
            raw.replace(",\"electrum_endpoint\":null", ""),
            raw.replace("\"Relay\":{", "\"Relay\":{\"owner\":\"forged\","),
            raw.replace("\"now\":\"18446744073709551615\"", "\"now\":0"))) {
            assertNotEquals(raw, bad)
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeRequest(bad.encodeToByteArray()) }
        }
        assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeRequest(request(0).copy(
            body = RoundtableEnvelopeRequestBody.Wallet("x".repeat(4097), RoundtableWalletOperation.Refresh))) }
    }
    @Test fun allFieldsParticipateInCorrelationWithoutClampingTheRequestedBudget() {
        val originals = listOf(
            RoundtableEnvelopeRequestBody.Wallet("endpoint", RoundtableWalletOperation.Recovery(1000u)),
            RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.Deliver(ULong.MAX_VALUE, null), ULong.MAX_VALUE))
        val variants = listOf(listOf(
            RoundtableEnvelopeRequestBody.Wallet("changed", RoundtableWalletOperation.Recovery(1000u)),
            RoundtableEnvelopeRequestBody.Wallet("endpoint", RoundtableWalletOperation.Recovery(20u))), listOf(
            RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.Deliver(12000u, null), ULong.MAX_VALUE),
            RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.Deliver(ULong.MAX_VALUE, "endpoint"), ULong.MAX_VALUE),
            RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.Deliver(ULong.MAX_VALUE, null), 0u)))
        for (index in originals.indices) {
            val r = request(0).copy(body = originals[index])
            for (changed in variants[index]) assertFalse(RoundtableEnvelopeCodec.requestDigestPreimage(r)
                .contentEquals(RoundtableEnvelopeCodec.requestDigestPreimage(r.copy(body = changed))))
        }
    }
    @Test fun actualChannelRequiresOriginalKindSingleConstructionAndRetainsUntilDrain() {
        for (index in listOf(0, 7)) {
            val h = host(); val q = h.issue(request(index).body)
            val call = h.admit(RoundtableEnvelopeCodec.decodeRequest(RoundtableEnvelopeCodec.encodeRequest(q)))
            var invoked = 0; h.start(call) { invoked++ }
            rejected(RoundtableEnvelopeError.CONSUMED) { h.start(call) { invoked++ } }
            rejected(RoundtableEnvelopeError.CORRELATION) { h.accept(call, h.response(call, response(if (index == 0) 7 else 0).body)) }
            assertEquals(response(index).body, h.accept(call, h.response(call, response(index).body)))
            assertEquals(1, invoked); assertEquals(0, h.pendingCount)
            rejected(RoundtableEnvelopeError.CONSUMED) { h.admit(q) }
            val pending = h.admit(h.issue(request(index).body)); h.start(pending) { invoked++ }; h.retire()
            assertEquals(1, h.pendingCount)
            rejected(RoundtableEnvelopeError.RETIRED) { h.accept(pending, h.response(pending, response(index).body)) }
            assertEquals(2, invoked); h.releaseAfterDrain(pending); assertEquals(0, h.pendingCount)
        }
    }
    @Test fun passiveWalletPollCarriesHostContextOnVersion25() {
        val context = RoundtableOperationContext("wallet-operation", "worker", "scheduled", "root")
        val q = request(0).copy(version = 25u, body = RoundtableEnvelopeRequestBody.Wallet("backend", RoundtableWalletOperation.Poll, context))
        assertEquals(q, RoundtableEnvelopeCodec.decodeRequest(RoundtableEnvelopeCodec.encodeRequest(q)))
        rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeRequest(q.copy(version = 24u)) }
        val r = response(0).copy(version = 25u, body = RoundtableEnvelopeResponseBody.Failure("prepare",
            RoundtableCommandFailure(RoundtableCommandFailureReason.DUST_AMOUNT, RoundtableCommandFailureStage.BUILD_CANDIDATE)))
        assertEquals(r, RoundtableEnvelopeCodec.decodeResponse(RoundtableEnvelopeCodec.encodeResponse(r)))
        rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeResponse(r.copy(version = 24u)) }
    }
    @Test fun signingContinuationRequiresCurrentVersionAndCannotCarryNewAuthority() {
        val q = request(7).copy(version = RoundtableEnvelopeCodec.VERSION,
            body = RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.ContinueSigning, 10000u))
        val bytes = RoundtableEnvelopeCodec.encodeRequest(q)
        assertEquals(q, RoundtableEnvelopeCodec.decodeRequest(bytes))
        val drive = q.copy(body = RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.Drive, 10000u))
        assertFalse(RoundtableEnvelopeCodec.requestDigestPreimage(q).contentEquals(RoundtableEnvelopeCodec.requestDigestPreimage(drive)))
        rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeRequest(q.copy(version = 19u)) }
        val raw = bytes.decodeToString()
        for (field in listOf("owner", "deadline", "budget_ms", "act", "manifest")) {
            val bad = raw.replace("\"Relay\":{", "\"Relay\":{\"$field\":\"forged\",")
            assertNotEquals(raw, bad)
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeRequest(bad.encodeToByteArray()) }
        }
    }
    @Test fun selectedReviewChainRoundTripsWithoutChangingEarlierWalletRequests() {
        val request = request(4)
        val wallet = request.body as RoundtableEnvelopeRequestBody.Wallet
        val review = request.copy(version = 27u, body = wallet.copy(operation = RoundtableWalletOperation.ReviewChain(ULong.MAX_VALUE)))
        val bytes = RoundtableEnvelopeCodec.encodeRequest(review)
        assertEquals(review, RoundtableEnvelopeCodec.decodeRequest(bytes))
        rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeRequest(review.copy(version = 26u)) }
    }

    @Test fun signingReadyHintDefaultsClosedAndStrictlyRoundTrips() {
        val old = raw(7, "response")
        val extended = old.replace("\"work\":{", "\"work\":{\"signing_continuation_ready\":true,")
        assertNotEquals(old, extended)
        val decoded = RoundtableEnvelopeCodec.decodeResponse(extended.encodeToByteArray())
        val encoded = RoundtableEnvelopeCodec.encodeResponse(decoded)
        assertTrue(encoded.decodeToString().contains("\"signing_continuation_ready\":true"))
        assertEquals(decoded, RoundtableEnvelopeCodec.decodeResponse(encoded))
        for (bad in listOf("null", "\"true\"", "1", "{}")) {
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeResponse(
                extended.replace("\"signing_continuation_ready\":true", "\"signing_continuation_ready\":$bad").encodeToByteArray()) }
        }
    }
    @Test fun publicInboxContinuationRequiresCurrentVersionAndCannotCarryNewAuthority() {
        val q = request(7).copy(version = RoundtableEnvelopeCodec.VERSION,
            body = RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.ContinuePublicInbox, 10000u))
        val bytes = RoundtableEnvelopeCodec.encodeRequest(q)
        assertEquals(q, RoundtableEnvelopeCodec.decodeRequest(bytes))
        val drive = q.copy(body = RoundtableEnvelopeRequestBody.Relay(RoundtableRelayOperation.Drive, 10000u))
        assertFalse(RoundtableEnvelopeCodec.requestDigestPreimage(q).contentEquals(RoundtableEnvelopeCodec.requestDigestPreimage(drive)))
        rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeRequest(q.copy(version = 20u)) }
        val raw = bytes.decodeToString()
        for (field in listOf("owner", "deadline", "budget_ms", "act", "manifest")) {
            val bad = raw.replace("\"Relay\":{", "\"Relay\":{\"$field\":\"forged\",")
            assertNotEquals(raw, bad)
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeRequest(bad.encodeToByteArray()) }
        }
    }
    @Test fun publicInboxReadyHintDefaultsClosedAndStrictlyRoundTrips() {
        val old = raw(7, "response")
        val extended = old.replace("\"work\":{", "\"work\":{\"public_inbox_continuation_ready\":true,")
        assertNotEquals(old, extended)
        val decoded = RoundtableEnvelopeCodec.decodeResponse(extended.encodeToByteArray())
        val encoded = RoundtableEnvelopeCodec.encodeResponse(decoded)
        assertTrue(encoded.decodeToString().contains("\"public_inbox_continuation_ready\":true"))
        assertEquals(decoded, RoundtableEnvelopeCodec.decodeResponse(encoded))
        for (bad in listOf("null", "\"true\"", "1", "{}")) {
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeResponse(
                extended.replace("\"public_inbox_continuation_ready\":true", "\"public_inbox_continuation_ready\":$bad").encodeToByteArray()) }
        }
    }
}
