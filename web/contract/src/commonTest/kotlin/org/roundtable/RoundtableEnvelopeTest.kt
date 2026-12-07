package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableEnvelopeTest {
    private val channel = "12".repeat(32)
    private val request = RoundtableEnvelopeRequest(1u, channel, ULong.MAX_VALUE, RoundtableEnvelopeRequestBody.Projection)
    private fun requestText() = RoundtableEnvelopeCodec.encodeRequest(request).decodeToString()
    private fun rejectRequest(value: String): RoundtableEnvelopeException = assertFailsWith {
        RoundtableEnvelopeCodec.decodeRequest(value.encodeToByteArray())
    }
    private fun rejectResponse(value: String): RoundtableEnvelopeException = assertFailsWith {
        RoundtableEnvelopeCodec.decodeResponse(value.encodeToByteArray())
    }
    private fun projectionFrames() = Json.parseToJsonElement(EnvelopeGoldenData.read("projections-v1")).jsonArray
    private fun commandFrames(name: String) = Json.parseToJsonElement(EnvelopeGoldenData.read(name)).jsonArray

    @Test fun canonicalRustCommandsAndOutcomesRoundTripExactly() {
        for (name in listOf("envelopes-v1", "commands-v1")) {
            val frames = commandFrames(name)
            assertEquals(if (name == "commands-v1") 36 else 2, frames.size)
            for (frame in frames) {
                val values = frame.jsonObject
                val req = values.getValue("request").jsonPrimitive.content
                val res = values.getValue("response").jsonPrimitive.content
                assertEquals(req, RoundtableEnvelopeCodec.encodeRequest(RoundtableEnvelopeCodec.decodeRequest(req.encodeToByteArray())).decodeToString())
                assertEquals(res, RoundtableEnvelopeCodec.encodeResponse(RoundtableEnvelopeCodec.decodeResponse(res.encodeToByteArray())).decodeToString())
            }
        }
    }
    @Test fun allTwentySixCompleteNativeProjectionFramesRoundTripExactly() {
        val frames = projectionFrames()
        assertEquals(26, frames.size)
        for (frame in frames) {
            val source = frame.jsonPrimitive.content
            val decoded = RoundtableEnvelopeCodec.decodeResponse(source.encodeToByteArray())
            assertIs<RoundtableEnvelopeResponseBody.Projection>(decoded.body)
            assertEquals(source, RoundtableEnvelopeCodec.encodeResponse(decoded).decodeToString())
        }
    }
    @Test fun serdeUnitVariantObjectSpellingCanonicalizesWithoutAddingAuthority() {
        val alternate = requestText().replace("\"Projection\"", "{\"Projection\":null}")
        assertEquals(request, RoundtableEnvelopeCodec.decodeRequest(alternate.encodeToByteArray()))
        val decline = commandFrames("envelopes-v1")[1].jsonObject.getValue("request").jsonPrimitive.content
        assertEquals(decline, RoundtableEnvelopeCodec.encodeRequest(RoundtableEnvelopeCodec.decodeRequest(
            decline.replace("\"Decline\"", "{\"Decline\":null}").encodeToByteArray())).decodeToString())
        rejectRequest(requestText().replace("\"Projection\"", "{\"Projection\":{}}"))
        rejectRequest(decline.replace("\"Decline\"", "{\"Decline\":false}"))
    }
    @Test fun exactSignedAndUnsignedEndpointsRemainValues() {
        val frame = projectionFrames()[1].jsonPrimitive.content
        val response = RoundtableEnvelopeCodec.decodeResponse(frame.encodeToByteArray())
        val p = (response.body as RoundtableEnvelopeResponseBody.Projection).projection
        val transaction = p.snapshot.transactions.first()
        for (delta in listOf(Long.MIN_VALUE, Long.MAX_VALUE, -1, 0, 1)) {
            val changed = response.copy(body = RoundtableEnvelopeResponseBody.Projection(p.copy(snapshot = p.snapshot.copy(
                revision = ULong.MAX_VALUE,
                transactions = listOf(transaction.copy(balanceChangeSat = delta)),
            ))))
            val decoded = RoundtableEnvelopeCodec.decodeResponse(RoundtableEnvelopeCodec.encodeResponse(changed))
            assertEquals(changed, decoded)
        }
    }
    @Test fun approvalNotSavedRequiresVersionThirty() {
        val frame = commandFrames("envelopes-v1")[0].jsonObject.getValue("response").jsonPrimitive.content
        val original = RoundtableEnvelopeCodec.decodeResponse(frame.encodeToByteArray())
        val command = original.body as RoundtableEnvelopeResponseBody.Command
        val reply = original.copy(version = 30u, body = command.copy(outcome = command.outcome.copy(
            status = RoundtableSessionCommandStatus.APPROVAL_NOT_SAVED)))
        assertEquals(reply, RoundtableEnvelopeCodec.decodeResponse(RoundtableEnvelopeCodec.encodeResponse(reply)))
        assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
            RoundtableEnvelopeCodec.encodeResponse(reply.copy(version = 29u))
        }.reason)
    }
    @Test fun keysMayReorderAndWhitespaceNeverChangesCanonicalDigestInput() {
        val text = " { \"body\" : \"Projection\", \"message\":\"18446744073709551615\",\"channel\":\"$channel\",\"version\":1 } \n"
        assertEquals(request, RoundtableEnvelopeCodec.decodeRequest(text.encodeToByteArray()))
        assertContentEquals("Roundtable/App/request/v1\u0000".encodeToByteArray() + requestText().encodeToByteArray(),
            RoundtableEnvelopeCodec.requestDigestPreimage(request))
    }
    @Test fun duplicateKeysIncludingEquivalentEscapesAreRejectedAtEveryDepth() {
        for (key in listOf("version", "\\u0076ersion")) rejectRequest("{\"$key\":1," + requestText().drop(1))
        val text = commandFrames("envelopes-v1")[0].jsonObject.getValue("request").jsonPrimitive.content
        rejectRequest(text.replace("\"recipient\":", "\"recipient\":\"ignored\",\"recipient\":"))
        rejectRequest(text.replace("\"operation_id\":", "\"operation_id\":\"different\",\"operation_id\":"))
    }
    @Test fun missingAndUnknownFieldsNeverDefaultNullableFacts() {
        val requestJson = Json.parseToJsonElement(requestText()).jsonObject
        for (key in requestJson.keys) rejectRequest(JsonObject(requestJson - key).toString())
        rejectRequest(JsonObject(requestJson + ("unknown" to JsonNull)).toString())
        val frame = commandFrames("envelopes-v1")[0].jsonObject.getValue("response").jsonPrimitive.content
        for (key in listOf("txid", "execution_generation", "signed")) {
            val response = Json.parseToJsonElement(frame).jsonObject
            val command = response.getValue("body").jsonObject.getValue("Command").jsonObject
            val outcome = command.getValue("outcome").jsonObject
            val changed = JsonObject(response + ("body" to JsonObject(mapOf("Command" to JsonObject(command +
                ("outcome" to JsonObject(outcome - key)))))))
            rejectResponse(changed.toString())
        }
        val projection = projectionFrames()[0].jsonPrimitive.content
        rejectResponse(projection.replace("\"receive_address\":null,", ""))
    }
    @Test fun refusesNumericCoercionOverflowNoncanonicalDecimalsAndEnums() {
        for (value in listOf("0", "1", "-1", "1.0", "1e0", "null", "true", "\"01\"", "\"+1\"", "\"-0\"", "\"18446744073709551616\"")) {
            rejectRequest(requestText().replace("\"18446744073709551615\"", value))
        }
        for (value in listOf("\"1\"", "-0", "1.0", "1e0", "65536", "4294967296", "01", "null", "false")) {
            rejectRequest(requestText().replace("\"version\":1", "\"version\":$value"))
        }
        val frame = commandFrames("envelopes-v1")[0].jsonObject.getValue("response").jsonPrimitive.content
        for ((old, new) in listOf("NeedsReconcile" to "needs_reconcile", "MayHaveStarted" to "Unknown", "StorageUnavailable" to "raw path", "CommitCandidate" to "unknown")) {
            rejectResponse(frame.replace(old, new))
        }
        val projection = projectionFrames()[1].jsonPrimitive.content
        val transport = Regex("\"transport_kind\":[0-9]+").find(projection)!!.value
        rejectResponse(projection.replace(transport, "\"transport_kind\":65536"))
        val owner = Regex("\"owner\":[0-9]+").find(projection)!!.value
        rejectResponse(projection.replace(owner, "\"owner\":256"))
        val amount = Regex("\"amount_sat\":\"[0-9]+\"").find(projection)!!.value
        rejectResponse(projection.replace(amount, "\"amount_sat\":1"))
        val delta = Regex("\"balance_change_sat\":\"-?[0-9]+\"").find(projection)!!.value
        for (bad in listOf("-0", "9223372036854775808", "-9223372036854775809")) {
            rejectResponse(projection.replace(delta, "\"balance_change_sat\":\"$bad\""))
        }
    }
    @Test fun identityAndReviewRulesRefuseBeforeProducingRequests() {
        val unsupported = (RoundtableEnvelopeCodec.VERSION.toInt() + 1).toUShort()
        val bodies = listOf(
            RoundtableEnvelopeRequestBody.Outcome(""), RoundtableEnvelopeRequestBody.Outcome("x".repeat(129)),
            RoundtableEnvelopeRequestBody.Outcome("é"),
            RoundtableEnvelopeRequestBody.Execute("op", RoundtableSessionCommand.Decline, null),
            RoundtableEnvelopeRequestBody.Execute("op", RoundtableSessionCommand.Republish(channel), channel),
            RoundtableEnvelopeRequestBody.Execute("op", RoundtableSessionCommand.Republish(channel.uppercase().replace('1', 'A')), null),
            RoundtableEnvelopeRequestBody.Execute("op", RoundtableSessionCommand.Decline, "00"),
        )
        for (body in bodies) assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeRequest(request.copy(body = body)) }
        for (invalid in listOf(request.copy(version = unsupported), request.copy(message = 0u), request.copy(channel = "0".repeat(64)), request.copy(channel = "ab"))) {
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeRequest(invalid) }
        }
        assertEquals(RoundtableEnvelopeError.VERSION, rejectRequest(requestText().replace("\"version\":1", "\"version\":$unsupported")).reason)
        assertEquals(RoundtableEnvelopeError.IDENTITY, rejectRequest(requestText().replace("\"18446744073709551615\"", "\"0\"")).reason)
        val control = request.copy(body = RoundtableEnvelopeRequestBody.Outcome("op\u0000\u007f"))
        assertEquals(control, RoundtableEnvelopeCodec.decodeRequest(RoundtableEnvelopeCodec.encodeRequest(control)))
    }
    @Test fun outerBytesAreCappedBeforeParsingAndInvalidUtf8Refuses() {
        for (bytes in listOf(byteArrayOf(), ByteArray(RoundtableEnvelopeCodec.MAX_REQUEST_BYTES + 1) { ' '.code.toByte() })) {
            assertEquals(RoundtableEnvelopeError.SIZE, assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeRequest(bytes) }.reason)
        }
        assertEquals(RoundtableEnvelopeError.SIZE, assertFailsWith<RoundtableEnvelopeException> {
            RoundtableEnvelopeCodec.decodeResponse(ByteArray(RoundtableEnvelopeCodec.MAX_RESPONSE_BYTES + 1))
        }.reason)
        for (bytes in listOf(byteArrayOf(0xff.toByte()), byteArrayOf(0xc0.toByte(), 0x80.toByte()),
            byteArrayOf(0xed.toByte(), 0xa0.toByte(), 0x80.toByte()))) {
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeRequest(bytes) }
        }
        val padded = requestText() + " ".repeat(RoundtableEnvelopeCodec.MAX_REQUEST_BYTES - requestText().length)
        assertEquals(request, RoundtableEnvelopeCodec.decodeRequest(padded.encodeToByteArray()))
    }
    @Test fun strictGrammarAndUnicodeCannotBeRepairedByParser() {
        for (invalid in listOf("\uFEFF" + requestText(), requestText() + "null", requestText() + "/*comment*/",
            requestText().replace(",\"message\"", ",,\"message\""), requestText().dropLast(1) + ",}",
            "{\"x\":NaN}", "{\"x\":Infinity}", "{\"x\":'a'}")) rejectRequest(invalid)
        for (invalid in listOf("\"\\ud800\"", "\"\\udc00\"", "\"\\ud800a\"", "\"\\u00xz\"", "\"\\q\"", "\"\n\"")) {
            assertFailsWith<RoundtableEnvelopeException> { EnvelopeJson.preflight(invalid) }
        }
        EnvelopeJson.preflight("\"\\ud83d\\ude00\"")
        val bad = request.copy(body = RoundtableEnvelopeRequestBody.Execute("op", RoundtableSessionCommand.Approve("\ud800", null), channel))
        assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeRequest(bad) }
    }
    @Test fun exactShapeLimitsAreAppliedBeforeWalletObjectAllocation() {
        fun ok(value: String) { EnvelopeJson.preflight(value) }
        fun bad(value: String) { assertFailsWith<RoundtableEnvelopeException> { EnvelopeJson.preflight(value) } }
        ok("\"" + "a".repeat(4096) + "\""); bad("\"" + "a".repeat(4097) + "\"")
        ok("\"" + "é".repeat(2048) + "\""); bad("\"" + "é".repeat(2049) + "\"")
        ok("\"" + "\\u0000".repeat(4096) + "\""); bad("\"" + "\\u0000".repeat(4097) + "\"")
        ok("[" + List(256) { "null" }.joinToString(",") + "]"); bad("[" + List(257) { "null" }.joinToString(",") + "]")
        ok("{" + (0..63).joinToString(",") { "\"$it\":null" } + "}"); bad("{" + (0..64).joinToString(",") { "\"$it\":null" } + "}")
        ok("{\"" + "k".repeat(128) + "\":null}"); bad("{\"" + "k".repeat(129) + "\":null}")
        ok("[".repeat(24) + "0" + "]".repeat(24)); bad("[".repeat(25) + "0" + "]".repeat(25))
        // 1 root + 127 full arrays of 256 leaves + one array of 127 leaves = 32768 nodes.
        val full = "[" + List(256) { "0" }.joinToString(",") + "]"
        val prefix = List(127) { full }
        ok("[" + (prefix + ("[" + List(127) { "0" }.joinToString(",") + "]")).joinToString(",") + "]")
        bad("[" + (prefix + ("[" + List(128) { "0" }.joinToString(",") + "]")).joinToString(",") + "]")
    }
    @Test fun nativeCommandByteBoundCountsEscapesAndNumericLegacyAmountsExactly() {
        val prefix = "{\"PreparePayment\":{\"recipient\":\"\",\"amount_sat\":18446744073709551615,\"fee_rate_sat_per_vb\":0,\"endpoint\":\"e\"}}"
        val fit = 4096 - prefix.length
        fun build(recipient: String) = request.copy(body = RoundtableEnvelopeRequestBody.Execute("op",
            RoundtableSessionCommand.PreparePayment(recipient, ULong.MAX_VALUE, 0u, "e"), null))
        val exact = build("a".repeat(fit))
        assertEquals(exact, RoundtableEnvelopeCodec.decodeRequest(RoundtableEnvelopeCodec.encodeRequest(exact)))
        assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeRequest(build("a".repeat(fit + 1))) }
        assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeRequest(build("\u0000".repeat(700))) }
        assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeRequest(build("é".repeat(2100))) }
    }
    @Test fun oversizedProjectionRefusesWithoutTruncatingAndLeavesOriginalUntouched() {
        val source = projectionFrames()[1].jsonPrimitive.content
        val response = RoundtableEnvelopeCodec.decodeResponse(source.encodeToByteArray())
        val p = (response.body as RoundtableEnvelopeResponseBody.Projection).projection
        val transaction = p.snapshot.transactions.first()
        val tooMany = response.copy(body = RoundtableEnvelopeResponseBody.Projection(p.copy(snapshot = p.snapshot.copy(
            transactions = List(257) { transaction },
        ))))
        assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeResponse(tooMany) }
        val tooLarge = response.copy(body = RoundtableEnvelopeResponseBody.Projection(p.copy(snapshot = p.snapshot.copy(
            publisherRoster = List(256) { "x".repeat(4096) },
            transactions = List(256) { transaction.copy(txid = "x".repeat(4096)) },
        ))))
        assertEquals(RoundtableEnvelopeError.SIZE, assertFailsWith<RoundtableEnvelopeException> {
            RoundtableEnvelopeCodec.encodeResponse(tooLarge)
        }.reason)
        assertEquals(source, RoundtableEnvelopeCodec.encodeResponse(response).decodeToString())
        assertFailsWith<RoundtableEnvelopeException> { EnvelopeJson.text("x".repeat(4097), EnvelopeJson.Budget(10000)) }
        assertFailsWith<RoundtableEnvelopeException> { EnvelopeJson.text("x".repeat(4096), EnvelopeJson.Budget(4097)) }
    }
    @Test fun ambiguousInvocationAndNullFalseTrueSignedFactsStayIndependent() {
        val source = commandFrames("envelopes-v1")[0].jsonObject.getValue("response").jsonPrimitive.content
        val response = RoundtableEnvelopeCodec.decodeResponse(source.encodeToByteArray())
        val body = response.body as RoundtableEnvelopeResponseBody.Command
        for (status in RoundtableSessionCommandStatus.entries) for (invocation in RoundtableCommandInvocation.entries)
            for (signed in listOf(null, false, true)) for (refresh in listOf(false, true)) for (generation in listOf(null, ULong.MAX_VALUE)) {
                val changed = response.copy(version = RoundtableEnvelopeCodec.VERSION, body = body.copy(outcome = body.outcome.copy(status = status, invocation = invocation,
                    signed = signed, refreshPending = refresh, executionGeneration = generation)))
                assertEquals(changed, RoundtableEnvelopeCodec.decodeResponse(RoundtableEnvelopeCodec.encodeResponse(changed)))
            }
    }
    @Test fun diagnosticsContainNoRawMessageAndNoParserCause() {
        val marker = "private path or remote failure"
        val error = rejectRequest("{\"$marker\":1}")
        assertFalse(error.message!!.contains(marker))
        assertNull(error.cause)
        val source = commandFrames("envelopes-v1")[0].jsonObject.getValue("response").jsonPrimitive.content
        val response = RoundtableEnvelopeCodec.decodeResponse(source.encodeToByteArray())
        val body = response.body as RoundtableEnvelopeResponseBody.Command
        for (reason in RoundtableCommandFailureReason.entries) for (stage in RoundtableCommandFailureStage.entries) {
            val changed = response.copy(version = RoundtableEnvelopeCodec.VERSION, body = body.copy(failure = RoundtableCommandFailure(reason, stage)))
            assertEquals(changed, RoundtableEnvelopeCodec.decodeResponse(RoundtableEnvelopeCodec.encodeResponse(changed)))
        }
    }
}
