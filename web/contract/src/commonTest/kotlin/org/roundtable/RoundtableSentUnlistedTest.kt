package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

/**
 * The payments this device's own chain reading saw sent that its wallet does not list yet travel
 * in the session snapshot only when there are some, as the engine writes them, and the browser's
 * strict reader takes them. A snapshot without any is written as it was before the field.
 */
class RoundtableSentUnlistedTest {
    private val first = "a1".repeat(32)
    private val second = "b2".repeat(32)

    private fun RoundtableEnvelopeResponse.sessionSnapshot() = when (val body = body) {
        is RoundtableEnvelopeResponseBody.Wallet -> body.snapshot
        is RoundtableEnvelopeResponseBody.Relay -> body.snapshot
        else -> null
    }

    /** Every golden response that carries a session snapshot, with the text it came from. */
    private fun snapshotResponses() = buildList {
        for (name in listOf("app-network-v4", "projections-v1", "app-reads-v2", "app-archives-v3")) {
            for (frame in Json.parseToJsonElement(EnvelopeGoldenData.read(name)).jsonArray) {
                val text = (frame as? JsonObject)?.get("response")?.jsonPrimitive?.content ?: continue
                val response = RoundtableEnvelopeCodec.decodeResponse(text.encodeToByteArray())
                add(Triple(text, response, response.sessionSnapshot() ?: continue))
            }
        }
    }

    private fun RoundtableEnvelopeResponse.carrying(snapshot: RoundtableSessionSnapshot) = copy(
        body = if (body is RoundtableEnvelopeResponseBody.Wallet) RoundtableEnvelopeResponseBody.Wallet(snapshot)
            else RoundtableEnvelopeResponseBody.Relay(snapshot))

    @Test fun theSentPaymentsTravelOnlyWhenThereAreSome() {
        val frames = snapshotResponses()
        assertTrue(frames.isNotEmpty(), "no golden frame carries a session snapshot")
        for ((text, response, snapshot) in frames) {
            assertTrue(snapshot.sentUnlisted.isEmpty())
            assertFalse("sent_unlisted" in text)
            // Absent when empty, as the engine writes it.
            assertFalse("sent_unlisted" in RoundtableEnvelopeCodec.encodeResponse(response).decodeToString())
            val changed = response.carrying(snapshot.copy(sentUnlisted = listOf(first, second)))
            val written = RoundtableEnvelopeCodec.encodeResponse(changed).decodeToString()
            assertTrue("\"sent_unlisted\":[\"$first\",\"$second\"]" in written)
            assertEquals(changed, RoundtableEnvelopeCodec.decodeResponse(written.encodeToByteArray()))
        }
    }

    @Test fun theStrictReaderTakesTheSentPaymentsAndNoOtherNewName() {
        val (_, response, snapshot) = snapshotResponses().first()
        val changed = response.carrying(snapshot.copy(sentUnlisted = listOf(first)))
        val written = RoundtableEnvelopeCodec.encodeResponse(changed).decodeToString()
        assertEquals(listOf(first), RoundtableEnvelopeCodec.decodeResponse(written.encodeToByteArray()).sessionSnapshot()?.sentUnlisted)
        // The reader is strict: the same frame under a name it does not know is malformed.
        val renamed = written.replace("\"sent_unlisted\":", "\"sent_unseen\":")
        assertNotEquals(written, renamed)
        assertEquals(RoundtableEnvelopeError.MALFORMED, assertFailsWith<RoundtableEnvelopeException> {
            RoundtableEnvelopeCodec.decodeResponse(renamed.encodeToByteArray())
        }.reason)
    }
}
