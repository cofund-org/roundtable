package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

/**
 * The seats a wallet is waiting for travel in the session snapshot only when there are some, as
 * the engine writes them. A snapshot without any is byte for byte what it was before the field.
 */
class RoundtableSendWaitingSeatsTest {
    @Test fun theSeatsTravelOnlyWhenThereAreSome() {
        var checked = 0
        for (name in listOf("app-network-v4", "projections-v1", "app-reads-v2", "app-archives-v3")) {
            for (frame in Json.parseToJsonElement(EnvelopeGoldenData.read(name)).jsonArray) {
                val text = (frame as? JsonObject)?.get("response")?.jsonPrimitive?.content ?: continue
                val response = RoundtableEnvelopeCodec.decodeResponse(text.encodeToByteArray())
                val snapshot = when (val body = response.body) {
                    is RoundtableEnvelopeResponseBody.Wallet -> body.snapshot
                    is RoundtableEnvelopeResponseBody.Relay -> body.snapshot
                    else -> continue
                }
                assertTrue(snapshot.sendWaitingSeats.isEmpty())
                assertFalse("send_waiting_seats" in text)
                val waiting = snapshot.copy(sendWaitingSeats = listOf(1u, 2u))
                val changed = response.copy(body = if (response.body is RoundtableEnvelopeResponseBody.Wallet)
                    RoundtableEnvelopeResponseBody.Wallet(waiting) else RoundtableEnvelopeResponseBody.Relay(waiting))
                val written = RoundtableEnvelopeCodec.encodeResponse(changed).decodeToString()
                assertTrue("\"send_waiting_seats\":[1,2]" in written)
                assertEquals(changed, RoundtableEnvelopeCodec.decodeResponse(written.encodeToByteArray()))
                checked++
            }
        }
        assertTrue(checked > 0, "no golden frame carries a session snapshot")
    }
}
