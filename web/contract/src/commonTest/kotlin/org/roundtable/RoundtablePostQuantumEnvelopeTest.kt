package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

/**
 * A Post-quantum table's values cross the envelope as the engine writes them: the `PostQuantum`
 * wallet kind and member key, the `Shrincsnet` network, the acknowledged watch-only export, and
 * the optional `post_quantum` snapshot object, whose optional fields are absent when empty. Every
 * existing golden frame is unchanged.
 */
class RoundtablePostQuantumEnvelopeTest {
    private fun RoundtableEnvelopeResponse.sessionSnapshot() = when (val body = body) {
        is RoundtableEnvelopeResponseBody.Wallet -> body.snapshot
        is RoundtableEnvelopeResponseBody.Relay -> body.snapshot
        else -> null
    }

    private fun snapshotResponse(): Pair<RoundtableEnvelopeResponse, RoundtableSessionSnapshot> {
        for (name in listOf("app-network-v4", "projections-v1", "app-reads-v2", "app-archives-v3")) {
            for (frame in Json.parseToJsonElement(EnvelopeGoldenData.read(name)).jsonArray) {
                val text = (frame as? JsonObject)?.get("response")?.jsonPrimitive?.content ?: continue
                val response = RoundtableEnvelopeCodec.decodeResponse(text.encodeToByteArray())
                assertFalse("post_quantum" in text)
                return response to (response.sessionSnapshot() ?: continue)
            }
        }
        fail("no golden frame carries a session snapshot")
    }

    private fun RoundtableEnvelopeResponse.carrying(snapshot: RoundtableSessionSnapshot) = copy(
        body = if (body is RoundtableEnvelopeResponseBody.Wallet) RoundtableEnvelopeResponseBody.Wallet(snapshot)
            else RoundtableEnvelopeResponseBody.Relay(snapshot))

    private fun roundTrip(response: RoundtableEnvelopeResponse): String {
        val written = RoundtableEnvelopeCodec.encodeResponse(response).decodeToString()
        assertEquals(response, RoundtableEnvelopeCodec.decodeResponse(written.encodeToByteArray()))
        return written
    }

    @Test fun thePostQuantumFactsTravelAndTheirOptionalFieldsOnlyWhenSet() {
        val (response, snapshot) = snapshotResponse()
        assertNull(snapshot.postQuantum)
        val plain = RoundtableSessionPostQuantum(receivePosition = 0u, signsStatefully = true, readOnly = false, sweepWanted = false)
        val written = roundTrip(response.carrying(snapshot.copy(walletKind = RoundtableSessionWalletKind.POST_QUANTUM, postQuantum = plain)))
        assertTrue("\"wallet_kind\":\"PostQuantum\"" in written)
        assertTrue("\"post_quantum\":{\"receive_position\":0,\"signs_statefully\":true,\"read_only\":false,\"sweep_wanted\":false}" in written)

        val alarmed = RoundtableSessionPostQuantum(receivePosition = 7u, receiveMovedBy = 2u, signsStatefully = false,
            newKey = RoundtableSessionPostQuantumNewKey.ROLLBACK, readOnly = true, sweepWanted = true, compromisedSeats = listOf(1u, 2u))
        val full = roundTrip(response.carrying(snapshot.copy(postQuantum = alarmed)))
        assertTrue(("\"post_quantum\":{\"receive_position\":7,\"receive_moved_by\":2,\"signs_statefully\":false," +
            "\"new_key\":\"Rollback\",\"read_only\":true,\"sweep_wanted\":true,\"compromised_seats\":[1,2]}") in full)

        // The reader is strict about names inside the object too.
        val renamed = full.replace("\"sweep_wanted\":", "\"sweep_needed\":")
        assertEquals(RoundtableEnvelopeError.MALFORMED, assertFailsWith<RoundtableEnvelopeException> {
            RoundtableEnvelopeCodec.decodeResponse(renamed.encodeToByteArray())
        }.reason)
    }

    @Test fun aPostQuantumMemberKeyTravels() {
        val key = RoundtableSessionMemberBitcoinKey.PostQuantum("c".repeat(64), "d".repeat(40), "e".repeat(16), "f".repeat(16))
        val json = RoundtableEnvelopeProjection.writeMemberBitcoinKey(key, EnvelopeJson.Budget(1 shl 16))
        assertEquals(setOf("PostQuantum"), json.jsonObject.keys)
        assertEquals(setOf("candidate_id", "device_id", "static_key_fingerprint", "identity_key_fingerprint"),
            json.jsonObject.getValue("PostQuantum").jsonObject.keys)
        assertEquals(key, RoundtableEnvelopeProjection.readMemberBitcoinKey(json))
    }

    @Test fun shrincsnetAndTheWatchOnlyExportTravel() {
        val budget = EnvelopeJson.Budget(1 shl 16)
        val network = RoundtableEnvelopeInvitationValues.writeReferenceNetwork(RoundtableInvitationNetwork.SHRINCSNET, budget)
        assertEquals(JsonPrimitive("Shrincsnet"), network)
        assertEquals(RoundtableInvitationNetwork.SHRINCSNET, RoundtableEnvelopeInvitationValues.readReferenceNetwork(network))

        val action = RoundtableArchiveAction.ExportWatchOnly(acknowledgedWarning = true)
        val written = RoundtableEnvelopeArchive.writeAction(action, budget)
        assertEquals("""{"ExportWatchOnly":{"acknowledged_warning":true}}""", written.toString())
        assertEquals(action, RoundtableEnvelopeArchive.readAction(written))
        assertEquals(RoundtableArchiveAccess.WRITE, action.access())
        assertTrue(action.matches(RoundtableArchiveResult.Saved))
    }
}
