/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableInvitationEnvelopeTest {
    private fun rows() = Json.parseToJsonElement(EnvelopeGoldenData.read("app-invitation-v13")).jsonArray
    private fun raw(i: Int, field: String) = rows()[i].jsonObject.getValue(field).jsonPrimitive.content
    private fun request(i: Int) = RoundtableEnvelopeCodec.decodeRequest(raw(i,"request").encodeToByteArray())
    private fun response(i: Int) = RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").encodeToByteArray())
    private fun refused(block: () -> Unit) = assertFailsWith<RoundtableEnvelopeException>(block = block)
    @Test fun allOperationsKeepExactFieldsVersionsAndAbsence() {
        assertEquals(19, rows().size)
        for (i in rows().indices) {
            assertEquals(raw(i,"request"),RoundtableEnvelopeCodec.encodeRequest(request(i)).decodeToString())
            assertEquals(raw(i,"response"),RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString())
            for (v in 1..12) {
                refused { RoundtableEnvelopeCodec.encodeRequest(request(i).copy(version=v.toUShort())) }
                refused { RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version=v.toUShort())) }
            }
        }
        val snapshot = ((response(0).body as RoundtableEnvelopeResponseBody.Invitation).result as RoundtableInvitationResult.Snapshot).snapshot
        assertEquals(ULong.MAX_VALUE,snapshot.check.episodeId)
        assertEquals(RoundtableInvitationDecisionValue.ACCEPTED_PENDING,snapshot.localDecision)
        val notice = ((response(9).body as RoundtableEnvelopeResponseBody.Invitation).result as RoundtableInvitationResult.Notifications).snapshot
        assertEquals(ULong.MAX_VALUE,notice.records.single().generation)
        assertEquals(5u.toUByte(),notice.records.single().acknowledgedMask)
        assertTrue(notice.records.single().pending);assertFalse(notice.records.single().runnable)
        assertNull(((response(17).body as RoundtableEnvelopeResponseBody.Invitation).result as RoundtableInvitationResult.Pending).pending)
    }
    @Test fun missingKeysAndResourceLabelsCannotSupplyCapabilities() {
        for (i in rows().indices) {
            val row=Json.parseToJsonElement(raw(i,"request")).jsonObject
            val body=row.getValue("body").jsonObject.getValue("Invitation").jsonObject
            for (field in listOf("action","resources","now","budget_ms")) {
                val changed=JsonObject(row+("body" to JsonObject(mapOf("Invitation" to JsonObject(body-field)))))
                refused { RoundtableEnvelopeCodec.decodeRequest(changed.toString().encodeToByteArray()) }
            }
            val typed=request(i).body as RoundtableEnvelopeRequestBody.Invitation
            refused { RoundtableEnvelopeCodec.encodeRequest(request(i).copy(body=typed.copy(resources=if(typed.resources==null) "56".repeat(32) else null))) }
        }
        val host=RoundtableAppChannel<Any>("23".repeat(32),{"b".repeat(64)},{true})
        refused { host.admit(request(0)) }
        assertEquals(0,host.pendingCount)
    }
    @Test fun installationAndRefusalRepliesCannotSubstituteForAnotherOperation() {
        val host=RoundtableAppChannel<Any>("23".repeat(32),{"b".repeat(64)},{true})
        val original=Any();val label=host.reference(original)
        val body=(request(8).body as RoundtableEnvelopeRequestBody.Invitation).copy(resources=label)
        val call=host.admit(host.issue(body));host.start(call){assertSame(original,it)}
        refused { host.accept(call,host.response(call,RoundtableEnvelopeResponseBody.Invitation(RoundtableInvitationResult.Installed("ab".repeat(32))))) }
        host.accept(call,host.response(call,response(8).body))
        refused { host.start(call) {} };refused { host.accept(call,host.response(call,response(8).body)) }
        assertEquals(0,host.pendingCount)
    }
    @Test fun publicResultsRejectAuthorityFieldsAndOverfullHistory() {
        val row=Json.parseToJsonElement(raw(8,"response")).jsonObject
        val body=row.getValue("body").jsonObject.getValue("Invitation").jsonObject.getValue("Installed").jsonObject
        for (field in listOf("session","owner","permission","target_path")) {
            val changed=JsonObject(row+("body" to JsonObject(mapOf("Invitation" to JsonObject(mapOf("Installed" to JsonObject(body+(field to JsonPrimitive(true)))))))))
            refused { RoundtableEnvelopeCodec.decodeResponse(changed.toString().encodeToByteArray()) }
        }
        val original=response(9)
        val notices=((original.body as RoundtableEnvelopeResponseBody.Invitation).result as RoundtableInvitationResult.Notifications).snapshot
        refused { RoundtableEnvelopeCodec.encodeResponse(original.copy(body=RoundtableEnvelopeResponseBody.Invitation(
            RoundtableInvitationResult.Notifications(notices.copy(records=List(257){notices.records.single()}))))) }
    }
}
