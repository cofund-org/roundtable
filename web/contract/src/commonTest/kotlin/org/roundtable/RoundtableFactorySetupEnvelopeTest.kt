package org.roundtable
import kotlinx.serialization.json.*
import kotlin.test.*
class RoundtableFactorySetupEnvelopeTest {
    private fun rows() = Json.parseToJsonElement(EnvelopeGoldenData.read("app-factory-setup-v18")).jsonArray
    private fun raw(i: Int, part: String) = rows()[i].jsonObject.getValue(part).jsonPrimitive.content
    private fun request(i: Int) = RoundtableEnvelopeCodec.decodeRequest(raw(i,"request").encodeToByteArray())
    private fun response(i: Int) = RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").encodeToByteArray())
    private fun refused(block: () -> Unit) = assertFailsWith<RoundtableEnvelopeException>(block=block)
    @Test fun versionsAndOriginalIntegerWidthsRoundTrip() {
        rows().indices.forEach { i ->
            assertEquals(raw(i,"request"), RoundtableEnvelopeCodec.encodeRequest(request(i)).decodeToString())
            assertEquals(raw(i,"response"), RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString())
            for (v in 1..17) {
                refused { RoundtableEnvelopeCodec.encodeRequest(request(i).copy(version=v.toUShort())) }
                refused { RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version=v.toUShort())) }
            }
        }
        val body = request(0).body as RoundtableEnvelopeRequestBody.FactorySetup
        assertEquals(ULong.MAX_VALUE, (body.action as RoundtableFactorySetupAction.OpenInvitation).budgetMs)
    }
    @Test fun originalResourcesAndExactRetirementAreRequired() {
        val resource = Any()
        for (i in rows().indices) {
            val host = RoundtableAppChannel<Any>("23".repeat(32), {"cd".repeat(32)}, {it===resource})
            val body = request(i).body as RoundtableEnvelopeRequestBody.FactorySetup
            refused { host.admit(host.issue(body)) }
            val call = host.admit(host.issue(body.copy(resources=host.reference(resource))))
            host.start(call) { assertSame(resource,it) }
            for (j in rows().indices) {
                val compatible = (i<3 && j<3) || (i in 3..4 && j in 3..4) || (i==5 && j==5) || (i>=6 && j>=6)
                assertEquals(compatible, body.action.matches((response(j).body as RoundtableEnvelopeResponseBody.FactorySetup).result))
                if (!compatible) refused { host.accept(call,host.response(call,response(j).body)) }
            }
            if (i==5) refused { host.accept(call,host.response(call,RoundtableEnvelopeResponseBody.FactorySetup(RoundtableFactorySetupResult.AttemptStaged("ef".repeat(32))))) }
            host.accept(call,host.response(call,response(i).body))
            refused { host.accept(call,host.response(call,response(i).body)) }
            host.releaseAfterDrain(call)
        }
    }
    @Test fun publicResponsesCannotCarryPrivateHandlesOrReplacementPermission() {
        for ((i,result) in listOf(0 to "InvitationOpened",3 to "DecisionsOpened",5 to "AttemptStaged",6 to "FreshSetup")) {
            val r = Json.parseToJsonElement(raw(i,"response")).jsonObject
            val facts = r.getValue("body").jsonObject.getValue("FactorySetup").jsonObject.getValue(result).jsonObject
            for (field in listOf("review","decisions","path","descriptor","custody","retry","empty","not_started","owner")) {
                val bad = JsonObject(r+("body" to JsonObject(mapOf("FactorySetup" to JsonObject(mapOf(result to JsonObject(facts+(field to JsonPrimitive(true)))))))))
                refused { RoundtableEnvelopeCodec.decodeResponse(bad.toString().encodeToByteArray()) }
            }
        }
    }
    @Test fun boundsRejectInvalidRetirementMissingFieldsAndUnknownNetwork() {
        val q = request(5);val body = q.body as RoundtableEnvelopeRequestBody.FactorySetup
        for (id in listOf("../private","A".repeat(64),"a".repeat(63),"x".repeat(4097)))
            refused { RoundtableEnvelopeCodec.encodeRequest(q.copy(body=body.copy(action=RoundtableFactorySetupAction.StageAttempt(id)))) }
        for (needle in listOf("\"network\":\"Regtest\",", "\"create\":true,"))
            refused { RoundtableEnvelopeCodec.decodeRequest(raw(4,"request").replace(needle,"").encodeToByteArray()) }
        refused { RoundtableEnvelopeCodec.decodeRequest(raw(0,"request").replace("18446744073709551615","18446744073709551616").encodeToByteArray()) }
        refused { RoundtableEnvelopeCodec.decodeRequest(raw(0,"request").replace("\"Regtest\"","\"Bitcoin\"").encodeToByteArray()) }
    }
}
