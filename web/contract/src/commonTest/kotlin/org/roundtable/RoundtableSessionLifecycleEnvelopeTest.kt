package org.roundtable
import kotlinx.serialization.json.*
import kotlin.test.*
class RoundtableSessionLifecycleEnvelopeTest {
    private fun rows()=Json.parseToJsonElement(EnvelopeGoldenData.read("app-session-lifecycle-v17")).jsonArray
    private fun raw(i:Int,part:String)=rows()[i].jsonObject.getValue(part).jsonPrimitive.content
    private fun request(i:Int)=RoundtableEnvelopeCodec.decodeRequest(raw(i,"request").encodeToByteArray())
    private fun response(i:Int)=RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").encodeToByteArray())
    private fun refused(block:()->Unit)=assertFailsWith<RoundtableEnvelopeException>(block=block)
    @Test fun originalWidthsAndVersionsRoundTrip() {
        rows().indices.forEach { i ->
            assertEquals(raw(i,"request"),RoundtableEnvelopeCodec.encodeRequest(request(i)).decodeToString())
            assertEquals(raw(i,"response"),RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString())
            for(v in 1..16) {
                refused { RoundtableEnvelopeCodec.encodeRequest(request(i).copy(version=v.toUShort())) }
                refused { RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version=v.toUShort())) }
            }
        }
        val q=request(0).body as RoundtableEnvelopeRequestBody.SessionLifecycle
        assertEquals(ULong.MAX_VALUE,q.now)
        assertEquals(ULong.MAX_VALUE,(q.action as RoundtableSessionLifecycleAction.Open).budgetMs)
    }
    @Test fun labelsCannotCreateOriginalResourcesAndResponsesCannotChangeActions() {
        val resource=Any()
        for(i in rows().indices) {
            val host=RoundtableAppChannel<Any>("23".repeat(32),{"cd".repeat(32)},{it===resource})
            val body=request(i).body as RoundtableEnvelopeRequestBody.SessionLifecycle
            refused { host.admit(host.issue(body)) }
            val call=host.admit(host.issue(body.copy(resources=host.reference(resource))))
            host.start(call) { assertSame(resource,it) }
            for(j in rows().indices) {
                val compatible=(i<2 && j<2)||(i in 2..4 && j in 2..4)||(i==5 && j==5)
                assertEquals(compatible,body.action.matches((response(j).body as RoundtableEnvelopeResponseBody.SessionLifecycle).result))
                if(!compatible) refused { host.accept(call,host.response(call,response(j).body)) }
            }
            host.accept(call,host.response(call,response(i).body))
            refused { host.accept(call,host.response(call,response(i).body)) }
        }
    }
    @Test fun privatePayloadAndUnwarrantedAbsenceClaimsCannotBeDecoded() {
        for((i,result) in listOf(0 to "Opened",2 to "Created",5 to "Restored")) {
            val original=if(i==0) "\"present\":true" else ""
            for(field in listOf("session","custody","path","retry","empty","not_started","owner","consent")) {
                val addition=if(original.isEmpty()) "\"$field\":true" else "$original,\"$field\":true"
                refused { RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").replace("\"$result\":{$original}","\"$result\":{$addition}").encodeToByteArray()) }
            }
        }
        val q=Json.parseToJsonElement(raw(2,"request")).jsonObject
        val body=q.getValue("body").jsonObject.getValue("SessionLifecycle").jsonObject
        for(field in listOf("action","resources","now"))
            refused { RoundtableEnvelopeCodec.decodeRequest(JsonObject(q+("body" to JsonObject(mapOf("SessionLifecycle" to JsonObject(body-field))))).toString().encodeToByteArray()) }
        val action=body.getValue("action").jsonObject.getValue("CreateSoftware").jsonObject
        for(field in action.keys) {
            val bad=JsonObject(body+("action" to JsonObject(mapOf("CreateSoftware" to JsonObject(action-field)))))
            refused { RoundtableEnvelopeCodec.decodeRequest(JsonObject(q+("body" to JsonObject(mapOf("SessionLifecycle" to bad)))).toString().encodeToByteArray()) }
        }
    }
    @Test fun boundedInputsRetainNativePolicyValidation() {
        val q=request(2);val body=q.body as RoundtableEnvelopeRequestBody.SessionLifecycle
        val v=body.action as RoundtableSessionLifecycleAction.CreateSoftware
        assertEquals(UInt.MAX_VALUE,v.members) // Wire width is native u32; actual quorum remains native policy.
        for(bad in listOf(v.copy(formation=List(257){"wss://r"}),v.copy(wallet=List(257){"wss://r"}),v.copy(name="x".repeat(4097))))
            refused { RoundtableEnvelopeCodec.encodeRequest(q.copy(body=body.copy(action=bad))) }
        refused { RoundtableEnvelopeCodec.decodeRequest(raw(2,"request").replace("\"Regtest\"","\"Bitcoin\"").encodeToByteArray()) }
    }
}
