/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import kotlin.test.*
class RoundtableProposalEnvelopeTest {
    private fun frames()=Json.parseToJsonElement(EnvelopeGoldenData.read("app-proposals-v6")).jsonArray
    private fun raw(i:Int,key:String)=frames()[i].jsonObject.getValue(key).jsonPrimitive.content
    private fun request(i:Int)=RoundtableEnvelopeCodec.decodeRequest(raw(i,"request").encodeToByteArray())
    private fun response(i:Int)=RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").encodeToByteArray())
    private fun host()=RoundtableAppChannel<Any>("23".repeat(32),{"b".repeat(64)},{true})
    private fun rejected(reason:RoundtableEnvelopeError,block:()->Unit)=assertEquals(reason,assertFailsWith<RoundtableEnvelopeException>(block=block).reason)
    @Test fun canonicalPublicQueriesRoundtripExactFieldsAndResults() {
        assertEquals(5,frames().size)
        for(i in frames().indices) {
            assertEquals(raw(i,"request"),RoundtableEnvelopeCodec.encodeRequest(request(i)).decodeToString())
            assertEquals(raw(i,"response"),RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString())
        }
        val request=request(1).body as RoundtableEnvelopeRequestBody.ProposalQuery
        assertEquals(ULong.MAX_VALUE,request.now)
        assertEquals(UInt.MAX_VALUE,(request.query as RoundtableProposalQuery.Window).limit)
        val result=(response(0).body as RoundtableEnvelopeResponseBody.ProposalQuery).result as RoundtableProposalQueryResult.Page
        assertEquals(ULong.MAX_VALUE,result.page.revision)
    }
    @Test fun oldVersionsOmittedFieldsNumericCoercionAndInjectedOwnersRefuse() {
        for(i in frames().indices) for(v in 1..5) {
            rejected(RoundtableEnvelopeError.VERSION) {RoundtableEnvelopeCodec.encodeRequest(request(i).copy(version=v.toUShort()))}
            rejected(RoundtableEnvelopeError.VERSION) {RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version=v.toUShort()))}
        }
        val original=raw(0,"request")
        for(bad in listOf(original.replace("\"cursor\":null,",""),original.replace("\"limit\":32","\"limit\":\"32\""),
            original.replace("\"limit\":32","\"limit\":4294967296"),original.replace("\"query\":","\"owner\":\"lifetime\",\"query\":"))) {
            assertNotEquals(original,bad);assertFailsWith<RoundtableEnvelopeException> {RoundtableEnvelopeCodec.decodeRequest(bad.encodeToByteArray())}
        }
        assertFailsWith<RoundtableEnvelopeException> {RoundtableEnvelopeCodec.encodeRequest(request(0).copy(body=RoundtableEnvelopeRequestBody.ProposalQuery(RoundtableProposalQuery.Page("x".repeat(4097),32u),0u)))}
    }
    @Test fun kindIdentityCorrelationAndLifetimeRetirementDoNotGrantReviews() {
        val h=host()
        for(i in frames().indices) {
            val q=h.issue(request(i).body);val call=h.admit(q);var constructs=0;h.start(call){constructs++}
            val expected=response(i).body
            val wrong=response(if(i==0||i==4)1 else 0).body
            rejected(RoundtableEnvelopeError.CORRELATION){h.accept(call,h.response(call,wrong))}
            if(i==3) {
                val result=(expected as RoundtableEnvelopeResponseBody.ProposalQuery).result as RoundtableProposalQueryResult.Detail
                val bad=RoundtableEnvelopeResponseBody.ProposalQuery(RoundtableProposalQueryResult.Detail(result.detail.copy(motion=result.detail.motion.copy(txid="cd".repeat(32)))))
                rejected(RoundtableEnvelopeError.CORRELATION){h.accept(call,h.response(call,bad))}
            }
            rejected(RoundtableEnvelopeError.CORRELATION){h.accept(call,h.response(call,expected).copy(request="c".repeat(64)))}
            assertEquals(expected,h.accept(call,h.response(call,expected)));assertEquals(1,constructs)
            rejected(RoundtableEnvelopeError.CONSUMED){h.admit(q)}
        }
        val call=h.admit(h.issue(request(0).body));h.start(call){};h.retire()
        rejected(RoundtableEnvelopeError.RETIRED){h.accept(call,h.response(call,response(0).body))}
        assertEquals(1,h.pendingCount);h.releaseAfterDrain(call);assertEquals(0,h.pendingCount)
    }
}
