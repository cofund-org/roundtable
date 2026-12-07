package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableDiagnosticEnvelopeTest {
    private fun rows()=Json.parseToJsonElement(EnvelopeGoldenData.read("app-diagnostics-v19")).jsonArray
    private fun raw(i: Int,part: String)=rows()[i].jsonObject.getValue(part).jsonPrimitive.content
    private fun request(i: Int)=RoundtableEnvelopeCodec.decodeRequest(raw(i,"request").encodeToByteArray())
    private fun response(i: Int)=RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").encodeToByteArray())
    private fun refused(block: () -> Unit)=assertFailsWith<RoundtableEnvelopeException>(block=block)
    @Test fun canonicalShapesAndFullUnsignedFiltersRoundtripWithVersionGates() {
        rows().indices.forEach { i ->
            assertEquals(raw(i,"request"),RoundtableEnvelopeCodec.encodeRequest(request(i)).decodeToString())
            assertEquals(raw(i,"response"),RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString())
            for(v in 1..18) {
                refused { RoundtableEnvelopeCodec.encodeRequest(request(i).copy(version=v.toUShort())) }
                refused { RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version=v.toUShort())) }
            }
        }
        val query=((request(1).body as RoundtableEnvelopeRequestBody.Diagnostic).action as RoundtableDiagnosticAction.Query).query
        assertEquals(ULong.MAX_VALUE,query.before);assertEquals(ULong.MAX_VALUE,query.sinceUnixMs)
        assertTrue(query.sinceUnixMs!!>query.untilUnixMs!!)
    }
    @Test fun invalidMissingDuplicatedAndAuthorityFieldsRefuse() {
        val raw=raw(0,"request")
        for(field in listOf("minimum_level","table_context","endpoint","search","operation_id","txid","scheme","run_id","since_unix_ms","until_unix_ms","before","after"))
            refused { RoundtableEnvelopeCodec.decodeRequest(raw.replace("\"$field\":null,","").encodeToByteArray()) }
        for(value in listOf("0","101","4294967295","-1"))
            refused { RoundtableEnvelopeCodec.decodeRequest(raw.replace("\"limit\":100","\"limit\":$value").encodeToByteArray()) }
        refused { RoundtableEnvelopeCodec.decodeRequest(raw.replace("\"limit\":100","\"limit\":100,\"limit\":100").encodeToByteArray()) }
        refused { RoundtableEnvelopeCodec.decodeRequest(raw(1,"request").replace("18446744073709551615","18446744073709551616").encodeToByteArray()) }
        for(field in listOf("path","owner","journal","files","retry","durable","witness"))
            refused { RoundtableEnvelopeCodec.decodeResponse(raw(6,"response").replace("\"record_count\":","\"$field\":true,\"record_count\":").encodeToByteArray()) }
        val q=request(0);val body=q.body as RoundtableEnvelopeRequestBody.Diagnostic
        for(action in listOf(RoundtableDiagnosticAction.Query(RoundtableDeveloperLogQuery(before=1u,after=2u)),RoundtableDiagnosticAction.Export(RoundtableDeveloperLogQuery(before=1u)),RoundtableDiagnosticAction.Capture(RoundtableDeveloperLogLevel.ERROR,null,emptyList()),RoundtableDiagnosticAction.Flush(2001u)))
            refused { RoundtableEnvelopeCodec.encodeRequest(q.copy(body=body.copy(action=action))) }
    }
    private class Host {
        val resource=Any()
        val host=RoundtableAppChannel<Any>("23".repeat(32),{"cd".repeat(32)},{it===resource})
        fun call(action: RoundtableDiagnosticAction): RoundtableAppChannel.Call<Any> {
            val call=host.admit(host.issue(RoundtableEnvelopeRequestBody.Diagnostic(action,host.reference(resource))))
            host.start(call){assertSame(resource,it)};return call
        }
    }
    private fun frames(digest: String)=Json.parseToJsonElement(EnvelopeGoldenData.read("diagnostic-page-transfer-v1")).jsonArray.map {
        RoundtableDiagnosticCodec.encode(RoundtableDiagnosticCodec.decode(it.jsonPrimitive.content.encodeToByteArray()).copy(transfer=digest))
    }
    @Test fun resourcesAndActionKindsCannotBeSubstitutedAndMetadataIsNotACompletePage() {
        val h=Host()
        refused { h.host.admit(h.host.issue(request(0).body)) }
        val call=h.call(RoundtableDiagnosticAction.Query(RoundtableDeveloperLogQuery()))
        val d=RoundtableDiagnosticPageDelivery(call)
        val marker=h.host.response(call,RoundtableEnvelopeResponseBody.Diagnostic(RoundtableDiagnosticResult.PageFrames(call.requestDigest,7u)))
        refused { h.host.accept(call,h.host.response(call,response(6).body)) }
        refused { d.finish(marker) };refused { d.acceptFrame(frames(call.requestDigest)[0]) }
        h.host.accept(call,marker);refused { h.host.accept(call,marker) }
    }
    @Test fun completeFramesNeedMatchingTerminalResponseAndCannotBeDeliveredTwice() {
        for(mode in 0..3) {
            val h=Host();val call=h.call(RoundtableDiagnosticAction.Query(RoundtableDeveloperLogQuery()));val d=RoundtableDiagnosticPageDelivery(call)
            val all=frames(call.requestDigest)
            all.forEachIndexed{i,f->assertEquals(i==all.lastIndex,d.acceptFrame(f))}
            val marker=h.host.response(call,RoundtableEnvelopeResponseBody.Diagnostic(RoundtableDiagnosticResult.PageFrames(call.requestDigest,if(mode==1) 8u else 7u)))
            when(mode) {
                0 -> { val p=d.finish(marker);assertEquals(ULong.MAX_VALUE,p.entries.single().sequence);assertEquals(65,p.tables.size) }
                1 -> refused { d.finish(marker) }
                2 -> refused { d.finish(marker.copy(message=marker.message+1u)) }
                3 -> { refused { d.acceptFrame(all[0]) };refused { d.finish(marker) } }
            }
            refused { d.finish(marker) }
            h.host.releaseAfterDrain(call)
        }
    }
    @Test fun missingForeignReorderedAndPartialTransfersNeverBecomeEmptyPages() {
        for(mode in 0..3) {
            val h=Host();val call=h.call(RoundtableDiagnosticAction.Query(RoundtableDeveloperLogQuery()));val d=RoundtableDiagnosticPageDelivery(call)
            val all=frames(call.requestDigest);d.acceptFrame(all[0])
            val marker=h.host.response(call,RoundtableEnvelopeResponseBody.Diagnostic(RoundtableDiagnosticResult.PageFrames(call.requestDigest,7u)))
            when(mode) {
                0 -> refused { d.finish(marker) }
                1 -> refused { d.acceptFrame(all[0]) }
                2 -> refused { d.acceptFrame(all[2]) }
                3 -> refused { d.acceptFrame(frames("ef".repeat(32))[1]) }
            }
            refused { d.acceptFrame(all[1]) };refused { d.finish(marker) }
            h.host.releaseAfterDrain(call)
        }
    }
}
