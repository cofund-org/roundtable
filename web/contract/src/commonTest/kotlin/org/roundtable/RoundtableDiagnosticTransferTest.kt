package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableDiagnosticTransferTest {
    private val label="ab".repeat(32)
    private fun frames()=Json.parseToJsonElement(EnvelopeGoldenData.read("diagnostic-page-transfer-v1")).jsonArray.map{it.jsonPrimitive.content.encodeToByteArray()}
    private fun page(): RoundtableDeveloperLogPage {
        val receiver=RoundtableDiagnosticReceiver(label);var result: RoundtableDeveloperLogPage?=null
        for(frame in frames()) receiver.accept(frame)?.let{result=it}
        return assertNotNull(result)
    }
    private fun refused(reason: RoundtableEnvelopeError?=null, block: () -> Unit) {
        val failure=assertFailsWith<RoundtableEnvelopeException>(block=block)
        if(reason!=null) assertEquals(reason,failure.reason)
    }
    @Test fun frozenRustFramesRoundtripAllValuesWithoutNumericOrUnicodeLoss() {
        val receiver=RoundtableDiagnosticReceiver(label)
        val all=frames()
        all.forEachIndexed { i,frame ->
            assertContentEquals(frame,RoundtableDiagnosticCodec.encode(RoundtableDiagnosticCodec.decode(frame)))
            val result=receiver.accept(frame)
            if(i<all.lastIndex) assertNull(result) else {
                val page=assertNotNull(result)
                assertEquals(ULong.MAX_VALUE,page.droppedRecords)
                assertEquals(ULong.MAX_VALUE,page.entries.single().sequence)
                assertEquals(UInt.MAX_VALUE,page.entries.single().schemaVersion)
                assertEquals(ULong.MAX_VALUE,page.capture.expiresUnixMs)
                assertTrue(page.entries.single().fieldsJson.encodeToByteArray().size>4096)
                val sender=RoundtableDiagnosticSender(label,page)
                all.forEach{assertContentEquals(it,sender.nextFrame())}
                refused(RoundtableEnvelopeError.CONSUMED){sender.nextFrame()}
            }
        }
        refused(RoundtableEnvelopeError.CONSUMED){receiver.accept(all[0])}
    }
    @Test fun capturesAllFacetsOnceAndDoesNotRereadMutableSourceLists() {
        val tables=MutableList(300){"table-$it"};val endpoints=MutableList(270){"wss://relay-$it.example"}
        val original=page().copy(tables=tables,endpoints=endpoints)
        val expected=original.copy(tables=tables.toList(),endpoints=endpoints.toList())
        val sender=RoundtableDiagnosticSender(label,original);val receiver=RoundtableDiagnosticReceiver(label)
        tables.clear();endpoints+= "wss://after.example"
        var result: RoundtableDeveloperLogPage?=null;var count=0
        while(result==null) { result=receiver.accept(sender.nextFrame());count++ }
        assertEquals(expected,result);assertEquals(13,count)
    }
    @Test fun missingDuplicateForeignReorderedAndPrematureEndFramesNeverDeliverPartialData() {
        val all=frames()
        for(skip in 0 until all.lastIndex) {
            val receiver=RoundtableDiagnosticReceiver(label)
            all.take(skip).forEach{assertNull(receiver.accept(it))}
            refused{receiver.accept(all[skip+1])}
            refused(RoundtableEnvelopeError.CONSUMED){receiver.accept(all[skip])}
        }
        val second=RoundtableDiagnosticCodec.decode(all[1])
        val bad=listOf(all[0],all[2],RoundtableDiagnosticCodec.encode(second.copy(transfer="cd".repeat(32))),RoundtableDiagnosticCodec.encode(second.copy(body=RoundtableDiagnosticPart.End)))
        bad.forEach {
            val receiver=RoundtableDiagnosticReceiver(label);receiver.accept(all[0])
            refused{receiver.accept(it)}
            refused(RoundtableEnvelopeError.CONSUMED){receiver.accept(all[1])}
        }
    }
    @Test fun strictShapeAndBoundsRejectUnknownMissingNumericAndOversizedInputs() {
        val text=frames()[0].decodeToString()
        refused{RoundtableDiagnosticCodec.decode(text.replace("\"latest_sequence\":\"18446744073709551615\"","\"latest_sequence\":18446744073709551615").encodeToByteArray())}
        refused{RoundtableDiagnosticCodec.decode(text.replace("\"next_before\":null,","").encodeToByteArray())}
        refused{RoundtableDiagnosticCodec.decode(text.replace("\"index\":0","\"index\":0,\"index\":0").encodeToByteArray())}
        refused{RoundtableDiagnosticCodec.decode(text.replace("\"index\":0","\"owner\":\"private\",\"index\":0").encodeToByteArray())}
        refused(RoundtableEnvelopeError.SIZE){RoundtableDiagnosticCodec.decode(ByteArray(RoundtableDiagnosticCodec.MAX_FRAME_BYTES+1))}
        refused(RoundtableEnvelopeError.SIZE){RoundtableDiagnosticSender(label,page().copy(tables=List(65537){"x"}))}
        val sender=RoundtableDiagnosticSender(label,page().let{it.copy(entries=listOf(it.entries.single().copy(fieldsJson="x".repeat(32769))))})
        sender.nextFrame();refused{sender.nextFrame()};refused(RoundtableEnvelopeError.CONSUMED){sender.nextFrame()}
    }
    @Test fun anEmptyPageStillRequiresAnExplicitEndAndRetainsUncertainty() {
        val original=page().copy(entries=emptyList(),tables=emptyList(),endpoints=emptyList())
        val sender=RoundtableDiagnosticSender(label,original);val receiver=RoundtableDiagnosticReceiver(label)
        assertNull(receiver.accept(sender.nextFrame()));assertEquals(original,receiver.accept(sender.nextFrame()))
    }
}
