/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import kotlin.test.*
class RoundtablePublicReadEnvelopeTest {
 private fun frames()=Json.parseToJsonElement(EnvelopeGoldenData.read("app-public-read-v8")).jsonArray
 private fun raw(i:Int,key:String)=frames()[i].jsonObject.getValue(key).jsonPrimitive.content
 private fun request(i:Int)=RoundtableEnvelopeCodec.decodeRequest(raw(i,"request").encodeToByteArray())
 private fun response(i:Int)=RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").encodeToByteArray())
 private fun rejected(reason:RoundtableEnvelopeError,block:()->Unit)=assertEquals(reason,assertFailsWith<RoundtableEnvelopeException>(block=block).reason)
 @Test fun publicReadFramesVersionsAndResultKindsAreExact(){
  val h=RoundtableAppChannel<Any>("23".repeat(32),{"b".repeat(64)},{true})
  for(i in frames().indices){val q=request(i);assertEquals(raw(i,"request"),RoundtableEnvelopeCodec.encodeRequest(q).decodeToString());assertEquals(raw(i,"response"),RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString())
   for(v in 1..7){rejected(RoundtableEnvelopeError.VERSION){RoundtableEnvelopeCodec.encodeRequest(q.copy(version=v.toUShort()))};rejected(RoundtableEnvelopeError.VERSION){RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version=v.toUShort()))}}
   val call=h.admit(h.issue(q.body));var starts=0;h.start(call){starts++}
   rejected(RoundtableEnvelopeError.CORRELATION){h.accept(call,h.response(call,response(if(i==0)1 else 0).body))}
   rejected(RoundtableEnvelopeError.CORRELATION){h.accept(call,h.response(call,response(i).body).copy(request="c".repeat(64)))}
   h.accept(call,h.response(call,response(i).body));assertEquals(1,starts)
  }
  val call=h.admit(h.issue(request(1).body));h.start(call){};h.retire();rejected(RoundtableEnvelopeError.RETIRED){h.accept(call,h.response(call,response(1).body))};assertEquals(1,h.pendingCount);h.releaseAfterDrain(call);assertEquals(0,h.pendingCount)
 }
 @Test fun agreementBytesAreDetachedExactAndBounded(){
  for(size in listOf(0,1,256,2047,2048,2049,65536)){
   val bytes=ByteArray(size){it.toByte()};val value=RoundtablePublicReadResult.Agreement(bytes)
   if(size>0){bytes[0]=42;assertEquals(0,value.bytes!![0].toInt());value.bytes!![0]=43;assertEquals(0,value.bytes!![0].toInt())}
   val r=response(1).copy(body=RoundtableEnvelopeResponseBody.PublicRead(value));val copy=RoundtableEnvelopeCodec.decodeResponse(RoundtableEnvelopeCodec.encodeResponse(r))
   assertContentEquals(value.bytes,((copy.body as RoundtableEnvelopeResponseBody.PublicRead).result as RoundtablePublicReadResult.Agreement).bytes)
  }
  for(i in 1..3){val bytes=((response(i).body as RoundtableEnvelopeResponseBody.PublicRead).result as RoundtablePublicReadResult.Agreement).bytes;when(i){1->assertNull(bytes);2->assertContentEquals(byteArrayOf(),bytes);3->assertContentEquals(byteArrayOf(0,63,-128,-1),bytes)}}
  rejected(RoundtableEnvelopeError.MALFORMED){RoundtableEnvelopeCodec.encodeResponse(response(1).copy(body=RoundtableEnvelopeResponseBody.PublicRead(RoundtablePublicReadResult.Agreement(ByteArray(65537)))))}
 }
 @Test fun malformedChunksMissingFieldsAndPrivateActionsCannotEnter(){
  for(chunks in listOf("[\"\"]","[\"0\"]","[\"FF\"]","[\"gg\"]","[\"00\",\"ff\"]","[0]",JsonArray(List(33){JsonPrimitive("00".repeat(2048))}).toString(),JsonArray(listOf(JsonPrimitive("00".repeat(2049)))).toString())){
   assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeResponse(raw(3,"response").replace("[\"003f80ff\"]",chunks).encodeToByteArray())}
  }
  assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeResponse(raw(1,"response").replace("\"bytes\":null","").encodeToByteArray())}
  for(name in listOf("SoftwareCustodyWords","Snapshot","OpenProposal","ReconcileHardware","RejectFormation")){assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeRequest(raw(0,"request").replace("PublicDescriptors",name).encodeToByteArray())}}
  val original=raw(0,"request");val body=Json.parseToJsonElement(original).jsonObject
  for(key in listOf("action","now","budget_ms")){val fields=body.getValue("body").jsonObject.getValue("PublicRead").jsonObject;val changed=JsonObject(body+ ("body" to JsonObject(mapOf("PublicRead" to JsonObject(fields-key)))));assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeRequest(changed.toString().encodeToByteArray())}}
  assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeRequest(original.replace("\"action\":","\"owner\":\"wallet\",\"action\":").encodeToByteArray())}
 }
}
