/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import kotlin.test.*
class RoundtableLocalStateEnvelopeTest {
 private fun frames()=Json.parseToJsonElement(EnvelopeGoldenData.read("app-local-state-v7")).jsonArray
 private fun raw(i:Int,key:String)=frames()[i].jsonObject.getValue(key).jsonPrimitive.content
 private fun request(i:Int)=RoundtableEnvelopeCodec.decodeRequest(raw(i,"request").encodeToByteArray())
 private fun response(i:Int)=RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").encodeToByteArray())
 private fun rejected(reason:RoundtableEnvelopeError,block:()->Unit)=assertEquals(reason,assertFailsWith<RoundtableEnvelopeException>(block=block).reason)
 @Test fun stateCanonicalFramesKeepAllActionsAndFullPrecision(){
  assertEquals(13,frames().size);var passive=0
  for(i in frames().indices){val q=request(i);assertEquals(raw(i,"request"),RoundtableEnvelopeCodec.encodeRequest(q).decodeToString());assertEquals(raw(i,"response"),RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString());
   val b=q.body as RoundtableEnvelopeRequestBody.LocalState;assertEquals(ULong.MAX_VALUE,b.now);assertEquals(b.action.passive(),b.budgetMs!=null);if(b.action.passive())passive++
  };assertEquals(2,passive)
  assertEquals(ULong.MAX_VALUE,((request(12).body as RoundtableEnvelopeRequestBody.LocalState).action as RoundtableLocalStateAction.DiscardPreparation).incarnation)
 }
 @Test fun stateVersionsMissingFieldsPrivateRequestsAndBudgetConfusionRefuse(){
  for(i in frames().indices){for(v in 1..6){rejected(RoundtableEnvelopeError.VERSION){RoundtableEnvelopeCodec.encodeRequest(request(i).copy(version=v.toUShort()))};rejected(RoundtableEnvelopeError.VERSION){RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version=v.toUShort()))}}
   val q=request(i);val b=q.body as RoundtableEnvelopeRequestBody.LocalState;rejected(RoundtableEnvelopeError.MALFORMED){RoundtableEnvelopeCodec.encodeRequest(q.copy(body=b.copy(budgetMs=if(b.budgetMs==null)1u else null)))}
  }
  val original=raw(9,"request")
  for(name in listOf("SoftwareCustodyWords","PublicDescriptors","PublicAgreement","InvitationDiagnostics","OpenProposal","QueryProposals","ProjectScreen","ReadHardware","ReconcileHardware")){
   assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeRequest(original.replace("Snapshot",name).encodeToByteArray())}
  }
  val missing=raw(0,"request").replace(",\"budget_ms\":null","");assertNotEquals(raw(0,"request"),missing);assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeRequest(missing.encodeToByteArray())}
  val owner=original.replace("\"action\":","\"owner\":\"wallet\",\"action\":");assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeRequest(owner.encodeToByteArray())}
 }
 @Test fun stateReplyKindCorrelationAndRetiredOwnerNeverPermitRedispatch(){
  val h=RoundtableAppChannel<Any>("23".repeat(32),{"b".repeat(64)},{true})
  for(i in frames().indices){val q=h.issue(request(i).body);val call=h.admit(q);var starts=0;h.start(call){starts++}
   rejected(RoundtableEnvelopeError.CORRELATION){h.accept(call,h.response(call,response(if(i==5)0 else 5).body))}
   rejected(RoundtableEnvelopeError.CORRELATION){h.accept(call,h.response(call,response(i).body).copy(request="c".repeat(64)))}
   assertEquals(response(i).body,h.accept(call,h.response(call,response(i).body)));assertEquals(1,starts)
   rejected(RoundtableEnvelopeError.CONSUMED){h.admit(q)}
  }
  val call=h.admit(h.issue(request(0).body));h.start(call){};h.retire();rejected(RoundtableEnvelopeError.RETIRED){h.accept(call,h.response(call,response(0).body))};assertEquals(1,h.pendingCount);h.releaseAfterDrain(call);assertEquals(0,h.pendingCount)
 }
}
