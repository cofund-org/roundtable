/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableOpeningEnvelopeTest {
    private fun rows() = Json.parseToJsonElement(EnvelopeGoldenData.read("app-opening-v9")).jsonArray
    private fun raw(i: Int, key: String) = rows()[i].jsonObject.getValue(key).jsonPrimitive.content
    private fun request(i: Int) = RoundtableEnvelopeCodec.decodeRequest(raw(i,"request").encodeToByteArray())
    private fun response(i: Int) = RoundtableEnvelopeCodec.decodeResponse(raw(i,"response").encodeToByteArray())
    private fun rejected(reason: RoundtableEnvelopeError, block: () -> Unit) = assertEquals(reason,assertFailsWith<RoundtableEnvelopeException>(block=block).reason)
    @Test fun canonicalOpeningFramesKeepAllStatesAndExactWidths() {
        for (i in rows().indices) {
            assertEquals(raw(i,"request"),RoundtableEnvelopeCodec.encodeRequest(request(i)).decodeToString())
            assertEquals(raw(i,"response"),RoundtableEnvelopeCodec.encodeResponse(response(i)).decodeToString())
            for (v in 1..8) {
                rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeRequest(request(i).copy(version=v.toUShort())) }
                rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeResponse(response(i).copy(version=v.toUShort())) }
            }
        }
        val q=request(1).body as RoundtableEnvelopeRequestBody.Opening
        assertEquals(9_007_199_254_740_993uL,q.now);assertEquals(ULong.MAX_VALUE,q.budgetMs)
        val facts=(response(1).body as RoundtableEnvelopeResponseBody.Opening).facts
        assertNotEquals(facts.detail!!.authorityFingerprint,facts.review!!.detail!!.authorityFingerprint)
    }
    @Test fun openingResponseRequiresItsExactRequestAndCannotBeConsumedTwice() {
        val host=RoundtableAppChannel<Any>("23".repeat(32),{"b".repeat(64)},{true})
        val call=host.admit(host.issue(request(0).body));var starts=0;host.start(call){starts++}
        val good=host.response(call,response(0).body)
        rejected(RoundtableEnvelopeError.CORRELATION){host.accept(call,good.copy(request="c".repeat(64)))}
        val facts=(good.body as RoundtableEnvelopeResponseBody.Opening).facts
        rejected(RoundtableEnvelopeError.CORRELATION){host.accept(call,good.copy(body=RoundtableEnvelopeResponseBody.Opening(facts.copy(txid="cd".repeat(32)))))}
        host.accept(call,good);rejected(RoundtableEnvelopeError.CONSUMED){host.accept(call,good)};assertEquals(1,starts)
    }
    @Test fun publicOpeningLabelsCannotCreateOrTransferAReviewCapability() {
        class Review(var live: Boolean=true)
        fun host(label: String)=RoundtableAppChannel<Review>(label,{"b".repeat(64)},{it.live})
        val lifetime=host("23".repeat(32));val foreground=host("45".repeat(32));val original=Review()
        val reference=lifetime.reference(original)
        rejected(RoundtableEnvelopeError.RETIRED){foreground.admit(foreground.issue(RoundtableEnvelopeRequestBody.Execute("foreign-label",RoundtableSessionCommand.Decline,reference)))}
        // The trusted host hands off the original object, never a decoded label.
        val transferred=foreground.reference(original);assertNotEquals(reference,transferred)
        val call=foreground.admit(foreground.issue(RoundtableEnvelopeRequestBody.Execute("original-review",RoundtableSessionCommand.Decline,transferred)))
        lifetime.retire();assertTrue(original.live)
        foreground.start(call){assertSame(original,it)};foreground.releaseAfterDrain(call)
        original.live=false
        rejected(RoundtableEnvelopeError.RETIRED){foreground.admit(foreground.issue(RoundtableEnvelopeRequestBody.Execute("closed-review",RoundtableSessionCommand.Decline,transferred)))}
    }
    @Test fun malformedOpeningStatesAndMissingFieldsRefuse() {
        val r=response(1);val facts=(r.body as RoundtableEnvelopeResponseBody.Opening).facts
        val review=checkNotNull(facts.review)
        for (bad in listOf(facts.copy(settled=true),facts.copy(detail=null),facts.copy(needsWalletRefresh=true),facts.copy(txid="cd".repeat(32)),facts.copy(review=review.copy(reference="fake")),facts.copy(review=review.copy(detail=null)),facts.copy(review=review.copy(payment=review.payment.copy(txid="cd".repeat(32)))))) {
            rejected(RoundtableEnvelopeError.IDENTITY){RoundtableEnvelopeCodec.encodeResponse(r.copy(body=RoundtableEnvelopeResponseBody.Opening(bad)))}
        }
        val frame=Json.parseToJsonElement(raw(1,"response")).jsonObject
        for(key in listOf("txid","settled","detail","review","needs_wallet_refresh")) {
            val body=frame.getValue("body").jsonObject.getValue("Opening").jsonObject
            val changed=JsonObject(frame+ ("body" to JsonObject(mapOf("Opening" to JsonObject(body-key)))))
            assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeResponse(changed.toString().encodeToByteArray())}
        }
        for(action in listOf("Snapshot","SoftwareCustodyWords","ReconcileHardware")) {
            val q=Json.parseToJsonElement(raw(0,"request")).jsonObject
            val body=q.getValue("body").jsonObject.getValue("Opening").jsonObject
            val changed=JsonObject(q+("body" to JsonObject(mapOf("Opening" to JsonObject(body+("action" to JsonPrimitive(action)))))))
            assertFailsWith<RoundtableEnvelopeException>{RoundtableEnvelopeCodec.decodeRequest(changed.toString().encodeToByteArray())}
        }
    }
}
