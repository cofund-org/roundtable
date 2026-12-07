/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.*

class RoundtableAppChannelTest {
    private class Review(var live: Boolean = true)
    // Correlation fixture only; the native host uses SHA-256 and the existing
    // independent Rust/Kotlin envelope hash vectors verify its preimage.
    private fun hash(bytes: ByteArray): String = bytes.fold(2166136261uL) { h, b -> (h xor b.toUByte().toULong()) * 16777619uL }
        .toString(16).padStart(64, '0')
    private fun channel(label: String = "a".repeat(64)) = RoundtableAppChannel<Review>(label, ::hash) { it.live }
    private fun outcome(id: String = "original") = RoundtableSessionCommandOutcome(id,
        RoundtableSessionCommandStatus.NEEDS_RECONCILE, "b".repeat(64), true, 7u,
        RoundtableCommandInvocation.MAY_HAVE_STARTED, false)
    private fun body(id: String = "original") = RoundtableEnvelopeRequestBody.Outcome(id)
    private fun responseBody(id: String = "original") = RoundtableEnvelopeResponseBody.Command(outcome(id),
        RoundtableCommandFailure(RoundtableCommandFailureReason.STORAGE_UNAVAILABLE, RoundtableCommandFailureStage.APPROVE))
    private fun rejected(reason: RoundtableEnvelopeError, action: () -> Unit) {
        assertEquals(reason, assertFailsWith<RoundtableEnvelopeException>(block = action).reason)
    }

    @Test fun decodedReferenceResolvesOnlyTheOriginalLiveReview() {
        val host = channel(); val original = Review(); val reference = host.reference(original)
        assertEquals(reference, host.reference(original))
        val request = host.issue(RoundtableEnvelopeRequestBody.Execute("original", RoundtableSessionCommand.Decline, reference))
        val decoded = RoundtableEnvelopeCodec.decodeRequest(RoundtableEnvelopeCodec.encodeRequest(request))
        val call = host.admit(decoded)
        host.start(call) { assertSame(original, it) }
        val body = responseBody(); assertEquals(body, host.accept(call, host.response(call, body)))
        assertEquals(0, host.pendingCount)
        rejected(RoundtableEnvelopeError.CONSUMED) { host.start(call) {} }
        rejected(RoundtableEnvelopeError.CONSUMED) { host.accept(call, host.response(call, body)) }
    }

    @Test fun closedReviewsCannotBeRegisteredOrUsedAndLabelsNeverRecycle() {
        val host = channel(); val first = Review(); val label = host.reference(first)
        val call = host.admit(host.issue(RoundtableEnvelopeRequestBody.Execute("original", RoundtableSessionCommand.Decline, label)))
        first.live = false
        rejected(RoundtableEnvelopeError.RETIRED) { host.reference(first) }
        rejected(RoundtableEnvelopeError.RETIRED) { host.start(call) { error("must not construct") } }
        host.releaseAfterDrain(call)
        assertNotEquals(label, host.reference(Review()))
    }

    @Test fun unknownReviewMessageCannotAcquirePermissionFromLaterRegistration() {
        val host = channel(); val label = "a".repeat(48) + "1".padStart(16, '0')
        val request = host.issue(RoundtableEnvelopeRequestBody.Execute("original", RoundtableSessionCommand.Decline, label))
        rejected(RoundtableEnvelopeError.RETIRED) { host.admit(request) }
        assertEquals(label, host.reference(Review()))
        rejected(RoundtableEnvelopeError.CONSUMED) { host.admit(request) }
        assertEquals(0, host.pendingCount)
    }

    @Test fun aThrowingConstructorCannotBeInvokedAgain() {
        val host = channel(); val call = host.admit(host.issue(body())); var invoked = 0
        val original = IllegalStateException("constructor failed")
        assertSame(original, assertFails { host.start(call) { invoked++; throw original } })
        rejected(RoundtableEnvelopeError.CONSUMED) { host.start(call) { invoked++ } }
        assertEquals(1, invoked); assertEquals(1, host.pendingCount)
        host.releaseAfterDrain(call); host.releaseAfterDrain(call); assertEquals(0, host.pendingCount)
        rejected(RoundtableEnvelopeError.CONSUMED) { host.admit(call.request) }
    }

    @Test fun everyReplyIdentityAndOperationIsCheckedWithoutRedispatch() {
        val host = channel(); val call = host.admit(host.issue(body())); var invoked = 0
        host.start(call) { invoked++ }
        val good = host.response(call, responseBody())
        for (bad in listOf(good.copy(channel = "c".repeat(64)), good.copy(message = 2u),
            good.copy(request = "d".repeat(64)), good.copy(body = responseBody("other")))) {
            rejected(RoundtableEnvelopeError.CORRELATION) { host.accept(call, bad) }
        }
        rejected(RoundtableEnvelopeError.VERSION) { host.accept(call, good.copy(version = (RoundtableEnvelopeCodec.VERSION.toInt() + 1).toUShort())) }
        assertEquals(1, host.pendingCount); assertEquals(1, invoked)
        assertEquals(good.body, host.accept(call, good)); assertEquals(0, host.pendingCount)
    }

    @Test fun repliesRequireConstructionAndCannotCrossRegistryObjects() {
        val host = channel(); val foreign = channel() // Even an incorrectly reused public label is insufficient.
        val call = host.admit(host.issue(body()))
        rejected(RoundtableEnvelopeError.CORRELATION) { host.accept(call, host.response(call, responseBody())) }
        rejected(RoundtableEnvelopeError.CORRELATION) { foreign.start(call) {} }
        rejected(RoundtableEnvelopeError.CORRELATION) { foreign.releaseAfterDrain(call) }
        host.start(call) { assertNull(it) }
        host.releaseAfterDrain(call)
        val display = host.admit(host.issue(RoundtableEnvelopeRequestBody.Projection))
        host.start(display) {}
        rejected(RoundtableEnvelopeError.CORRELATION) { host.accept(display, host.response(display, responseBody())) }
        host.releaseAfterDrain(display)
    }

    @Test fun retirementWithholdsDeliveryButRetainsTheOriginalDrainDuty() {
        val host = channel(); val review = Review()
        val call = host.admit(host.issue(RoundtableEnvelopeRequestBody.Execute("original", RoundtableSessionCommand.Decline, host.reference(review))))
        var retained: Review? = null
        host.start(call) { retained = it }; host.retire()
        assertEquals(1, host.pendingCount); assertSame(review, retained); assertTrue(review.live)
        rejected(RoundtableEnvelopeError.RETIRED) { host.issue(body()) }
        rejected(RoundtableEnvelopeError.RETIRED) { host.accept(call, host.response(call, responseBody())) }
        host.releaseAfterDrain(call); assertEquals(0, host.pendingCount)
        val successor = channel("e".repeat(64))
        rejected(RoundtableEnvelopeError.CORRELATION) { successor.admit(call.request) }
    }

    @Test fun pendingCapacityAndRefusedMessageNumbersCannotBeReused() {
        val host = channel()
        val calls = List(RoundtableAppChannel.MAX_PENDING) { host.admit(host.issue(body("id-$it"))) }
        val refused = host.issue(body("overflow"))
        rejected(RoundtableEnvelopeError.CAPACITY) { host.admit(refused) }
        host.releaseAfterDrain(calls.first())
        rejected(RoundtableEnvelopeError.CONSUMED) { host.admit(refused) }
        val next = host.admit(host.issue(body("next"))); assertTrue(next.request.message > refused.message)
        calls.drop(1).forEach(host::releaseAfterDrain); host.releaseAfterDrain(next)
        assertEquals(0, host.pendingCount)
    }

    @Test fun reviewCapacityIsBoundedAndClosedEntriesReleaseOnlyTheirOwnSlot() {
        val host = channel(); val reviews = List(RoundtableAppChannel.MAX_REVIEWS) { Review() }
        val labels = reviews.map(host::reference)
        rejected(RoundtableEnvelopeError.CAPACITY) { host.reference(Review()) }
        reviews[0].live = false
        val next = host.reference(Review()); assertFalse(next in labels)
        assertEquals(labels[1], host.reference(reviews[1]))
    }

    @Test fun requestsAreBoundedBeforeAdmissionAndForeignChannelsAreRefused() {
        val host = channel(); val other = channel("e".repeat(64))
        rejected(RoundtableEnvelopeError.CORRELATION) { host.admit(other.issue(body())) }
        rejected(RoundtableEnvelopeError.MALFORMED) { host.issue(RoundtableEnvelopeRequestBody.Execute("original",
            RoundtableSessionCommand.PreparePayment("x".repeat(20_000), 1u, 1u, "endpoint"), null)) }
        assertEquals(0, host.pendingCount)
        val call = host.admit(host.issue(body())); assertEquals(1uL, call.request.message); host.releaseAfterDrain(call)
    }

    @Test fun maximumMessageNumberCannotRollOverOrReplay() {
        val host = channel()
        val request = RoundtableEnvelopeRequest(RoundtableEnvelopeCodec.VERSION, host.channel, ULong.MAX_VALUE, body())
        val call = host.admit(request); host.releaseAfterDrain(call)
        rejected(RoundtableEnvelopeError.EXHAUSTED) { host.issue(body()) }
        rejected(RoundtableEnvelopeError.CONSUMED) { host.admit(request) }
    }
}
