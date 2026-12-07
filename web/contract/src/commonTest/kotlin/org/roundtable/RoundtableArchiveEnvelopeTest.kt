/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableArchiveEnvelopeTest {
    private fun frames() = Json.parseToJsonElement(EnvelopeGoldenData.read("app-archives-v3")).jsonArray
    private fun request(index: Int) = RoundtableEnvelopeCodec.decodeRequest(frames()[index].jsonObject.getValue("request").jsonPrimitive.content.encodeToByteArray())
    private fun response(index: Int) = RoundtableEnvelopeCodec.decodeResponse(frames()[index].jsonObject.getValue("response").jsonPrimitive.content.encodeToByteArray())
    private fun host() = RoundtableAppChannel<Any>("a".repeat(64), { "b".repeat(64) }, { true })
    private class Resource(var live: Boolean = true)
    private fun RoundtableAppChannel<Any>.file(resource: Resource, access: RoundtableArchiveAccess = RoundtableArchiveAccess.WRITE) = file(resource, access) { resource.live }
    private fun body(file: String, action: RoundtableArchiveAction = RoundtableArchiveAction.ExportRecovery) = RoundtableEnvelopeRequestBody.Archive(file, action, ULong.MAX_VALUE)
    private fun saved(file: String) = RoundtableEnvelopeResponseBody.Archive(file, RoundtableArchiveResult.Saved)
    private fun rejected(reason: RoundtableEnvelopeError, block: () -> Unit) =
        assertEquals(reason, assertFailsWith<RoundtableEnvelopeException>(block = block).reason)

    @Test fun frozenArchiveFramesKeepUnsignedWidthsAndCompleteSnapshot() {
        assertEquals(4, frames().size)
        for ((index, row) in frames().withIndex()) {
            assertEquals(row.jsonObject.getValue("request").jsonPrimitive.content, RoundtableEnvelopeCodec.encodeRequest(request(index)).decodeToString())
            assertEquals(row.jsonObject.getValue("response").jsonPrimitive.content, RoundtableEnvelopeCodec.encodeResponse(response(index)).decodeToString())
        }
        assertEquals(255.toUByte(), ((request(1).body as RoundtableEnvelopeRequestBody.Archive).action as RoundtableArchiveAction.WriteInvitation).seat)
        assertEquals(ULong.MAX_VALUE, (request(2).body as RoundtableEnvelopeRequestBody.Archive).now)
    }
    @Test fun earlierVersionsAndWireFileAuthorityRefuse() {
        for (version in listOf<UShort>(1u, 2u)) {
            rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeRequest(request(0).copy(version = version)) }
            rejected(RoundtableEnvelopeError.VERSION) { RoundtableEnvelopeCodec.encodeResponse(response(0).copy(version = version)) }
        }
        val raw = frames()[0].jsonObject.getValue("request").jsonPrimitive.content
        for (changed in listOf(raw.replace("\"now\":\"18446744073709551615\"", "\"now\":1"),
            raw.replace("\"seat\":0", "\"seat\":256"), raw.replace("\"seat\":0", "\"seat\":\"0\""),
            raw.replace("\"Archive\":{", "\"Archive\":{\"path\":\"/tmp/archive\","),
            raw.replace("\"Archive\":{", "\"Archive\":{\"descriptor\":7,"))) {
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeRequest(changed.encodeToByteArray()) }
        }
        val h = host()
        val unknown = h.issue(body("c".repeat(64)))
        rejected(RoundtableEnvelopeError.RETIRED) { h.admit(RoundtableEnvelopeCodec.decodeRequest(RoundtableEnvelopeCodec.encodeRequest(unknown))) }
        assertEquals(0, h.pendingCount)
    }
    @Test fun fileActionAndTimeParticipateInTheOriginalDigest() {
        val original = request(0); val body = original.body as RoundtableEnvelopeRequestBody.Archive
        for (changed in listOf(body.copy(file = "d".repeat(64)), body.copy(action = RoundtableArchiveAction.ExportRecovery), body.copy(now = 0u)))
            assertFalse(RoundtableEnvelopeCodec.requestDigestPreimage(original).contentEquals(RoundtableEnvelopeCodec.requestDigestPreimage(original.copy(body = changed))))
    }
    @Test fun decodedFileLabelUsesTheExactOriginalCapabilityOnce() {
        val h = host(); val resource = Resource(); val file = h.file(resource)
        val issued = h.issue(body(file.reference))
        val call = h.admit(RoundtableEnvelopeCodec.decodeRequest(RoundtableEnvelopeCodec.encodeRequest(issued)))
        rejected(RoundtableEnvelopeError.CORRELATION) { h.start(call) { error("generic construction") } }
        h.startFile(call, file) { assertSame(resource, it) }
        rejected(RoundtableEnvelopeError.CONSUMED) { h.startFile(call, file) { error("second construction") } }
        rejected(RoundtableEnvelopeError.RETIRED) { h.admit(h.issue(body(file.reference))) }
        val result = saved(file.reference); assertEquals(result, h.accept(call, h.response(call, result)))
        rejected(RoundtableEnvelopeError.CONSUMED) { h.accept(call, h.response(call, result)) }
        assertTrue(resource.live); assertEquals(0, h.pendingCount)
    }
    @Test fun reviewAndFileKindsAndForeignRegistryObjectsCannotBeSubstituted() {
        val h = host(); val review = h.reference(Any()); val file = h.file(Resource())
        assertNotEquals(review, file.reference)
        rejected(RoundtableEnvelopeError.RETIRED) { h.admit(h.issue(body(review))) }
        rejected(RoundtableEnvelopeError.RETIRED) { h.admit(h.issue(RoundtableEnvelopeRequestBody.Execute("original", RoundtableSessionCommand.Decline, file.reference))) }
        val call = h.admit(h.issue(body(file.reference)))
        val foreign = host(); foreign.reference(Any()); val replacement = foreign.file(Resource())
        assertEquals(file.reference, replacement.reference) // Same public strings cannot confer authority.
        rejected(RoundtableEnvelopeError.CORRELATION) { h.startFile(call, replacement) { error("foreign file") } }
        rejected(RoundtableEnvelopeError.CORRELATION) { foreign.startFile(call, file) { error("foreign call") } }
        h.startFile(call, file) {}; h.releaseAfterDrain(call)
    }
    @Test fun accessIsCheckedBeforeConstructionAndReplyFileAndKindMustMatch() {
        val h = host(); val reader = h.file(Resource(), RoundtableArchiveAccess.READ)
        rejected(RoundtableEnvelopeError.CORRELATION) { h.admit(h.issue(body(reader.reference))) }
        val read = h.admit(h.issue(body(reader.reference, RoundtableArchiveAction.VerifyRecovery)))
        h.startFile(read, reader) {}
        rejected(RoundtableEnvelopeError.CORRELATION) { h.accept(read, h.response(read, saved(reader.reference))) }
        val verified = (response(3).body as RoundtableEnvelopeResponseBody.Archive).result
        h.accept(read, h.response(read, RoundtableEnvelopeResponseBody.Archive(reader.reference, verified)))
        val writer = h.file(Resource()); val write = h.admit(h.issue(body(writer.reference)))
        h.startFile(write, writer) {}
        for (wrong in listOf(saved(reader.reference), RoundtableEnvelopeResponseBody.Archive(writer.reference, verified)))
            rejected(RoundtableEnvelopeError.CORRELATION) { h.accept(write, h.response(write, wrong)) }
        h.accept(write, h.response(write, saved(writer.reference)))
    }
    @Test fun closedFilesCannotReviveAndThrowingConstructionCannotReplay() {
        val h = host(); val resource = Resource(); val file = h.file(resource)
        val call = h.admit(h.issue(body(file.reference)))
        resource.live = false
        rejected(RoundtableEnvelopeError.RETIRED) { h.startFile(call, file) { error("closed") } }
        resource.live = true
        rejected(RoundtableEnvelopeError.RETIRED) { h.startFile(call, file) { error("revived") } }
        h.releaseAfterDrain(call)
        val next = h.file(resource); assertNotEquals(file.reference, next.reference)
        val attempted = h.admit(h.issue(body(next.reference))); var invoked = 0
        val failure = IllegalStateException("construction failed")
        assertSame(failure, assertFails { h.startFile(attempted, next) { invoked++; throw failure } })
        rejected(RoundtableEnvelopeError.CONSUMED) { h.startFile(attempted, next) { invoked++ } }
        assertEquals(1, invoked); h.releaseAfterDrain(attempted)
    }
    @Test fun retirementRetainsPendingResourcesUntilOriginalWorkDrains() {
        val h = host(); val resource = Resource(); val file = h.file(resource)
        val call = h.admit(h.issue(body(file.reference))); var retained: Resource? = null
        h.startFile(call, file) { retained = it }; h.retire()
        assertSame(resource, retained); assertTrue(resource.live); assertEquals(1, h.pendingCount)
        rejected(RoundtableEnvelopeError.RETIRED) { h.accept(call, h.response(call, saved(file.reference))) }
        h.releaseAfterDrain(call); h.releaseAfterDrain(call)
        assertEquals(0, h.pendingCount); assertTrue(resource.live) // The lender, not the registry, closes it.
    }
    @Test fun fileCapacityIsBoundedAndOnlyTheRetiredRegistrationIsReleased() {
        val h = host(); val files = List(RoundtableAppChannel.MAX_FILES) { h.file(Resource()) }
        rejected(RoundtableEnvelopeError.CAPACITY) { h.file(Resource()) }
        h.forgetFile(files[0]); val next = h.file(Resource())
        assertFalse(files.any { it.reference == next.reference })
        val call = h.admit(h.issue(body(files[1].reference))); h.startFile(call, files[1]) {}; h.releaseAfterDrain(call)
        rejected(RoundtableEnvelopeError.RETIRED) { h.admit(h.issue(body(files[0].reference))) }
    }
}
