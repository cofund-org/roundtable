/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import kotlin.test.*

class RoundtableScreenEnvelopeTest {
    private fun frames() = Json.parseToJsonElement(EnvelopeGoldenData.read("app-reads-v2")).jsonArray
    private fun frame(name: String) = frames().first { it.jsonObject.getValue("name").jsonPrimitive.content == name }.jsonObject
    private fun response(name: String) = RoundtableEnvelopeCodec.decodeResponse(frame(name).getValue("response").jsonPrimitive.content.encodeToByteArray())
    private fun host() = RoundtableAppChannel<Any>("a".repeat(64), { "b".repeat(64) }, { true })

    @Test fun independentV2FramesPreserveEveryScreenReviewAndFailureField() {
        assertEquals(7, frames().size)
        for (row in frames()) {
            val request = row.jsonObject.getValue("request").jsonPrimitive.content
            val response = row.jsonObject.getValue("response").jsonPrimitive.content
            assertEquals(request, RoundtableEnvelopeCodec.encodeRequest(RoundtableEnvelopeCodec.decodeRequest(request.encodeToByteArray())).decodeToString())
            assertEquals(response, RoundtableEnvelopeCodec.encodeResponse(RoundtableEnvelopeCodec.decodeResponse(response.encodeToByteArray())).decodeToString())
        }
        val ready = (response("screen-ready").body as RoundtableEnvelopeResponseBody.Screen).screen as RoundtableScreen.Ready
        assertEquals(3, ready.diagnostics!!.delivery!!.localReceipts.single().seatNumber)
        assertEquals(Long.MIN_VALUE, ready.diagnostics!!.execution.nextWakeUnix)
        assertEquals(Long.MAX_VALUE, ready.diagnostics!!.retryAt)
    }
    @Test fun unknownSignerRequiresCurrentEnvelopeOnEveryDetailResponse() {
        val base = response("screen-ready")
        val ready = (base.body as RoundtableEnvelopeResponseBody.Screen).screen as RoundtableScreen.Ready
        val known = ready.projection.selectedDetail!!.let {
            it.copy(motion = it.motion.copy(txid = "1".repeat(64)), memberDecisions = listOf(
                RoundtableSessionProposalMemberDecision(0u, false, RoundtableSessionOwnContribution.NONE, true)))
        }
        val unknown = known.copy(memberDecisions = listOf(known.memberDecisions.single().copy(
            ownContribution = RoundtableSessionOwnContribution.UNKNOWN)))
        val projection = ready.projection.copy(selectedDetail = unknown)
        val original = (response("prepared-original").body as RoundtableEnvelopeResponseBody.Prepared).review!!
        val review = original.copy(detail = unknown, payment = original.payment.copy(txid = known.motion.txid))
        val opening = RoundtableOpeningFacts(known.motion.txid, false, known, review, false)
        val bodies = listOf(
            RoundtableEnvelopeResponseBody.Projection(projection),
            RoundtableEnvelopeResponseBody.Screen(ready.copy(projection = projection)),
            RoundtableEnvelopeResponseBody.Prepared("open", review),
            RoundtableEnvelopeResponseBody.Opening(opening),
            RoundtableEnvelopeResponseBody.Opening(opening.copy(detail = unknown, review = null, needsWalletRefresh = true)),
            RoundtableEnvelopeResponseBody.ProposalQuery(RoundtableProposalQueryResult.Detail(unknown)),
        )
        for (body in bodies) {
            val current = base.copy(version = 22u, body = body)
            val bytes = RoundtableEnvelopeCodec.encodeResponse(current)
            assertEquals(current, RoundtableEnvelopeCodec.decodeResponse(bytes))
            assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
                RoundtableEnvelopeCodec.encodeResponse(current.copy(version = 21u))
            }.reason)
            val fields = Json.parseToJsonElement(bytes.decodeToString()).jsonObject
            val oldBytes = JsonObject(fields + ("version" to JsonPrimitive(21))).toString().encodeToByteArray()
            assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
                RoundtableEnvelopeCodec.decodeResponse(oldBytes)
            }.reason)
        }
        val prior = base.copy(version = 21u, body = RoundtableEnvelopeResponseBody.ProposalQuery(
            RoundtableProposalQueryResult.Detail(known)))
        assertEquals(prior, RoundtableEnvelopeCodec.decodeResponse(RoundtableEnvelopeCodec.encodeResponse(prior)))
    }

    @Test fun localDeclineAndReplacementAdviceRequireTheirOwnVersionsInEachMotionPosition() {
        val base = response("screen-ready").copy(version = 22u)
        val ready = (base.body as RoundtableEnvelopeResponseBody.Screen).screen as RoundtableScreen.Ready
        val original = ready.projection.selectedDetail!!
        val txid = "1".repeat(64)
        val motion = original.motion.copy(txid = txid, phase = RoundtableSessionMotionPhase.REVIEW_REQUIRED)
        val detail = original.copy(motion = motion, overlaps = listOf(motion))
        val projection = ready.projection.copy(snapshot = ready.projection.snapshot.copy(motions = listOf(motion)),
            window = ready.projection.window.copy(motions = listOf(motion)),
            overview = ready.projection.overview.copy(attention = listOf(motion)), selectedDetail = detail)
        val originalReview = (response("prepared-original").body as RoundtableEnvelopeResponseBody.Prepared).review!!
        val review = originalReview.copy(payment = originalReview.payment.copy(txid = txid), detail = detail)
        val bodies = listOf(
            RoundtableEnvelopeResponseBody.Wallet(projection.snapshot),
            RoundtableEnvelopeResponseBody.Relay(projection.snapshot),
            RoundtableEnvelopeResponseBody.LocalState(RoundtableLocalStateResult.Snapshot(projection.snapshot)),
            RoundtableEnvelopeResponseBody.Archive(txid, RoundtableArchiveResult.Verified(projection.snapshot)),
            RoundtableEnvelopeResponseBody.Screen(RoundtableScreen.Pending(projection.snapshot.copy(storagePending = true), null)),
            RoundtableEnvelopeResponseBody.Screen(ready.copy(projection = projection)),
            RoundtableEnvelopeResponseBody.Projection(projection),
            RoundtableEnvelopeResponseBody.Prepared("read", review),
            RoundtableEnvelopeResponseBody.Opening(RoundtableOpeningFacts(txid, false, detail, review, false)),
            RoundtableEnvelopeResponseBody.ProposalQuery(RoundtableProposalQueryResult.Detail(detail)),
            RoundtableEnvelopeResponseBody.ProposalQuery(RoundtableProposalQueryResult.Window(projection.window)),
            RoundtableEnvelopeResponseBody.ProposalQuery(RoundtableProposalQueryResult.Page(
                RoundtableSessionProposalPage(listOf(motion), null, projection.window.revision))),
        )
        val previous = "\"phase\":\"ReviewRequired\""
        val changed = "\"phase\":\"DeclinedHere\""
        for (body in bodies) {
            val wire = RoundtableEnvelopeCodec.encodeResponse(base.copy(body = body)).decodeToString()
            val positions = Regex(Regex.escape(previous)).findAll(wire).map { it.range }.toList()
            assertTrue(positions.isNotEmpty())
            for (position in positions) {
                val old = wire.replaceRange(position, changed)
                assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
                    RoundtableEnvelopeCodec.decodeResponse(old.encodeToByteArray())
                }.reason)
                val current = old.replaceFirst("\"version\":22", "\"version\":23")
                val decoded = RoundtableEnvelopeCodec.decodeResponse(current.encodeToByteArray())
                assertEquals(current, RoundtableEnvelopeCodec.encodeResponse(decoded).decodeToString())
                assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
                    RoundtableEnvelopeCodec.encodeResponse(decoded.copy(version = 22u))
                }.reason)
            }
            val legacy = wire.replaceFirst("\"version\":22", "\"version\":23")
            val repairs = Regex(",\"repair\":").findAll(legacy).toList()
            assertTrue(repairs.isNotEmpty())
            for (repair in repairs) {
                val hinted = legacy.replaceRange(repair.range, ",\"can_review_replacement\":true,\"repair\":")
                assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
                    RoundtableEnvelopeCodec.decodeResponse(hinted.encodeToByteArray())
                }.reason)
                val current = hinted.replaceFirst("\"version\":23", "\"version\":24")
                val decoded = RoundtableEnvelopeCodec.decodeResponse(current.encodeToByteArray())
                assertEquals(current, RoundtableEnvelopeCodec.encodeResponse(decoded).decodeToString())
                assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
                    RoundtableEnvelopeCodec.encodeResponse(decoded.copy(version = 23u))
                }.reason)
            }
        }
    }

    @Test fun pendingProofReadIsDistinctFromUnreadableEvidenceOnTheWire() {
        val base = response("screen-ready")
        val screen = (base.body as RoundtableEnvelopeResponseBody.Screen).screen as RoundtableScreen.Ready
        val detail = requireNotNull(screen.projection.selectedDetail)
        val motion = detail.motion
        val tally = requireNotNull(motion.tally)
        fun reply(work: RoundtableSessionTallyWorkState, version: UShort) = base.copy(version = version,
            body = RoundtableEnvelopeResponseBody.ProposalQuery(RoundtableProposalQueryResult.Detail(
                detail.copy(motion = motion.copy(tally = tally.copy(work = work))))))
        val loading = reply(RoundtableSessionTallyWorkState.VERIFYING, 26u)
        val prior = reply(RoundtableSessionTallyWorkState.UNKNOWN, 25u)
        for (r in listOf(loading, prior))
            assertEquals(r, RoundtableEnvelopeCodec.decodeResponse(RoundtableEnvelopeCodec.encodeResponse(r)))
        assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
            RoundtableEnvelopeCodec.encodeResponse(loading.copy(version = 25u))
        }.reason)
    }

    @Test fun pendingCompleteAndDeferredStatesCannotBeSubstituted() {
        val pendingResponse = response("screen-pending")
        val pending = (pendingResponse.body as RoundtableEnvelopeResponseBody.Screen).screen as RoundtableScreen.Pending
        assertTrue(pending.snapshot.storagePending)
        val readyResponse = response("screen-ready")
        val ready = (readyResponse.body as RoundtableEnvelopeResponseBody.Screen).screen as RoundtableScreen.Ready
        assertFalse(ready.projection.snapshot.storagePending)
        assertEquals(RoundtableScreen.Deferred, (response("screen-deferred").body as RoundtableEnvelopeResponseBody.Screen).screen)
        for (bad in listOf(
            pendingResponse.copy(body = RoundtableEnvelopeResponseBody.Screen(pending.copy(snapshot = pending.snapshot.copy(storagePending = false)))),
            readyResponse.copy(body = RoundtableEnvelopeResponseBody.Screen(ready.copy(projection = ready.projection.copy(snapshot = ready.projection.snapshot.copy(storagePending = true))))),
        )) assertEquals(RoundtableEnvelopeError.IDENTITY, assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.encodeResponse(bad) }.reason)
    }
    @Test fun originalScreenArgumentsAndVersionArePartOfCorrelation() {
        val original = RoundtableEnvelopeCodec.decodeRequest(frame("screen-deferred").getValue("request").jsonPrimitive.content.encodeToByteArray())
        val body = original.body as RoundtableEnvelopeRequestBody.Screen
        for (changed in listOf(body.copy(now = 1u), body.copy(selectedTxid = null))) {
            assertFalse(RoundtableEnvelopeCodec.requestDigestPreimage(original).contentEquals(RoundtableEnvelopeCodec.requestDigestPreimage(original.copy(body = changed))))
        }
        assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> {
            RoundtableEnvelopeCodec.encodeRequest(original.copy(version = 1u))
        }.reason)
        val h = host()
        val legacy = h.issue(RoundtableEnvelopeRequestBody.Outcome("old")).copy(version = 1u)
        assertEquals(RoundtableEnvelopeError.VERSION, assertFailsWith<RoundtableEnvelopeException> { h.admit(legacy) }.reason)
    }
    @Test fun omittedNullsUnknownStatesAndNumericClockCoercionRefuse() {
        val source = frame("screen-ready").getValue("response").jsonPrimitive.content
        for (bad in listOf(source.replace("\"initial_member_name\":null", "\"unknown\":null"),
            source.replace("\"Ready\"", "\"Unknown\""), source.replace("\"retry_at\":\"9223372036854775807\"", "\"retry_at\":1"))) {
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeResponse(bad.encodeToByteArray()) }
        }
        for ((name,key) in listOf("prepared-absent" to "review", "failure-absent" to "failure")) {
            val raw = frame(name).getValue("response").jsonPrimitive.content
            assertFailsWith<RoundtableEnvelopeException> { RoundtableEnvelopeCodec.decodeResponse(raw.replace(",\"$key\":null", "").encodeToByteArray()) }
        }
    }
    @Test fun readReplyKindsAndOriginalOperationsAreCheckedBeforeConsumption() {
        val h = host(); val call = h.admit(h.issue(RoundtableEnvelopeRequestBody.Preparation("original")))
        h.start(call) { }
        for (body in listOf(RoundtableEnvelopeResponseBody.Failure("original", null), RoundtableEnvelopeResponseBody.Prepared("different", null))) {
            assertEquals(RoundtableEnvelopeError.CORRELATION, assertFailsWith<RoundtableEnvelopeException> { h.accept(call, h.response(call, body)) }.reason)
        }
        val facts = RoundtableEnvelopeResponseBody.Prepared("original", null)
        assertEquals(facts, h.accept(call, h.response(call, facts)))
        assertEquals(0, h.pendingCount)
        assertEquals(RoundtableEnvelopeError.CONSUMED, assertFailsWith<RoundtableEnvelopeException> { h.accept(call, h.response(call, facts)) }.reason)
    }
    @Test fun decodedReviewFactsCannotPopulateALiveReviewRegistry() {
        val facts = (response("prepared-original").body as RoundtableEnvelopeResponseBody.Prepared).review!!
        val h = host()
        val request = h.issue(RoundtableEnvelopeRequestBody.Execute("original", RoundtableSessionCommand.Decline, facts.reference))
        assertEquals(RoundtableEnvelopeError.RETIRED, assertFailsWith<RoundtableEnvelopeException> { h.admit(request) }.reason)
        assertEquals(0, h.pendingCount)
    }
}
