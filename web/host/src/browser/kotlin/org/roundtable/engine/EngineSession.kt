/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.engine

import org.roundtable.RoundtableEnvelopeRequestBody
import org.roundtable.RoundtableEnvelopeResponseBody
import org.roundtable.RoundtableLocalStateAction
import org.roundtable.RoundtableLocalStateResult
import org.roundtable.RoundtableProposalQuery
import org.roundtable.RoundtableProposalQueryResult
import org.roundtable.RoundtablePublicRead
import org.roundtable.RoundtablePublicReadResult
import org.roundtable.RoundtableReviewFacts
import org.roundtable.RoundtableScreen
import org.roundtable.RoundtableSessionPageDirection
import org.roundtable.hostEpochMillis

// The browser's versions of the binding's session and review. On Android and the desktop these
// are generated classes holding the engine's own objects. Here the engine keeps those objects in
// this worker and each of these holds the engine's number for one (apps/roundtable-host/README.md).
//
// The values a session returns are the app's own session values: the engine answers in the
// application envelope, whose values they already are. Each binding value name the shared code
// uses is therefore an alias of the app's value, and the shared code's conversions from one to
// the other (`toSessionValue` and the rest, BrowserSessionMapping.kt) return what they are given.

typealias BrowserTableSnapshot = org.roundtable.RoundtableSessionSnapshot
typealias BrowserTableProjection = org.roundtable.RoundtableSessionProjection
typealias BrowserTablePayment = org.roundtable.RoundtableSessionPayment
typealias BrowserTableProposalDetail = org.roundtable.RoundtableSessionProposalDetail
typealias BrowserTableProposalPage = org.roundtable.RoundtableSessionProposalPage
typealias BrowserTableProposalWindow = org.roundtable.RoundtableSessionProposalWindow
typealias BrowserTableProposalOverview = org.roundtable.RoundtableSessionProposalOverview
typealias BrowserTableWalletFreshness = org.roundtable.RoundtableSessionWalletFreshness
typealias BrowserTableTallyRepairStatus = org.roundtable.RoundtableSessionTallyRepairStatus
typealias BrowserPublicDescriptors = org.roundtable.RoundtableSessionPublicDescriptors
typealias BrowserTableApprovalReceipt = org.roundtable.RoundtableSessionApprovalReceipt
typealias BrowserTableInvitationDiagnostics = org.roundtable.RoundtableInvitationDiagnostics
typealias BrowserTableCommand = org.roundtable.RoundtableSessionCommand
typealias BrowserTableCommandOutcome = org.roundtable.RoundtableSessionCommandOutcome
typealias BrowserTableCommandFailure = org.roundtable.RoundtableCommandFailure

enum class BrowserNetwork { REGTEST, SIGNET, MUTINYNET, SHRINCSNET }
enum class BrowserTablePageDirection { AFTER, BEFORE }

/** Names one operation and its parent in the engine’s developer log. */
class BrowserTableOperationContext(val operationId: String, val parentOperationId: String?, val trigger: String, val rootOperationId: String?)

private fun direct(call: String): Nothing = throw BrowserException.UnsupportedProfile("browser", call)

/**
 * A live payment review in the engine. Its facts are the ones the engine reported with the
 * reply that produced it; the review itself never leaves the engine.
 */
class BrowserTableReview internal constructor(internal val id: Int, private val facts: RoundtableReviewFacts) : AutoCloseable {
    internal var closed = false
        private set
    fun payment(): BrowserTablePayment = facts.payment
    fun detail(): BrowserTableProposalDetail = checkNotNull(facts.detail) { "The engine reported no detail for this review" }
    override fun close() { if (!closed) { closed = true; engineCloseReview(id) } }
}

/** The review beside a reply that reports review facts, or none. */
internal fun EngineRequest.reviewFor(facts: RoundtableReviewFacts?): BrowserTableReview? {
    val id = review()
    if (facts == null) {
        if (id != 0) engineCloseReview(id)
        return null
    }
    if (id == 0) throw BrowserException.Internal("review facts arrived without their review")
    return BrowserTableReview(id, facts)
}

/** An open table in the engine. */
class BrowserTableSession internal constructor(internal val id: Int) : AutoCloseable {
    private val channel = EngineChannel()
    private var closed = false

    /** Start a job on this table. */
    internal fun send(body: RoundtableEnvelopeRequestBody, review: BrowserTableReview? = null): EngineRequest =
        channel.send(body) { engineStart(it, id, review?.id ?: 0) }
    internal fun reference(review: BrowserTableReview): String = channel.reference(review)
    internal fun sendArchive(handle: Int, access: org.roundtable.RoundtableArchiveAccess,
        body: (String) -> RoundtableEnvelopeRequestBody): EngineRequest =
        channel.sendFile(handle, access, body) { request, file -> engineStartArchive(request, id, file) }

    /** A read the engine answers at once; a busy table is its "deferred" refusal. */
    private fun read(body: RoundtableEnvelopeRequestBody): RoundtableEnvelopeResponseBody {
        val request = channel.send(body) { engineNow(it, id) }
        try { return request.poll() ?: throw BrowserException.Internal("an immediate read did not answer") }
        finally { request.close() }
    }
    private fun query(query: RoundtableProposalQuery, now: ULong): RoundtableProposalQueryResult =
        (read(RoundtableEnvelopeRequestBody.ProposalQuery(query, now)) as RoundtableEnvelopeResponseBody.ProposalQuery).result
    private fun clock(): ULong = (hostEpochMillis() / 1000).toULong()

    fun snapshot(): BrowserTableSnapshot =
        ((read(RoundtableEnvelopeRequestBody.LocalState(RoundtableLocalStateAction.Snapshot, 0u, 10_000u))
            as RoundtableEnvelopeResponseBody.LocalState).result as RoundtableLocalStateResult.Snapshot).snapshot

    /** The screen's facts in one read, or nothing while the table is busy. The engine reads the newest 32 proposals. */
    @Suppress("UNUSED_PARAMETER")
    fun tryProject(anchor: String?, selectedTxid: String?, direction: BrowserTablePageDirection, limit: UInt, now: ULong): BrowserTableProjection? =
        when (val screen = (read(RoundtableEnvelopeRequestBody.Screen(selectedTxid, now)) as RoundtableEnvelopeResponseBody.Screen).screen) {
            is RoundtableScreen.Ready -> screen.projection
            else -> null
        }
    private fun projection(): BrowserTableProjection = tryProject(null, null, BrowserTablePageDirection.BEFORE, 32u, clock())
        ?: throw BrowserException.Execution(BrowserExecutionStatus.DEFERRED, "the table is busy")
    fun walletFreshness(): BrowserTableWalletFreshness = projection().walletFreshness
    @Suppress("UNUSED_PARAMETER")
    fun proposalOverview(now: ULong): BrowserTableProposalOverview = projection().overview
    fun tryInvitationDiagnostics(): BrowserTableInvitationDiagnostics =
        ((read(RoundtableEnvelopeRequestBody.PublicRead(RoundtablePublicRead.DIAGNOSTICS, 0u, 10_000u))
            as RoundtableEnvelopeResponseBody.PublicRead).result as RoundtablePublicReadResult.Diagnostics).diagnostics

    fun proposalPage(cursor: String?, limit: UInt, now: ULong): BrowserTableProposalPage =
        (query(RoundtableProposalQuery.Page(cursor, limit), now) as RoundtableProposalQueryResult.Page).page
    fun proposalWindow(anchor: String?, direction: BrowserTablePageDirection, limit: UInt, now: ULong): BrowserTableProposalWindow =
        (query(RoundtableProposalQuery.Window(anchor, direction.app(), limit), now) as RoundtableProposalQueryResult.Window).window
    fun dismissedProposalWindow(anchor: String?, direction: BrowserTablePageDirection, limit: UInt, now: ULong): BrowserTableProposalWindow =
        (query(RoundtableProposalQuery.DismissedWindow(anchor, direction.app(), limit), now) as RoundtableProposalQueryResult.Window).window
    fun proposalDetail(id: String, now: ULong): BrowserTableProposalDetail =
        (query(RoundtableProposalQuery.Detail(id), now) as RoundtableProposalQueryResult.Detail).detail
    fun proposalOverlaps(id: String, cursor: String?, limit: UInt, now: ULong): BrowserTableProposalPage =
        (query(RoundtableProposalQuery.Overlaps(id, cursor, limit), now) as RoundtableProposalQueryResult.Page).page

    // The older direct payment calls. The app pays through saved commands (`BrowserTableCommandJob`)
    // and opens proposals through `BrowserTableLocalActionJob.openProposal`; the browser's engine
    // is not asked for these.
    @Suppress("UNUSED_PARAMETER") fun proposalIsSettled(id: String): Boolean = direct("proposalIsSettled")
    @Suppress("UNUSED_PARAMETER") fun preparePayment(recipient: String, amount: ULong, feeRate: ULong, endpoint: String, now: ULong): BrowserTableReview = direct("preparePayment")
    @Suppress("UNUSED_PARAMETER") fun preparePaymentWithContext(recipient: String, amount: ULong, feeRate: ULong, endpoint: String, now: ULong,
        context: BrowserTableOperationContext): BrowserTableReview = direct("preparePayment")
    @Suppress("UNUSED_PARAMETER") fun prepareRecoveryReplacement(parent: String, recipient: String, amount: ULong, feeRate: ULong, endpoint: String,
        now: ULong): BrowserTableReview = direct("prepareRecoveryReplacement")
    @Suppress("UNUSED_PARAMETER") fun prepareRecoveryReplacementWithContext(parent: String, recipient: String, amount: ULong, feeRate: ULong,
        endpoint: String, now: ULong, context: BrowserTableOperationContext): BrowserTableReview = direct("prepareRecoveryReplacement")
    @Suppress("UNUSED_PARAMETER") fun reviewMotion(id: String, endpoint: String): BrowserTableReview = direct("reviewMotion")
    @Suppress("UNUSED_PARAMETER") fun reviewMotionWithContext(id: String, endpoint: String, context: BrowserTableOperationContext): BrowserTableReview = direct("reviewMotion")
    @Suppress("UNUSED_PARAMETER") fun approveAndSign(review: BrowserTableReview, endpoint: String, now: ULong, acknowledgement: String?): BrowserTableApprovalReceipt = direct("approveAndSign")
    @Suppress("UNUSED_PARAMETER") fun approveAndSignWithContext(review: BrowserTableReview, endpoint: String, now: ULong, acknowledgement: String?,
        context: BrowserTableOperationContext): BrowserTableApprovalReceipt = direct("approveAndSign")
    @Suppress("UNUSED_PARAMETER") fun declineMotion(review: BrowserTableReview, operationId: String, now: ULong): BrowserTableSnapshot = direct("declineMotion")
    @Suppress("UNUSED_PARAMETER") fun resumeMotion(review: BrowserTableReview, acknowledgement: String?, operationId: String, endpoint: String,
        now: ULong): BrowserTableSnapshot = direct("resumeMotion")

    // The session's permission to work. The native hosts adopt it with handles that never
    // expire and end it by revoking the session's own; the engine does the same here.
    @Suppress("UNUSED_PARAMETER") fun setExecution(execution: BrowserExecutionHandle, application: BrowserExecutionHandle) = engineSetExecution(id)
    @Suppress("UNUSED_PARAMETER") fun setVisibleExecution(visible: BrowserExecutionHandle) = engineSetVisibleExecution(id)
    fun revokeExecution() { if (!closed) engineRevokeExecution(id) }
    fun revokeVisibleExecution() { if (!closed) engineRevokeVisibleExecution(id) }

    override fun close() {
        if (closed) return
        closed = true
        try { channel.retire() } finally { engineCloseSession(id) }
    }
}

internal fun BrowserTablePageDirection.app(): RoundtableSessionPageDirection = when (this) {
    BrowserTablePageDirection.AFTER -> RoundtableSessionPageDirection.AFTER
    BrowserTablePageDirection.BEFORE -> RoundtableSessionPageDirection.BEFORE
}
