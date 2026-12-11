/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.engine

import org.roundtable.RoundtableArchiveAccess
import org.roundtable.RoundtableArchiveAction
import org.roundtable.RoundtableArchiveResult
import org.roundtable.RoundtableEnvelopeRequestBody
import org.roundtable.RoundtableEnvelopeResponseBody

import org.roundtable.RoundtableInvitationNetwork
import org.roundtable.RoundtableLocalStateAction
import org.roundtable.RoundtableLocalStateResult
import org.roundtable.RoundtableProposalQuery
import org.roundtable.RoundtableProposalQueryResult
import org.roundtable.RoundtablePublicRead
import org.roundtable.RoundtablePublicReadResult
import org.roundtable.RoundtableRelayOperation
import org.roundtable.RoundtableScreen
import org.roundtable.RoundtableSessionLifecycleAction
import org.roundtable.RoundtableSessionLifecycleResult
import org.roundtable.RoundtableSessionWalletKind
import org.roundtable.RoundtableWalletOperation

// The browser's versions of the binding's jobs. Each has the name, constructor and calls of the
// generated class the shared session code uses on Android and the desktop. Constructing one
// sends the matching request to the engine in this worker (EngineRequests.kt); `poll` gives the
// binding's result once the engine's own job has finished, or raises the binding's failure.

private fun mismatch(): Nothing = throw BrowserException.Internal("the engine's reply is of another kind")
private fun unsupported(what: String): Nothing = throw BrowserException.UnsupportedProfile("browser", what)

/** What every job here does with its one request. */
abstract class EngineJob<T : Any> internal constructor(
    internal val request: EngineRequest,
    private val result: (RoundtableEnvelopeResponseBody, EngineRequest) -> T,
) : AutoCloseable {
    fun poll(): T? = request.poll()?.let { result(it, request) }
    fun cancel() = request.cancel()
    fun isFinished(): Boolean = request.isFinished()
    override fun close() = request.close()
}

// Opening and creating a table.

private fun opened(body: RoundtableEnvelopeResponseBody, request: EngineRequest): BrowserTableSession {
    val session = request.session()
    val expected = body is RoundtableEnvelopeResponseBody.SessionLifecycle &&
        (body.result == RoundtableSessionLifecycleResult.Created || body.result == RoundtableSessionLifecycleResult.Restored ||
            body.result == RoundtableSessionLifecycleResult.Opened(true))
    if (!expected || session == null) { session?.close(); mismatch() }
    return session
}

/** Open the saved table in `home`. `custody` is the handle of its deposited custody. */
class BrowserTableOpenJob(homeDirectory: String, custody: Int, now: ULong, execution: BrowserExecutionHandle) : EngineJob<BrowserTableSession>(
    EngineLifecycle.send({ resources -> RoundtableEnvelopeRequestBody.SessionLifecycle(
        RoundtableSessionLifecycleAction.Open(execution.remainingMillis() ?: 10_000u), resources, now) }, homeDirectory, custody),
    ::opened)

/** Create a table in `home`. */
class BrowserTableCreateJob private constructor(request: EngineRequest) : EngineJob<BrowserTableSession>(request, ::opened) {
    @Suppress("UNUSED_PARAMETER")
    constructor(homeDirectory: String, network: BrowserNetwork, custody: Int, tableName: String, initialMemberName: String?,
        participantCount: UInt, threshold: UInt, formationRelayUrls: List<String>, walletRelayUrls: List<String>, now: ULong,
        walletKind: BrowserTableWalletKind, execution: BrowserExecutionHandle) : this(EngineLifecycle.send({ resources ->
            RoundtableEnvelopeRequestBody.SessionLifecycle(RoundtableSessionLifecycleAction.CreateSoftware(
                when (network) {
                    BrowserNetwork.REGTEST -> RoundtableInvitationNetwork.REGTEST
                    BrowserNetwork.SIGNET -> RoundtableInvitationNetwork.SIGNET
                    BrowserNetwork.MUTINYNET -> RoundtableInvitationNetwork.MUTINYNET
                    BrowserNetwork.SHRINCSNET -> RoundtableInvitationNetwork.SHRINCSNET
                },
                when (walletKind) {
                    BrowserTableWalletKind.SCRIPT_MULTISIG -> RoundtableSessionWalletKind.SCRIPT_MULTISIG
                    BrowserTableWalletKind.MUSIG2 -> RoundtableSessionWalletKind.MUSIG2
                    BrowserTableWalletKind.FROST -> RoundtableSessionWalletKind.FROST
                    BrowserTableWalletKind.POST_QUANTUM -> RoundtableSessionWalletKind.POST_QUANTUM
                },
                tableName, initialMemberName, participantCount, threshold, formationRelayUrls, walletRelayUrls), resources, now)
        }, homeDirectory, custody))

    companion object {

    }
}

enum class BrowserTableRestoreOutcome { NOT_STARTED, MAY_HAVE_STARTED, COMPLETED }

/**
 * Restore a table into `home` from its recovery file. `custody` is the handle of the custody the
 * person's recovery words give, and `archive` the handle of the file.
 */
class BrowserTableRestoreJob(homeDirectory: String, custody: Int, archive: Int, now: ULong,
    @Suppress("UNUSED_PARAMETER") execution: BrowserExecutionHandle) : EngineJob<BrowserTableSession>(
    EngineLifecycle.restore({ resources -> RoundtableEnvelopeRequestBody.SessionLifecycle(RoundtableSessionLifecycleAction.Restore, resources, now) },
        homeDirectory, custody, archive),
    ::opened) {
    /** How far installing got, for the host to decide between trying again and reopening. */
    fun outcome(): BrowserTableRestoreOutcome = when (request.restoreOutcome()) {
        0 -> BrowserTableRestoreOutcome.NOT_STARTED
        2 -> BrowserTableRestoreOutcome.COMPLETED
        else -> BrowserTableRestoreOutcome.MAY_HAVE_STARTED
    }
}

// A table's local work.

sealed class BrowserTableProposalQuery {
    class Page(val cursor: String?, val limit: UInt) : BrowserTableProposalQuery()
    class Window(val anchor: String?, val direction: BrowserTablePageDirection, val limit: UInt) : BrowserTableProposalQuery()
    class DismissedWindow(val anchor: String?, val direction: BrowserTablePageDirection, val limit: UInt) : BrowserTableProposalQuery()
    class Detail(val txid: String) : BrowserTableProposalQuery()
    class Overlaps(val txid: String, val cursor: String?, val limit: UInt) : BrowserTableProposalQuery()
}

sealed class BrowserTableProposalQueryResult {
    class Page(val page: BrowserTableProposalPage) : BrowserTableProposalQueryResult()
    class Window(val window: BrowserTableProposalWindow) : BrowserTableProposalQueryResult()
    class Detail(val detail: BrowserTableProposalDetail) : BrowserTableProposalQueryResult()
}

sealed class BrowserTableLocalAction {
    class ApproveFormation(val candidateId: String) : BrowserTableLocalAction()
    object RejectFormation : BrowserTableLocalAction()
    object RetryFormation : BrowserTableLocalAction()
    object ResumeDelivery : BrowserTableLocalAction()
    class Republish(val txid: String) : BrowserTableLocalAction()
    class CheckSavedSignatures(val txid: String) : BrowserTableLocalAction()
    class Hide(val txid: String) : BrowserTableLocalAction()
    class Restore(val txid: String) : BrowserTableLocalAction()
    class AcknowledgeClosures(val highWater: ULong) : BrowserTableLocalAction()
    object Snapshot : BrowserTableLocalAction()
    object RefreshExecution : BrowserTableLocalAction()
    class StopPaymentWork(val txid: String) : BrowserTableLocalAction()
    class DiscardPreparation(val txid: String, val incarnation: ULong) : BrowserTableLocalAction()
    object PublicDescriptors : BrowserTableLocalAction()
    object PublicAgreement : BrowserTableLocalAction()
    object InvitationDiagnostics : BrowserTableLocalAction()
    class ProjectScreen(val selectedTxid: String?) : BrowserTableLocalAction()

    object SoftwareCustodyWords : BrowserTableLocalAction()
    class QueryProposals(val query: BrowserTableProposalQuery) : BrowserTableLocalAction()
}

/** The screen's facts: the table's state, and the fuller projection once the table can give it. */
class BrowserTableScreen internal constructor(val snapshot: BrowserTableSnapshot, val projection: BrowserTableProjection?,
    val diagnostics: BrowserTableInvitationDiagnostics?)

/** An opened proposal, with its live review if the member can still act on it. */
class BrowserTableProposalOpening internal constructor(val txid: String, val settled: Boolean, val detail: BrowserTableProposalDetail?,
    val review: BrowserTableReview?, val needsWalletRefresh: Boolean)

sealed class BrowserTableLocalActionResult {
    class Snapshot(val snapshot: BrowserTableSnapshot) : BrowserTableLocalActionResult()
    class Repair(val status: BrowserTableTallyRepairStatus) : BrowserTableLocalActionResult()
    class PublicDescriptors(val descriptors: BrowserPublicDescriptors) : BrowserTableLocalActionResult()
    class PublicAgreement(val bytes: ByteArray?) : BrowserTableLocalActionResult()
    class InvitationDiagnostics(val diagnostics: BrowserTableInvitationDiagnostics) : BrowserTableLocalActionResult()
    class ScreenProjection(val screen: BrowserTableScreen) : BrowserTableLocalActionResult()

    class OpenedProposal(val opening: BrowserTableProposalOpening) : BrowserTableLocalActionResult()
    class SoftwareCustodyWords(val words: List<String>) : BrowserTableLocalActionResult()
    class ProposalQuery(val result: BrowserTableProposalQueryResult) : BrowserTableLocalActionResult()
}

private fun BrowserTableLocalAction.request(now: ULong, budget: ULong?): RoundtableEnvelopeRequestBody {
    val bounded = budget ?: 10_000u
    // The format gives a budget to the two passive reads and to no other state action.
    fun state(action: RoundtableLocalStateAction) =
        RoundtableEnvelopeRequestBody.LocalState(action, now, if (action.passive()) bounded else null)
    return when (this) {
        is BrowserTableLocalAction.ApproveFormation -> state(RoundtableLocalStateAction.ApproveFormation(candidateId))
        BrowserTableLocalAction.RejectFormation -> state(RoundtableLocalStateAction.RejectFormation)
        BrowserTableLocalAction.RetryFormation -> state(RoundtableLocalStateAction.RetryFormation)
        BrowserTableLocalAction.ResumeDelivery -> state(RoundtableLocalStateAction.ResumeDelivery)
        is BrowserTableLocalAction.Republish -> state(RoundtableLocalStateAction.Republish(txid))
        is BrowserTableLocalAction.CheckSavedSignatures -> state(RoundtableLocalStateAction.CheckSavedSignatures(txid))
        is BrowserTableLocalAction.Hide -> state(RoundtableLocalStateAction.Hide(txid))
        is BrowserTableLocalAction.Restore -> state(RoundtableLocalStateAction.Restore(txid))
        is BrowserTableLocalAction.AcknowledgeClosures -> state(RoundtableLocalStateAction.AcknowledgeClosures(highWater))
        BrowserTableLocalAction.Snapshot -> state(RoundtableLocalStateAction.Snapshot)
        BrowserTableLocalAction.RefreshExecution -> state(RoundtableLocalStateAction.RefreshExecution)
        is BrowserTableLocalAction.StopPaymentWork -> state(RoundtableLocalStateAction.StopPaymentWork(txid))
        is BrowserTableLocalAction.DiscardPreparation -> state(RoundtableLocalStateAction.DiscardPreparation(txid, incarnation))
        BrowserTableLocalAction.PublicDescriptors -> RoundtableEnvelopeRequestBody.PublicRead(RoundtablePublicRead.DESCRIPTORS, now, bounded)
        BrowserTableLocalAction.PublicAgreement -> RoundtableEnvelopeRequestBody.PublicRead(RoundtablePublicRead.AGREEMENT, now, bounded)
        BrowserTableLocalAction.InvitationDiagnostics -> RoundtableEnvelopeRequestBody.PublicRead(RoundtablePublicRead.DIAGNOSTICS, now, bounded)
        is BrowserTableLocalAction.ProjectScreen -> RoundtableEnvelopeRequestBody.Screen(selectedTxid, now)

        BrowserTableLocalAction.SoftwareCustodyWords -> RoundtableEnvelopeRequestBody.PrivateRead(now, bounded)
        is BrowserTableLocalAction.QueryProposals -> RoundtableEnvelopeRequestBody.ProposalQuery(when (val query = query) {
            is BrowserTableProposalQuery.Page -> RoundtableProposalQuery.Page(query.cursor, query.limit)
            is BrowserTableProposalQuery.Window -> RoundtableProposalQuery.Window(query.anchor, query.direction.app(), query.limit)
            is BrowserTableProposalQuery.DismissedWindow -> RoundtableProposalQuery.DismissedWindow(query.anchor, query.direction.app(), query.limit)
            is BrowserTableProposalQuery.Detail -> RoundtableProposalQuery.Detail(query.txid)
            is BrowserTableProposalQuery.Overlaps -> RoundtableProposalQuery.Overlaps(query.txid, query.cursor, query.limit)
        }, now)
    }
}

private fun localResult(body: RoundtableEnvelopeResponseBody, request: EngineRequest): BrowserTableLocalActionResult = when (body) {
    is RoundtableEnvelopeResponseBody.LocalState -> when (val result = body.result) {
        is RoundtableLocalStateResult.Snapshot -> BrowserTableLocalActionResult.Snapshot(result.snapshot)
        is RoundtableLocalStateResult.Repair -> BrowserTableLocalActionResult.Repair(result.status)
    }
    is RoundtableEnvelopeResponseBody.PublicRead -> when (val result = body.result) {
        is RoundtablePublicReadResult.Descriptors -> BrowserTableLocalActionResult.PublicDescriptors(result.descriptors)
        is RoundtablePublicReadResult.Agreement -> BrowserTableLocalActionResult.PublicAgreement(result.bytes)
        is RoundtablePublicReadResult.Diagnostics -> BrowserTableLocalActionResult.InvitationDiagnostics(result.diagnostics)
    }
    is RoundtableEnvelopeResponseBody.Screen -> when (val screen = body.screen) {
        // The binding refuses a screen read while the table is busy; the format says "deferred".
        RoundtableScreen.Deferred -> throw BrowserException.Execution(BrowserExecutionStatus.DEFERRED, "the table is busy")
        is RoundtableScreen.Pending -> BrowserTableLocalActionResult.ScreenProjection(BrowserTableScreen(screen.snapshot, null, screen.diagnostics))
        is RoundtableScreen.Ready -> BrowserTableLocalActionResult.ScreenProjection(
            BrowserTableScreen(screen.projection.snapshot, screen.projection, screen.diagnostics))
    }

    RoundtableEnvelopeResponseBody.PrivateReady -> BrowserTableLocalActionResult.SoftwareCustodyWords(request.words() ?: mismatch())
    is RoundtableEnvelopeResponseBody.ProposalQuery -> BrowserTableLocalActionResult.ProposalQuery(when (val result = body.result) {
        is RoundtableProposalQueryResult.Page -> BrowserTableProposalQueryResult.Page(result.page)
        is RoundtableProposalQueryResult.Window -> BrowserTableProposalQueryResult.Window(result.window)
        is RoundtableProposalQueryResult.Detail -> BrowserTableProposalQueryResult.Detail(result.detail)
    })
    is RoundtableEnvelopeResponseBody.Opening -> BrowserTableLocalActionResult.OpenedProposal(BrowserTableProposalOpening(
        body.facts.txid, body.facts.settled, body.facts.detail, request.reviewFor(body.facts.review), body.facts.needsWalletRefresh))
    else -> mismatch()
}

class BrowserTableLocalActionJob private constructor(request: EngineRequest) : EngineJob<BrowserTableLocalActionResult>(request, ::localResult) {
    constructor(session: BrowserTableSession, action: BrowserTableLocalAction, now: ULong) : this(session.send(action.request(now, null)))

    companion object {
        /** The same action under the caller's own time bound. */
        fun withRequest(session: BrowserTableSession, action: BrowserTableLocalAction, now: ULong, request: BrowserExecutionHandle) =
            BrowserTableLocalActionJob(session.send(action.request(now, request.remainingMillis())))

        /** Open one proposal for the member to read and, if still possible, act on. */
        @Suppress("UNUSED_PARAMETER")
        fun openProposal(session: BrowserTableSession, txid: String, now: ULong, request: BrowserExecutionHandle,
            context: BrowserTableOperationContext?) =
            BrowserTableLocalActionJob(session.send(RoundtableEnvelopeRequestBody.Opening(txid, now, request.remainingMillis() ?: 10_000u)))
    }
}

// Relay and wallet work.

sealed class BrowserTableRelayOperation {
    object Drive : BrowserTableRelayOperation()
    object ContinueSigning : BrowserTableRelayOperation()
    object ContinuePublicInbox : BrowserTableRelayOperation()
    class Deliver(val budgetMs: ULong, val electrumEndpoint: String?) : BrowserTableRelayOperation()
}

private fun relayed(body: RoundtableEnvelopeResponseBody, @Suppress("UNUSED_PARAMETER") request: EngineRequest): BrowserTableSnapshot =
    (body as? RoundtableEnvelopeResponseBody.Relay)?.snapshot ?: mismatch()

class BrowserTableRelayJob private constructor(request: EngineRequest) : EngineJob<BrowserTableSnapshot>(request, ::relayed) {
    @Suppress("UNUSED_PARAMETER")
    constructor(session: BrowserTableSession, operation: BrowserTableRelayOperation, now: ULong, context: BrowserTableOperationContext?) :
        this(session.send(RoundtableEnvelopeRequestBody.Relay(when (operation) {
            BrowserTableRelayOperation.Drive -> RoundtableRelayOperation.Drive
            BrowserTableRelayOperation.ContinueSigning -> RoundtableRelayOperation.ContinueSigning
            BrowserTableRelayOperation.ContinuePublicInbox -> RoundtableRelayOperation.ContinuePublicInbox
            is BrowserTableRelayOperation.Deliver -> RoundtableRelayOperation.Deliver(operation.budgetMs, operation.electrumEndpoint)
        }, now)))

    companion object {
        /** A last delivery while the app closes: never longer than what is left of the closing allowance. */
        @Suppress("UNUSED_PARAMETER")
        fun closingDelivery(session: BrowserTableSession, budgetMs: ULong, electrumEndpoint: String?, now: ULong,
            context: BrowserTableOperationContext?, closing: BrowserElapsedBudget) =
            BrowserTableRelayJob(session.send(RoundtableEnvelopeRequestBody.Relay(
                RoundtableRelayOperation.Deliver(minOf(budgetMs, closing.remainingMillis()), electrumEndpoint), now)))
    }
}

sealed class BrowserTableWalletOperation {
    object Poll : BrowserTableWalletOperation()
    object Refresh : BrowserTableWalletOperation()
    object Sync : BrowserTableWalletOperation()
    class Recovery(val stopGap: UInt) : BrowserTableWalletOperation()
    class Chain(val currentTimeSeconds: ULong) : BrowserTableWalletOperation()
    class ReviewChain(val currentTimeSeconds: ULong) : BrowserTableWalletOperation()
}

@Suppress("UNUSED_PARAMETER")
class BrowserTableWalletJob(session: BrowserTableSession, electrumEndpoint: String, operation: BrowserTableWalletOperation,
    context: BrowserTableOperationContext?) : EngineJob<BrowserTableSnapshot>(
    session.send(RoundtableEnvelopeRequestBody.Wallet(electrumEndpoint, when (operation) {
        BrowserTableWalletOperation.Poll -> RoundtableWalletOperation.Poll
        BrowserTableWalletOperation.Refresh -> RoundtableWalletOperation.Refresh
        BrowserTableWalletOperation.Sync -> RoundtableWalletOperation.Sync
        is BrowserTableWalletOperation.Recovery -> RoundtableWalletOperation.Recovery(operation.stopGap)
        is BrowserTableWalletOperation.Chain -> RoundtableWalletOperation.Chain(operation.currentTimeSeconds)
        is BrowserTableWalletOperation.ReviewChain -> RoundtableWalletOperation.ReviewChain(operation.currentTimeSeconds)
    }, context?.let { org.roundtable.RoundtableOperationContext(it.operationId, it.parentOperationId, it.trigger, it.rootOperationId) })),
    { body, _ -> (body as? RoundtableEnvelopeResponseBody.Wallet)?.snapshot ?: mismatch() })

// Files the table writes or checks.

sealed class BrowserTableArchiveAction {
    class WriteInvitation(val seat: UByte) : BrowserTableArchiveAction()
    object ExportRecovery : BrowserTableArchiveAction()
    object MatchRecovery : BrowserTableArchiveAction()
    object VerifyRecovery : BrowserTableArchiveAction()
    /** A Post-quantum table's watch-only export, written only after the user acknowledged its warning. */
    class ExportWatchOnly(val acknowledgedWarning: Boolean) : BrowserTableArchiveAction()
}

sealed class BrowserTableArchiveResult {
    class Matched(val sha256: String) : BrowserTableArchiveResult()
    object Saved : BrowserTableArchiveResult()
    class Verified(val snapshot: BrowserTableSnapshot) : BrowserTableArchiveResult()
}

/** Write or check one file. `file` is its handle; the engine gives the request ten seconds, as the native hosts do. */
@Suppress("UNUSED_PARAMETER")
class BrowserTableArchiveJob(session: BrowserTableSession, action: BrowserTableArchiveAction, file: Int, now: ULong,
    request: BrowserExecutionHandle) : EngineJob<BrowserTableArchiveResult>(
    session.sendArchive(file, if (action == BrowserTableArchiveAction.VerifyRecovery || action == BrowserTableArchiveAction.MatchRecovery) RoundtableArchiveAccess.READ else RoundtableArchiveAccess.WRITE) { label ->
        RoundtableEnvelopeRequestBody.Archive(label, when (action) {
            is BrowserTableArchiveAction.WriteInvitation -> RoundtableArchiveAction.WriteInvitation(action.seat)
            BrowserTableArchiveAction.ExportRecovery -> RoundtableArchiveAction.ExportRecovery
            BrowserTableArchiveAction.MatchRecovery -> RoundtableArchiveAction.MatchRecovery
            BrowserTableArchiveAction.VerifyRecovery -> RoundtableArchiveAction.VerifyRecovery
            is BrowserTableArchiveAction.ExportWatchOnly -> RoundtableArchiveAction.ExportWatchOnly(action.acknowledgedWarning)
        }, now)
    },
    { body, _ -> when (val result = (body as? RoundtableEnvelopeResponseBody.Archive)?.result ?: mismatch()) {
        RoundtableArchiveResult.Saved -> BrowserTableArchiveResult.Saved
        is RoundtableArchiveResult.Matched -> BrowserTableArchiveResult.Matched(result.sha256)
        is RoundtableArchiveResult.Verified -> BrowserTableArchiveResult.Verified(result.snapshot)
    } })

// Saved commands and what is known of them.

/** Run one saved command. `review` is the live review an approval, decline or resume acts on. */
@Suppress("UNUSED_PARAMETER")
class BrowserTableCommandJob(session: BrowserTableSession, operationId: String, command: BrowserTableCommand, review: BrowserTableReview?,
    now: ULong) : EngineJob<BrowserTableCommandOutcome>(
    session.send(RoundtableEnvelopeRequestBody.Execute(operationId, command, review?.let(session::reference)), review),
    { body, _ -> (body as? RoundtableEnvelopeResponseBody.Command)?.outcome ?: mismatch() })

enum class BrowserTableQuery { PREPARATION_REVIEW, COMMAND_OUTCOME, COMMAND_FAILURE }

sealed class BrowserTableQueryResult {
    class PreparationReview(val operationId: String, val review: BrowserTableReview?) : BrowserTableQueryResult()
    class CommandOutcome(val operationId: String, val outcome: BrowserTableCommandOutcome) : BrowserTableQueryResult()
    class CommandFailure(val operationId: String, val failure: BrowserTableCommandFailure?) : BrowserTableQueryResult()
}

class BrowserTableQueryJob(session: BrowserTableSession, operationId: String, query: BrowserTableQuery) : EngineJob<BrowserTableQueryResult>(
    session.send(when (query) {
        BrowserTableQuery.PREPARATION_REVIEW -> RoundtableEnvelopeRequestBody.Preparation(operationId)
        BrowserTableQuery.COMMAND_OUTCOME -> RoundtableEnvelopeRequestBody.Outcome(operationId)
        BrowserTableQuery.COMMAND_FAILURE -> RoundtableEnvelopeRequestBody.Failure(operationId)
    }),
    { body, request -> when (body) {
        is RoundtableEnvelopeResponseBody.Prepared -> BrowserTableQueryResult.PreparationReview(body.operationId, request.reviewFor(body.review))
        is RoundtableEnvelopeResponseBody.Command -> BrowserTableQueryResult.CommandOutcome(body.outcome.operationId, body.outcome)
        is RoundtableEnvelopeResponseBody.Failure -> BrowserTableQueryResult.CommandFailure(body.operationId, body.failure)
        else -> mismatch()
    } })
