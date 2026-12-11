/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.engine

import org.roundtable.RoundtableEnvelopeRequestBody
import org.roundtable.RoundtableEnvelopeResponseBody
import org.roundtable.RoundtableFactorySetupAction
import org.roundtable.RoundtableFactorySetupResult
import org.roundtable.RoundtableInvitationAction
import org.roundtable.RoundtableInvitationNetwork
import org.roundtable.RoundtableInvitationResult
import org.roundtable.needsResources

// The browser's versions of the binding's invitation objects and jobs: an opened invitation (a
// review), the journal of invitation decisions, and the work done on them. As with the session
// (EngineSession.kt, EngineJobs.kt), each has the generated class's name and calls, holds the
// engine's number for the live object, and asks the engine in this worker through the
// application envelope. The engine answers in the app's own invitation values, so the binding's
// value names are aliases of those.

typealias BrowserTableInvitationSnapshot = org.roundtable.RoundtableInvitationSnapshotValue
typealias BrowserTablePendingAcceptance = org.roundtable.RoundtablePendingAcceptanceValue
typealias BrowserTablePendingAcceptanceDetails = org.roundtable.RoundtablePendingAcceptanceDetails
typealias BrowserTableNotificationRecord = org.roundtable.RoundtableNotificationRecordValue
typealias BrowserTableNotificationSnapshot = org.roundtable.RoundtableNotificationSnapshotValue
typealias BrowserTableRetirementReceipt = org.roundtable.RoundtableRetirementReceipt
typealias BrowserTableInvitationCheckMetadata = org.roundtable.RoundtableInvitationCheckMetadata
typealias BrowserTableInvitationDecision = org.roundtable.RoundtableInvitationDecisionValue
typealias BrowserTableInvitationStatus = org.roundtable.RoundtableInvitationReviewStatus
typealias BrowserTableInvitationCheckReason = org.roundtable.RoundtableInvitationCheckReason

private fun mismatch(): Nothing = throw BrowserException.Internal("the engine's reply is of another kind")
private fun unsupported(what: String): Nothing = throw BrowserException.UnsupportedProfile("browser", what)

private fun BrowserNetwork.reference() = when (this) {
    BrowserNetwork.REGTEST -> RoundtableInvitationNetwork.REGTEST
    BrowserNetwork.SIGNET -> RoundtableInvitationNetwork.SIGNET
    BrowserNetwork.MUTINYNET -> RoundtableInvitationNetwork.MUTINYNET
    BrowserNetwork.SHRINCSNET -> RoundtableInvitationNetwork.SHRINCSNET
}

private fun invitationResult(body: RoundtableEnvelopeResponseBody): RoundtableInvitationResult =
    (body as? RoundtableEnvelopeResponseBody.Invitation)?.result ?: mismatch()
private fun snapshotOf(body: RoundtableEnvelopeResponseBody): BrowserTableInvitationSnapshot =
    (invitationResult(body) as? RoundtableInvitationResult.Snapshot)?.snapshot ?: mismatch()
private fun noticesOf(body: RoundtableEnvelopeResponseBody): BrowserTableNotificationSnapshot =
    (invitationResult(body) as? RoundtableInvitationResult.Notifications)?.snapshot ?: mismatch()

/** An opened invitation: its facts, and the member's check of it before deciding. */
class BrowserTableInvitationReview internal constructor(internal val id: Int) : AutoCloseable {
    internal val channel = EngineChannel()
    private var closed = false

    /** The review's own reads, which the engine answers at once. */
    private fun read(action: RoundtableInvitationAction, now: ULong, budget: ULong): BrowserTableInvitationSnapshot {
        val request = channel.sendWithResources(true, { RoundtableEnvelopeRequestBody.Invitation(action, it, now, budget) }) {
            engineInvitationNow(it, id)
        }
        try { return snapshotOf(request.poll() ?: throw BrowserException.Internal("an immediate read did not answer")) }
        finally { request.close() }
    }
    fun snapshot(): BrowserTableInvitationSnapshot = read(RoundtableInvitationAction.ReviewSnapshot, 0u, 0u)
    fun startCheck(episodeId: ULong, requestedAtSeconds: ULong, remainingMillis: ULong): BrowserTableInvitationSnapshot =
        read(RoundtableInvitationAction.StartCheck(episodeId, requestedAtSeconds, remainingMillis), requestedAtSeconds, remainingMillis)

    @Suppress("UNUSED_PARAMETER") fun setExecution(execution: BrowserExecutionHandle) = engineInvitationSetExecution(id)
    fun revokeExecution() { if (!closed) engineInvitationRevokeExecution(id) }
    fun pauseObservation() = engineInvitationPause(id)
    fun closeReview() = engineInvitationCloseReview(id)
    override fun close() {
        if (closed) return
        closed = true
        try { channel.retire() } finally { engineCloseInvitation(id) }
    }
}

/** The journal of this installation's invitation decisions. */
class BrowserTableInvitationDecisions internal constructor(internal val id: Int) : AutoCloseable {
    internal val channel = EngineChannel()
    private var closed = false
    @Suppress("UNUSED_PARAMETER") fun setExecution(execution: BrowserExecutionHandle) = engineDecisionsSetExecution(id)
    fun revokeExecution() { if (!closed) engineDecisionsRevokeExecution(id) }
    override fun close() {
        if (closed) return
        closed = true
        try { channel.retire() } finally { engineCloseDecisions(id) }
    }
}

/** One invitation request on whatever it acts on. */
private fun invitationRequest(channel: EngineChannel, action: RoundtableInvitationAction, now: ULong, request: BrowserExecutionHandle,
    review: BrowserTableInvitationReview? = null, decisions: BrowserTableInvitationDecisions? = null,
    session: BrowserTableSession? = null, home: String? = null, custody: Int = 0): EngineRequest =
    channel.sendWithResources(action.needsResources(),
        { RoundtableEnvelopeRequestBody.Invitation(action, it, now, request.remainingMillis() ?: 10_000u) }) {
        engineStartInvitation(it, review?.id ?: 0, decisions?.id ?: 0, session?.id ?: 0, home, custody)
    }

/** Open an invitation file. `source` is its handle; `destination` an empty one for the engine's private copy. */
class BrowserTableInvitationOpenJob(source: Int, destination: Int, network: BrowserNetwork, execution: BrowserExecutionHandle) :
    EngineJob<BrowserTableInvitationReview>(
        EngineLifecycle.openInvitation({ resources -> RoundtableEnvelopeRequestBody.FactorySetup(
            RoundtableFactorySetupAction.OpenInvitation(network.reference(), execution.remainingMillis() ?: 5_000u), resources) },
            source, destination),
        { body, request ->
            val review = request.invitation()
            val opened = (body as? RoundtableEnvelopeResponseBody.FactorySetup)?.result === RoundtableFactorySetupResult.InvitationOpened
            if (!opened || review == null) { review?.close(); mismatch() }
            review
        })

/** Open the decision journal in `home`, creating it if it is not there. `custody` is the handle of its custody. */
class BrowserTableInvitationDecisionsOpenJob(homeDirectory: String, custody: Int, network: BrowserNetwork,
    execution: BrowserExecutionHandle) : EngineJob<BrowserTableInvitationDecisions>(
        EngineLifecycle.openDecisions({ resources -> RoundtableEnvelopeRequestBody.FactorySetup(
            RoundtableFactorySetupAction.OpenDecisions(network.reference(), true, execution.remainingMillis() ?: 10_000u), resources) },
            homeDirectory, custody),
        { body, request ->
            val journal = request.decisions()
            val opened = ((body as? RoundtableEnvelopeResponseBody.FactorySetup)?.result as? RoundtableFactorySetupResult.DecisionsOpened)?.present == true
            if (!opened || journal == null) { journal?.close(); mismatch() }
            journal
        })

/** One turn of watching the invitation's relays for a refusal or cancellation. */
class BrowserTableInvitationObservationJob(review: BrowserTableInvitationReview, now: ULong, request: BrowserExecutionHandle) :
    EngineJob<BrowserTableInvitationSnapshot>(
        invitationRequest(review.channel, RoundtableInvitationAction.Observe, now, request, review = review),
        { body, _ -> snapshotOf(body) })

/** A decision about an invitation, saved in the journal. */
class BrowserTableInvitationDecisionJob private constructor(request: EngineRequest) :
    EngineJob<BrowserTableInvitationSnapshot>(request, { body, _ -> snapshotOf(body) }) {
    companion object {
        private fun decide(action: RoundtableInvitationAction, decisions: BrowserTableInvitationDecisions,
            review: BrowserTableInvitationReview, now: ULong, request: BrowserExecutionHandle) =
            BrowserTableInvitationDecisionJob(invitationRequest(decisions.channel, action, now, request, review = review, decisions = decisions))
        fun reconcile(decisions: BrowserTableInvitationDecisions, review: BrowserTableInvitationReview, now: ULong,
            request: BrowserExecutionHandle) = decide(RoundtableInvitationAction.Reconcile, decisions, review, now, request)
        fun acceptNamed(decisions: BrowserTableInvitationDecisions, review: BrowserTableInvitationReview, name: String?, now: ULong,
            request: BrowserExecutionHandle) = decide(RoundtableInvitationAction.Accept(name), decisions, review, now, request)
        fun reject(decisions: BrowserTableInvitationDecisions, review: BrowserTableInvitationReview, now: ULong,
            request: BrowserExecutionHandle) = decide(RoundtableInvitationAction.Reject, decisions, review, now, request)
        fun persistObservation(decisions: BrowserTableInvitationDecisions, review: BrowserTableInvitationReview, now: ULong,
            request: BrowserExecutionHandle) = decide(RoundtableInvitationAction.PersistObservation, decisions, review, now, request)
    }
}

sealed class BrowserTableInvitationInstallationResult {
    class Pending(val pending: BrowserTablePendingAcceptanceDetails?) : BrowserTableInvitationInstallationResult()
    class Installed(val session: BrowserTableSession) : BrowserTableInvitationInstallationResult()
}

/** The accepted invitation waiting to be installed, or installing it as a table in `home`. */
class BrowserTableInvitationInstallationJob private constructor(request: EngineRequest) :
    EngineJob<BrowserTableInvitationInstallationResult>(request, { body, sent ->
        when (val result = invitationResult(body)) {
            is RoundtableInvitationResult.Pending -> BrowserTableInvitationInstallationResult.Pending(result.pending)
            is RoundtableInvitationResult.Installed -> BrowserTableInvitationInstallationResult.Installed(sent.session() ?: mismatch())
            else -> mismatch()
        }
    }) {
    constructor(decisions: BrowserTableInvitationDecisions, decisionId: String, runtimeHome: String, custody: Int, now: ULong,
        request: BrowserExecutionHandle) : this(invitationRequest(decisions.channel,
            RoundtableInvitationAction.CompleteAcceptance(decisionId), now, request, decisions = decisions, home = runtimeHome, custody = custody))

    companion object {
        fun pending(decisions: BrowserTableInvitationDecisions, request: BrowserExecutionHandle) =
            BrowserTableInvitationInstallationJob(invitationRequest(decisions.channel, RoundtableInvitationAction.PendingAcceptance, 0u,
                request, decisions = decisions))
    }
}

/** The cancellation notices this installation still owes its tables' relays. */
class BrowserTableInvitationNotificationsJob private constructor(request: EngineRequest) :
    EngineJob<BrowserTableNotificationSnapshot>(request, { body, _ -> noticesOf(body) }) {
    companion object {
        private fun notices(action: RoundtableInvitationAction, decisions: BrowserTableInvitationDecisions, now: ULong,
            request: BrowserExecutionHandle) =
            BrowserTableInvitationNotificationsJob(invitationRequest(decisions.channel, action, now, request, decisions = decisions))
        fun snapshot(decisions: BrowserTableInvitationDecisions, now: ULong, request: BrowserExecutionHandle) =
            notices(RoundtableInvitationAction.Notifications, decisions, now, request)
        fun retry(decisions: BrowserTableInvitationDecisions, contextFingerprint: String, now: ULong, request: BrowserExecutionHandle) =
            notices(RoundtableInvitationAction.RetryNotifications(contextFingerprint), decisions, now, request)
        fun resume(decisions: BrowserTableInvitationDecisions, now: ULong, request: BrowserExecutionHandle) =
            notices(RoundtableInvitationAction.ResumeNotifications, decisions, now, request)
    }
}

/** One relay turn delivering owed notices. */
class BrowserTableInvitationRelayJob(decisions: BrowserTableInvitationDecisions, now: ULong, request: BrowserExecutionHandle) :
    EngineJob<BrowserTableNotificationSnapshot>(
        invitationRequest(decisions.channel, RoundtableInvitationAction.DriveNotifications, now, request, decisions = decisions),
        { body, _ -> noticesOf(body) })

sealed class BrowserTableInvitationOwnershipResult {
    object Complete : BrowserTableInvitationOwnershipResult()
    class Retired(val receipt: BrowserTableRetirementReceipt) : BrowserTableInvitationOwnershipResult()
}

/** Tying a table's session to the journal, and ending that tie. */
class BrowserTableInvitationOwnershipJob private constructor(request: EngineRequest) :
    EngineJob<BrowserTableInvitationOwnershipResult>(request, { body, _ ->
        when (val result = invitationResult(body)) {
            RoundtableInvitationResult.Complete -> BrowserTableInvitationOwnershipResult.Complete
            is RoundtableInvitationResult.Retired -> BrowserTableInvitationOwnershipResult.Retired(result.receipt)
            else -> mismatch()
        }
    }) {
    companion object {
        private fun own(action: RoundtableInvitationAction, decisions: BrowserTableInvitationDecisions, session: BrowserTableSession?,
            now: ULong, request: BrowserExecutionHandle) = BrowserTableInvitationOwnershipJob(
                invitationRequest(decisions.channel, action, now, request, decisions = decisions, session = session))
        fun register(decisions: BrowserTableInvitationDecisions, session: BrowserTableSession, now: ULong, request: BrowserExecutionHandle) =
            own(RoundtableInvitationAction.RegisterSession, decisions, session, now, request)
        fun reconcile(decisions: BrowserTableInvitationDecisions, session: BrowserTableSession, now: ULong, request: BrowserExecutionHandle) =
            own(RoundtableInvitationAction.ReconcileSession, decisions, session, now, request)
        fun retire(decisions: BrowserTableInvitationDecisions, session: BrowserTableSession, now: ULong, request: BrowserExecutionHandle) =
            own(RoundtableInvitationAction.Retire, decisions, session, now, request)
        fun pause(decisions: BrowserTableInvitationDecisions, request: BrowserExecutionHandle) =
            own(RoundtableInvitationAction.PauseNotifications, decisions, null, 0u, request)
    }
}
