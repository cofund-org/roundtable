/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import org.roundtable.engine.*
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

internal class NativeInvitationReview(
    val native: BrowserTableInvitationReview,
    override val attachmentDigest: String,
) : V3InvitationReview {
    @Volatile internal var closed = false
        private set
    private val execution = InvitationExecution(native::setExecution, native::revokeExecution)
    override fun activateExecution(generation: Long) = execution.adopt(generation)
    override fun revokeExecution() = execution.revoke()
    private fun resources() = InvitationResources(listOf(this)) { !closed }
    override fun snapshot() = execution.localInvitation(
        RoundtableInvitationAction.ReviewSnapshot, resources(), 0u, 0u,
    ) { native.snapshot() }.toApp()
    override fun startCheck(episodeId: ULong, requestedAtSeconds: ULong, remainingMillis: ULong) =
        execution.localInvitation(
            RoundtableInvitationAction.StartCheck(episodeId, requestedAtSeconds, remainingMillis),
            resources(), requestedAtSeconds, remainingMillis,
        ) { native.startCheck(episodeId, requestedAtSeconds, remainingMillis) }.toApp()
    override suspend fun observe(now: ULong) = execution.runInvitation(
        RoundtableInvitationAction.Observe, resources(), now,
        facts = { value: BrowserTableInvitationSnapshot -> RoundtableInvitationResult.Snapshot(value.toInvitationValue()) },
    ) { request, call ->
        call.construct { BrowserTableInvitationObservationJob(native, now, request) }.retained()
    }.toApp()
    override fun pauseObservation() { revokeExecution(); native.pauseObservation() }
    override fun close() { closed = true; execution.close(); try { native.closeReview() } finally { native.close() } }
}

internal typealias InvitationDecisionStart = (() -> BrowserTableInvitationDecisionJob) -> BrowserTableInvitationDecisionJob
internal typealias InvitationInstallationStart = (() -> BrowserTableInvitationInstallationJob) -> BrowserTableInvitationInstallationJob

internal class NativeInvitationDecisions(
    private val native: BrowserTableInvitationDecisions,
    beforeDelivery: () -> Unit = {},
    private val notificationClockSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
    private val complete: suspend (BrowserTableInvitationDecisions, String, ULong, BrowserExecutionHandle, InvitationInstallationStart) -> BrowserTableInvitationInstallationJob,
) : V3InvitationDecisions {
    private val execution = InvitationExecution(native::setExecution, native::revokeExecution, beforeDelivery)
    override fun activateExecution(generation: Long) = execution.adopt(generation)
    override fun revokeExecution() = execution.revoke()
    private fun resources(review: V3InvitationReview, vararg other: Any): InvitationResources {
        val original = review as NativeInvitationReview
        return InvitationResources(listOf(original) + other) { !original.closed }
    }
    override suspend fun reconcile(review: V3InvitationReview, now: ULong) =
        decision(RoundtableInvitationAction.Reconcile, resources(review), now) { request, call ->
            call.construct { BrowserTableInvitationDecisionJob.reconcile(native, review.native(), now, request) }
        }
    override suspend fun accept(review: V3InvitationReview, now: ULong) = acceptNamed(review, null, now)
    override suspend fun acceptNamed(review: V3InvitationReview, initialMemberName: String?, now: ULong) =
        decision(RoundtableInvitationAction.Accept(initialMemberName), resources(review), now) { request, call ->
            call.construct { BrowserTableInvitationDecisionJob.acceptNamed(native, review.native(), initialMemberName, now, request) }
        }

    override suspend fun reject(review: V3InvitationReview, now: ULong) =
        decision(RoundtableInvitationAction.Reject, resources(review), now) { request, call ->
            call.construct { BrowserTableInvitationDecisionJob.reject(native, review.native(), now, request) }
        }
    override suspend fun persistObservation(review: V3InvitationReview, now: ULong) =
        decision(RoundtableInvitationAction.PersistObservation, resources(review), now) { request, call ->
            call.construct { BrowserTableInvitationDecisionJob.persistObservation(native, review.native(), now, request) }
        }
    override suspend fun pendingAcceptance(): V3PendingAcceptance? {
        val result = installation(RoundtableInvitationAction.PendingAcceptance, null, 0u) { request, call ->
            call.construct { BrowserTableInvitationInstallationJob.pending(native, request) }
        }
        return (result as BrowserTableInvitationInstallationResult.Pending).pending?.let { details ->
            val it = details.pending
            V3PendingAcceptance(it.decisionId, it.tableFingerprint, it.network.name.lowercase(), it.seatNumber.toInt(),
                it.tableName, it.threshold.toInt(), it.participantCount.toInt(), it.initialMemberName,
                walletType = it.walletKind.toApp())
        }
    }
    override suspend fun completeAcceptance(decisionId: String, now: ULong): V3RoundtableSession {
        val result = installation(RoundtableInvitationAction.CompleteAcceptance(decisionId), InvitationResources(listOf(complete)), now) { request, call ->
            complete(native, decisionId, now, request) { start -> call.construct(start) }
        }
        return installed(result)
    }
    override suspend fun completeAcceptance(target: V3RoundtableSessionTarget, decisionId: String, now: ULong): V3RoundtableSession {
        val result = installation(RoundtableInvitationAction.CompleteAcceptance(decisionId), InvitationResources(listOf(target)), now) { request, call ->
            checkNotNull(prepareRoundtableNativeResource { capture ->
                target.prepare()
                target.custody.withSecretFileDescriptor {
                    capture(call.construct { BrowserTableInvitationInstallationJob(native, decisionId, target.nativeHome.absolutePath, it, now, request) })
                }
            })
        }
        val session = (result as BrowserTableInvitationInstallationResult.Installed).session
        return try { NativeSession(NativeRoundtableDeveloperLog(target.registryHome).attachRetained(session)) }
        catch (failure: Throwable) { session.close(); throw failure }
    }
    private fun installed(result: BrowserTableInvitationInstallationResult): V3RoundtableSession {
        val session = (result as BrowserTableInvitationInstallationResult.Installed).session
        return try { NativeSession(session) } catch (failure: Throwable) { session.close(); throw failure }
    }
    private suspend fun installation(action: RoundtableInvitationAction, resources: InvitationResources?, now: ULong,
        create: suspend (BrowserExecutionHandle, InvitationCall) -> BrowserTableInvitationInstallationJob) =
        execution.runInvitation(action, resources, now, facts = { result: BrowserTableInvitationInstallationResult ->
            when (result) {
                is BrowserTableInvitationInstallationResult.Pending -> RoundtableInvitationResult.Pending(result.pending?.toInvitationValue())
                is BrowserTableInvitationInstallationResult.Installed -> RoundtableInvitationResult.Installed(
                    (action as RoundtableInvitationAction.CompleteAcceptance).decisionId)
            }
        }, discard = { result -> (result as? BrowserTableInvitationInstallationResult.Installed)?.session?.close() }) { request, call ->
            create(request, call).retained()
        }
    override suspend fun notifications(): V3InvitationNotices {
        val now = now()
        return notification(RoundtableInvitationAction.Notifications, now) { request, call ->
            call.construct { BrowserTableInvitationNotificationsJob.snapshot(native, now, request) }.retained()
        }
    }
    override suspend fun driveNotifications(now: ULong) = notification(RoundtableInvitationAction.DriveNotifications, now) { request, call ->
        call.construct { BrowserTableInvitationRelayJob(native, now, request) }.retained()
    }
    override suspend fun retryNotifications(contextFingerprint: String, now: ULong) =
        notification(RoundtableInvitationAction.RetryNotifications(contextFingerprint), now) { request, call ->
            call.construct { BrowserTableInvitationNotificationsJob.retry(native, contextFingerprint, now, request) }.retained()
        }
    override suspend fun resumeNotifications(now: ULong) = notification(RoundtableInvitationAction.ResumeNotifications, now) { request, call ->
        call.construct { BrowserTableInvitationNotificationsJob.resume(native, now, request) }.retained()
    }
    override suspend fun registerSession(session: V3RoundtableSession, now: ULong) {
        ownership(RoundtableInvitationAction.RegisterSession, InvitationResources(listOf(session)), now) { request, call ->
            call.construct { BrowserTableInvitationOwnershipJob.register(native, (session as NativeSession).native, now, request) }.retained()
        }.requireComplete()
    }
    override suspend fun reconcileSession(session: V3RoundtableSession, now: ULong) {
        ownership(RoundtableInvitationAction.ReconcileSession, InvitationResources(listOf(session)), now) { request, call ->
            call.construct { BrowserTableInvitationOwnershipJob.reconcile(native, (session as NativeSession).native, now, request) }.retained()
        }.requireComplete()
    }
    override suspend fun pauseNotifications() {
        revokeExecution()
        ownership(RoundtableInvitationAction.PauseNotifications, null, 0u) { request, call ->
            call.construct { BrowserTableInvitationOwnershipJob.pause(native, request) }.retained()
        }.requireComplete()
    }
    override suspend fun retire(session: V3RoundtableSession, now: ULong): V3RetirementReceipt {
        val result = ownership(RoundtableInvitationAction.Retire, InvitationResources(listOf(session)), now) { request, call ->
            call.construct { BrowserTableInvitationOwnershipJob.retire(native, (session as NativeSession).native, now, request) }.retained()
        }
        return (result as BrowserTableInvitationOwnershipResult.Retired).receipt.toInvitationValue()
    }
    override fun close() { execution.close(); native.close() }
    private suspend fun decision(action: RoundtableInvitationAction, resources: InvitationResources, now: ULong,
        create: suspend (BrowserExecutionHandle, InvitationCall) -> BrowserTableInvitationDecisionJob): V3InvitationState =
        execution.runInvitation(action, resources, now, facts = { result: BrowserTableInvitationSnapshot ->
            RoundtableInvitationResult.Snapshot(result.toInvitationValue())
        }) { request, call -> create(request, call).retained() }.toApp()
    private suspend fun notification(action: RoundtableInvitationAction, now: ULong,
        create: suspend (BrowserExecutionHandle, InvitationCall) -> RoundtableRetainedJob<BrowserTableNotificationSnapshot>): V3InvitationNotices =
        execution.runInvitation(action, null, now, facts = { result: BrowserTableNotificationSnapshot ->
            RoundtableInvitationResult.Notifications(result.toInvitationValue())
        }, create = create).toApp()
    private suspend fun ownership(action: RoundtableInvitationAction, resources: InvitationResources?, now: ULong,
        create: suspend (BrowserExecutionHandle, InvitationCall) -> RoundtableRetainedJob<BrowserTableInvitationOwnershipResult>) =
        execution.runInvitation(action, resources, now, facts = { result: BrowserTableInvitationOwnershipResult ->
            when (result) {
                BrowserTableInvitationOwnershipResult.Complete -> RoundtableInvitationResult.Complete
                is BrowserTableInvitationOwnershipResult.Retired -> RoundtableInvitationResult.Retired(result.receipt.toInvitationValue())
            }
        }, create = create)
    private fun BrowserTableInvitationOwnershipResult.requireComplete() {
        check(this is BrowserTableInvitationOwnershipResult.Complete)
    }
    // The host's signed clock sample must not wrap into a future unsigned
    // timestamp: even a passive notification refresh can persist expiry.
    private fun now() = notificationClockSeconds().also { check(it > 0) }.toULong()
    private fun V3InvitationReview.native() = (this as NativeInvitationReview).native
}

internal fun BrowserTableInvitationDecision.toApp() = when (this) {
    BrowserTableInvitationDecision.UNDECIDED -> RoundtableInvitationLocalDecision.UNDECIDED
    BrowserTableInvitationDecision.REJECTED -> RoundtableInvitationLocalDecision.REJECTED
    BrowserTableInvitationDecision.ACCEPTED_PENDING, BrowserTableInvitationDecision.ACCEPTED_INSTALLED -> RoundtableInvitationLocalDecision.ACCEPTED
}

private fun BrowserTableInvitationSnapshot.toApp() = V3InvitationState(
    RoundtableInvitationFacts(reviewId, tableFingerprint, network.name.lowercase(), seatNumber.toInt(),
        threshold.toInt(), participantCount.toInt(), formationRelayUrls.toList(), walletRelayUrls.toList(),
        founderPublic, localDecision.toApp(), status.toApp(),
        tableName, founderName, initialMemberName, attachmentDigest, walletType = walletKind.toApp(), check = RoundtableInvitationCheck(
            check.episodeId, check.requestedAtSeconds?.toLong(), check.remainingMillis.toLong(),
            check.lastCompletedAtSeconds?.toLong(), check.reason.toApp())),
    canceledSeat?.toInt(), durable, cancellationId, delivery?.toSessionValue()?.toApp(),
)

internal fun BrowserTableNotificationSnapshot.toApp(): V3InvitationNotices {
    val diagnostics = records.map { V3InvitationDiagnostics(it.tableFingerprint, it.localDecision.toApp(),
        true, it.canceledSeat.toInt(), false, false, it.relayCount.toInt(), it.acknowledgedRelayCount.toInt(),
        it.pending, it.retryAt?.toLong(), it.cancellationId, it.delivery?.toSessionValue()?.toApp(),
        RoundtableExecution(it.relayActive, it.serviceEligible, it.serviceDeadlineUnix?.toLong(), it.nextWakeUnix?.toLong(), it.retryAvailable),
        it.tableName, it.threshold.toInt(), it.participantCount.toInt(), it.initialMemberName) }
    val execution = diagnostics.fold(retainedRecoveryExecution?.toSessionValue()?.toApp() ?: RoundtableExecution()) { combined, record ->
        combined.combined(record.execution)
    }
    return V3InvitationNotices(RoundtableInvitationNotification(pendingCount.toInt(),
        records.sumOf { it.relayCount.toInt() }, records.sumOf { it.acknowledgedRelayCount.toInt() },
        retryAt?.toLong(), runnable = runnable, execution = execution), diagnostics)
}

/** Exhaustive mappings deliberately make new native states a host compilation obligation. */
internal fun BrowserTableInvitationStatus.toApp(): RoundtableInvitationReviewStatus = when (this) {
    BrowserTableInvitationStatus.NOT_STARTED -> RoundtableInvitationReviewStatus.NOT_STARTED
    BrowserTableInvitationStatus.CHECKING -> RoundtableInvitationReviewStatus.CHECKING
    BrowserTableInvitationStatus.NO_REJECTION_OBSERVED -> RoundtableInvitationReviewStatus.NO_REJECTION_OBSERVED
    BrowserTableInvitationStatus.INCOMPLETE -> RoundtableInvitationReviewStatus.INCOMPLETE
    BrowserTableInvitationStatus.UNAVAILABLE -> RoundtableInvitationReviewStatus.UNAVAILABLE
    BrowserTableInvitationStatus.PAUSED -> RoundtableInvitationReviewStatus.PAUSED
    BrowserTableInvitationStatus.FAILED -> RoundtableInvitationReviewStatus.FAILED
    BrowserTableInvitationStatus.CANCELED -> RoundtableInvitationReviewStatus.CANCELED
    BrowserTableInvitationStatus.CLOSED -> RoundtableInvitationReviewStatus.CLOSED
}
internal fun BrowserTableInvitationCheckReason.toApp(): RoundtableInvitationCheckReason = when (this) {
    BrowserTableInvitationCheckReason.NONE -> RoundtableInvitationCheckReason.NONE
    BrowserTableInvitationCheckReason.DEADLINE -> RoundtableInvitationCheckReason.DEADLINE
    BrowserTableInvitationCheckReason.HISTORY_PENDING -> RoundtableInvitationCheckReason.HISTORY_PENDING
    BrowserTableInvitationCheckReason.NETWORK_UNAVAILABLE -> RoundtableInvitationCheckReason.NETWORK_UNAVAILABLE
    BrowserTableInvitationCheckReason.EXECUTION_PAUSED -> RoundtableInvitationCheckReason.EXECUTION_PAUSED
    BrowserTableInvitationCheckReason.LOCAL_LIMITED -> RoundtableInvitationCheckReason.LOCAL_LIMITED
    BrowserTableInvitationCheckReason.OBSERVATION_FAILED -> RoundtableInvitationCheckReason.OBSERVATION_FAILED
    BrowserTableInvitationCheckReason.REOPEN_REQUIRED -> RoundtableInvitationCheckReason.REOPEN_REQUIRED
}
