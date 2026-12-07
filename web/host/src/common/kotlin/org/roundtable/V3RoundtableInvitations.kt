/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** The review capability is immutable and independent of any member/session owner. */
internal interface V3InvitationReview : AutoCloseable {
    fun activateExecution(generation: Long) = Unit
    fun revokeExecution() = Unit
    val attachmentDigest: String
    fun snapshot(): V3InvitationState
    /** Local intent only: no network, consent, or owner adoption. */
    fun startCheck(episodeId: ULong, requestedAtSeconds: ULong, remainingMillis: ULong): V3InvitationState =
        snapshot().let { it.copy(facts = it.facts.copy(check = RoundtableInvitationCheck(
            episodeId, requestedAtSeconds.toLong(), remainingMillis.toLong()))) }
    suspend fun observe(now: ULong): V3InvitationState
    fun pauseObservation() = Unit
}

internal typealias V3InvitationState = RoundtableInvitationState
internal typealias V3PendingAcceptance = RoundtablePendingAcceptance
internal typealias V3RetirementReceipt = RoundtableRetirementReceipt
internal typealias V3InvitationNotices = RoundtableInvitationNotices
internal typealias V3InvitationDiagnostics = RoundtableInvitationDiagnostics

internal interface V3InvitationDecisions : AutoCloseable {
    fun activateExecution(generation: Long) = Unit
    fun revokeExecution() = Unit
    suspend fun reconcile(review: V3InvitationReview, now: ULong): V3InvitationState
    suspend fun accept(review: V3InvitationReview, now: ULong): V3InvitationState
    suspend fun acceptNamed(review: V3InvitationReview, initialMemberName: String?, now: ULong): V3InvitationState {
        check(initialMemberName == null)
        return accept(review, now)
    }

    suspend fun reject(review: V3InvitationReview, now: ULong): V3InvitationState
    suspend fun persistObservation(review: V3InvitationReview, now: ULong): V3InvitationState
    suspend fun pendingAcceptance(): V3PendingAcceptance?
    suspend fun completeAcceptance(decisionId: String, now: ULong): V3RoundtableSession
    suspend fun completeAcceptance(target: V3RoundtableSessionTarget, decisionId: String, now: ULong): V3RoundtableSession {
        throw UnsupportedOperationException("An explicit acceptance destination is required")
    }
    suspend fun notifications(): V3InvitationNotices
    suspend fun driveNotifications(now: ULong): V3InvitationNotices
    suspend fun retryNotifications(contextFingerprint: String, now: ULong): V3InvitationNotices { throw UnsupportedOperationException() }
    suspend fun resumeNotifications(now: ULong): V3InvitationNotices = notifications()
    suspend fun registerSession(session: V3RoundtableSession, now: ULong) = Unit
    suspend fun reconcileSession(session: V3RoundtableSession, now: ULong) = Unit
    suspend fun pauseNotifications() = Unit
    suspend fun retire(session: V3RoundtableSession, now: ULong): V3RetirementReceipt
}
