/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Metadata for original host-owned work. A resource label grants no capability. */
sealed interface RoundtableInvitationAction {
    data object ReviewSnapshot : RoundtableInvitationAction
    data class StartCheck(val episodeId: ULong, val requestedAtSeconds: ULong, val remainingMillis: ULong) : RoundtableInvitationAction
    data object Observe : RoundtableInvitationAction
    data object Reconcile : RoundtableInvitationAction
    data class Accept(val name: String?) : RoundtableInvitationAction

    data object Reject : RoundtableInvitationAction
    data object PersistObservation : RoundtableInvitationAction
    data object PendingAcceptance : RoundtableInvitationAction
    data class CompleteAcceptance(val decisionId: String) : RoundtableInvitationAction
    data object Notifications : RoundtableInvitationAction
    data object DriveNotifications : RoundtableInvitationAction
    data class RetryNotifications(val contextFingerprint: String) : RoundtableInvitationAction
    data object ResumeNotifications : RoundtableInvitationAction
    data object RegisterSession : RoundtableInvitationAction
    data object ReconcileSession : RoundtableInvitationAction
    data object PauseNotifications : RoundtableInvitationAction
    data object Retire : RoundtableInvitationAction

}
fun RoundtableInvitationAction.passive(): Boolean = when (this) {
    RoundtableInvitationAction.ReviewSnapshot, is RoundtableInvitationAction.StartCheck,
    RoundtableInvitationAction.PendingAcceptance, RoundtableInvitationAction.Notifications,
    RoundtableInvitationAction.RegisterSession, RoundtableInvitationAction.ReconcileSession,
    RoundtableInvitationAction.PauseNotifications -> true
    else -> false
}
fun RoundtableInvitationAction.needsResources(): Boolean = when (this) {
    RoundtableInvitationAction.PendingAcceptance, RoundtableInvitationAction.Notifications,
    RoundtableInvitationAction.DriveNotifications, is RoundtableInvitationAction.RetryNotifications,
    RoundtableInvitationAction.ResumeNotifications, RoundtableInvitationAction.PauseNotifications -> false
    else -> true
}
internal fun RoundtableInvitationAction.validate(resources: String?) {
    if (needsResources() != (resources != null)) EnvelopeJson.identity()
    resources?.let { if (RoundtableBridgeValues.transactionId(it) == null) EnvelopeJson.identity() }
    val id = when (this) {
        is RoundtableInvitationAction.CompleteAcceptance -> decisionId

        else -> null
    }
    id?.let { if (RoundtableBridgeValues.transactionId(it) == null) EnvelopeJson.identity() }
}
sealed interface RoundtableInvitationResult {
    data class Snapshot(val snapshot: RoundtableInvitationSnapshotValue) : RoundtableInvitationResult
    data class Pending(val pending: RoundtablePendingAcceptanceDetails?) : RoundtableInvitationResult
    data class Notifications(val snapshot: RoundtableNotificationSnapshotValue) : RoundtableInvitationResult
    data class Retired(val receipt: RoundtableRetirementReceipt) : RoundtableInvitationResult
    data object Complete : RoundtableInvitationResult
    /** Public observation only; the live installed session stays with the original host. */
    data class Installed(val decisionId: String) : RoundtableInvitationResult
}
internal fun RoundtableInvitationAction.matches(result: RoundtableInvitationResult): Boolean = when (this) {
    RoundtableInvitationAction.ReviewSnapshot, is RoundtableInvitationAction.StartCheck, RoundtableInvitationAction.Observe, RoundtableInvitationAction.Reconcile, is RoundtableInvitationAction.Accept, RoundtableInvitationAction.Reject, RoundtableInvitationAction.PersistObservation -> result is RoundtableInvitationResult.Snapshot
    RoundtableInvitationAction.PendingAcceptance -> result is RoundtableInvitationResult.Pending
    is RoundtableInvitationAction.CompleteAcceptance -> result is RoundtableInvitationResult.Installed && result.decisionId == decisionId
    RoundtableInvitationAction.Notifications, RoundtableInvitationAction.DriveNotifications,
    is RoundtableInvitationAction.RetryNotifications, RoundtableInvitationAction.ResumeNotifications -> result is RoundtableInvitationResult.Notifications
    RoundtableInvitationAction.RegisterSession, RoundtableInvitationAction.ReconcileSession,
    RoundtableInvitationAction.PauseNotifications -> result === RoundtableInvitationResult.Complete

    RoundtableInvitationAction.Retire -> result is RoundtableInvitationResult.Retired
}
