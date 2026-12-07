/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.u64
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.record
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
internal object RoundtableEnvelopeInvitation {
    fun readAction(value: JsonElement): RoundtableInvitationAction {
        val (kind, data) = if (value is JsonPrimitive) text(value) to JsonNull else variant(value)
        return when (kind) {
            "ReviewSnapshot" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.ReviewSnapshot }
            "StartCheck" -> fields(data, "episode_id", "requested_at_seconds", "remaining_millis").let {
                RoundtableInvitationAction.StartCheck(u64(it.getValue("episode_id")), u64(it.getValue("requested_at_seconds")), u64(it.getValue("remaining_millis")))
            }
            "Observe" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.Observe }
            "Reconcile" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.Reconcile }
            "Accept" -> fields(data, "name").let {
                RoundtableInvitationAction.Accept(optional(it.getValue("name"), ::text))
            }

            "Reject" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.Reject }
            "PersistObservation" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.PersistObservation }
            "PendingAcceptance" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.PendingAcceptance }
            "CompleteAcceptance" -> fields(data, "decision_id").let {
                RoundtableInvitationAction.CompleteAcceptance(text(it.getValue("decision_id")))
            }
            "Notifications" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.Notifications }
            "DriveNotifications" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.DriveNotifications }
            "RetryNotifications" -> fields(data, "context_fingerprint").let {
                RoundtableInvitationAction.RetryNotifications(text(it.getValue("context_fingerprint")))
            }
            "ResumeNotifications" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.ResumeNotifications }
            "RegisterSession" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.RegisterSession }
            "ReconcileSession" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.ReconcileSession }
            "PauseNotifications" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.PauseNotifications }
            "Retire" -> { if (data != JsonNull) malformed(); RoundtableInvitationAction.Retire }

            else -> malformed()
        }
    }
    fun writeAction(value: RoundtableInvitationAction, b: Budget): JsonElement = when (value) {
        RoundtableInvitationAction.ReviewSnapshot -> text("ReviewSnapshot", b)
        is RoundtableInvitationAction.StartCheck -> record(b, "StartCheck" to record(b,
            "episode_id" to u64(value.episodeId, b),
            "requested_at_seconds" to u64(value.requestedAtSeconds, b),
            "remaining_millis" to u64(value.remainingMillis, b),
        ))
        RoundtableInvitationAction.Observe -> text("Observe", b)
        RoundtableInvitationAction.Reconcile -> text("Reconcile", b)
        is RoundtableInvitationAction.Accept -> record(b, "Accept" to record(b,
            "name" to optional(value.name, b) { text(it, b) },
        ))

        RoundtableInvitationAction.Reject -> text("Reject", b)
        RoundtableInvitationAction.PersistObservation -> text("PersistObservation", b)
        RoundtableInvitationAction.PendingAcceptance -> text("PendingAcceptance", b)
        is RoundtableInvitationAction.CompleteAcceptance -> record(b, "CompleteAcceptance" to record(b,
            "decision_id" to text(value.decisionId, b),
        ))
        RoundtableInvitationAction.Notifications -> text("Notifications", b)
        RoundtableInvitationAction.DriveNotifications -> text("DriveNotifications", b)
        is RoundtableInvitationAction.RetryNotifications -> record(b, "RetryNotifications" to record(b,
            "context_fingerprint" to text(value.contextFingerprint, b),
        ))
        RoundtableInvitationAction.ResumeNotifications -> text("ResumeNotifications", b)
        RoundtableInvitationAction.RegisterSession -> text("RegisterSession", b)
        RoundtableInvitationAction.ReconcileSession -> text("ReconcileSession", b)
        RoundtableInvitationAction.PauseNotifications -> text("PauseNotifications", b)
        RoundtableInvitationAction.Retire -> text("Retire", b)

    }
    fun readResult(value: JsonElement): RoundtableInvitationResult {
        val (kind, data) = variant(value)
        return when (kind) {
            "Snapshot" -> RoundtableInvitationResult.Snapshot(RoundtableEnvelopeInvitationValues.readInvitationSnapshot(data))
            "Pending" -> RoundtableInvitationResult.Pending(optional(fields(data, "pending").getValue("pending"), RoundtableEnvelopeInvitationValues::readPendingAcceptanceDetails))
            "Notifications" -> RoundtableInvitationResult.Notifications(RoundtableEnvelopeInvitationValues.readNotificationSnapshot(data))
            "Installed" -> RoundtableInvitationResult.Installed(text(fields(data, "decision_id").getValue("decision_id")))
            "Ownership" -> {
                if (data is JsonPrimitive) {
                    if (text(data) != "Complete") malformed()
                    RoundtableInvitationResult.Complete
                } else {
                    val (name, payload) = variant(data)
                    when (name) {
                        "Complete" -> { if (payload != JsonNull) malformed(); RoundtableInvitationResult.Complete }
                        "Retired" -> RoundtableInvitationResult.Retired(RoundtableEnvelopeInvitationValues.readRetirementReceipt(fields(payload, "receipt").getValue("receipt")))
                        else -> malformed()
                    }
                }
            }
            else -> malformed()
        }
    }
    fun writeResult(value: RoundtableInvitationResult, b: Budget): JsonElement = when (value) {
        is RoundtableInvitationResult.Snapshot -> record(b, "Snapshot" to RoundtableEnvelopeInvitationValues.writeInvitationSnapshot(value.snapshot, b))
        is RoundtableInvitationResult.Pending -> record(b, "Pending" to record(b, "pending" to optional(value.pending, b) { RoundtableEnvelopeInvitationValues.writePendingAcceptanceDetails(it, b) }))
        is RoundtableInvitationResult.Notifications -> record(b, "Notifications" to RoundtableEnvelopeInvitationValues.writeNotificationSnapshot(value.snapshot, b))
        is RoundtableInvitationResult.Installed -> record(b, "Installed" to record(b, "decision_id" to text(value.decisionId, b)))
        RoundtableInvitationResult.Complete -> record(b, "Ownership" to text("Complete", b))
        is RoundtableInvitationResult.Retired -> record(b, "Ownership" to record(b, "Retired" to record(b, "receipt" to RoundtableEnvelopeInvitationValues.writeRetirementReceipt(value.receipt, b))))
    }
}
