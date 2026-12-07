/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.u32
import org.roundtable.EnvelopeJson.i64
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.items
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.EnvelopeJson.record

/** Exact public facts; a decoded reference never creates a live review. */
internal object RoundtableEnvelopeScreen {
    fun read(value: JsonElement): RoundtableScreen {
        if (value is JsonPrimitive) { if (text(value) != "Deferred") malformed(); return RoundtableScreen.Deferred }
        val (kind, data) = variant(value)
        return when (kind) {
            "Deferred" -> { if (data != JsonNull) malformed(); RoundtableScreen.Deferred }
            "Pending" -> {
                val v = fields(data, "snapshot", "diagnostics")
                RoundtableScreen.Pending(RoundtableEnvelopeProjection.readSnapshot(v.getValue("snapshot")), optional(v.getValue("diagnostics"), ::readDiagnostics))
            }
            "Ready" -> {
                val v = fields(data, "projection", "diagnostics")
                RoundtableScreen.Ready(RoundtableEnvelopeProjection.readProjection(v.getValue("projection")), optional(v.getValue("diagnostics"), ::readDiagnostics))
            }
            else -> malformed()
        }
    }
    fun write(value: RoundtableScreen, b: Budget): JsonElement = when (value) {
        RoundtableScreen.Deferred -> text("Deferred", b)
        is RoundtableScreen.Pending -> record(b, "Pending" to record(b,
            "snapshot" to RoundtableEnvelopeProjection.writeSnapshot(value.snapshot, b),
            "diagnostics" to optional(value.diagnostics, b) { writeDiagnostics(it, b) }))
        is RoundtableScreen.Ready -> record(b, "Ready" to record(b,
            "projection" to RoundtableEnvelopeProjection.writeProjection(value.projection, b),
            "diagnostics" to optional(value.diagnostics, b) { writeDiagnostics(it, b) }))
    }
    fun readReview(value: JsonElement): RoundtableReviewFacts {
        val v = fields(value, "reference", "payment", "detail")
        return RoundtableReviewFacts(text(v.getValue("reference")), RoundtableEnvelopeProjection.readPayment(v.getValue("payment")),
            optional(v.getValue("detail"), RoundtableEnvelopeProjection::readProposalDetail))
    }
    fun writeReview(value: RoundtableReviewFacts, b: Budget): JsonElement = record(b,
        "reference" to text(value.reference, b), "payment" to RoundtableEnvelopeProjection.writePayment(value.payment, b),
        "detail" to optional(value.detail, b) { RoundtableEnvelopeProjection.writeProposalDetail(it, b) })
    private fun count(v: JsonElement): Int = u32(v).let { if (it > Int.MAX_VALUE.toUInt()) malformed(); it.toInt() }
    private fun count(v: Int, b: Budget): JsonElement { if (v < 0) malformed(); return u32(v.toUInt(), b) }
    private fun decision(v: JsonElement) = when (text(v)) {
        "Undecided" -> RoundtableInvitationLocalDecision.UNDECIDED
        "Accepted" -> RoundtableInvitationLocalDecision.ACCEPTED
        "Rejected" -> RoundtableInvitationLocalDecision.REJECTED
        else -> malformed()
    }
    private fun decision(v: RoundtableInvitationLocalDecision, b: Budget) = text(when (v) {
        RoundtableInvitationLocalDecision.UNDECIDED -> "Undecided"
        RoundtableInvitationLocalDecision.ACCEPTED -> "Accepted"
        RoundtableInvitationLocalDecision.REJECTED -> "Rejected"
    }, b)
    private fun phase(v: JsonElement) = RoundtableDeliveryPhase.valueOf(RoundtableEnvelopeProjection.readDeliveryPhase(v).name)
    private fun phase(v: RoundtableDeliveryPhase, b: Budget) = RoundtableEnvelopeProjection.writeDeliveryPhase(RoundtableSessionDeliveryPhase.valueOf(v.name), b)
    private fun status(v: JsonElement) = RoundtableLocalReceiptStatus.valueOf(RoundtableEnvelopeProjection.readLocalReceiptStatus(v).name)
    private fun status(v: RoundtableLocalReceiptStatus, b: Budget) = RoundtableEnvelopeProjection.writeLocalReceiptStatus(RoundtableSessionLocalReceiptStatus.valueOf(v.name), b)
    fun readDiagnostics(value: JsonElement): RoundtableInvitationDiagnostics {
        val v = fields(value, "context_fingerprint", "local_decision", "canceled", "rejecting_seat", "certified", "member_present", "relay_count", "acknowledged_relay_count", "notification_pending", "retry_at", "cancellation_id", "delivery", "execution", "table_name", "threshold", "participant_count", "initial_member_name")
        return RoundtableInvitationDiagnostics(
            contextFingerprint = text(v.getValue("context_fingerprint")),
            localDecision = decision(v.getValue("local_decision")),
            canceled = bool(v.getValue("canceled")),
            rejectingSeat = optional(v.getValue("rejecting_seat")) { count(it) },
            certified = bool(v.getValue("certified")),
            memberPresent = bool(v.getValue("member_present")),
            relayCount = count(v.getValue("relay_count")),
            acknowledgedRelayCount = count(v.getValue("acknowledged_relay_count")),
            notificationPending = bool(v.getValue("notification_pending")),
            retryAt = optional(v.getValue("retry_at")) { i64(it) },
            cancellationId = optional(v.getValue("cancellation_id")) { text(it) },
            delivery = optional(v.getValue("delivery")) { readDelivery(it) },
            execution = readExecution(v.getValue("execution")),
            tableName = text(v.getValue("table_name")),
            threshold = optional(v.getValue("threshold")) { count(it) },
            participantCount = optional(v.getValue("participant_count")) { count(it) },
            initialMemberName = optional(v.getValue("initial_member_name")) { text(it) },
        )
    }
    fun writeDiagnostics(value: RoundtableInvitationDiagnostics, b: Budget): JsonElement = record(b,
        "context_fingerprint" to text(value.contextFingerprint, b),
        "local_decision" to decision(value.localDecision, b),
        "canceled" to bool(value.canceled, b),
        "rejecting_seat" to optional(value.rejectingSeat, b) { count(it, b) },
        "certified" to bool(value.certified, b),
        "member_present" to bool(value.memberPresent, b),
        "relay_count" to count(value.relayCount, b),
        "acknowledged_relay_count" to count(value.acknowledgedRelayCount, b),
        "notification_pending" to bool(value.notificationPending, b),
        "retry_at" to optional(value.retryAt, b) { i64(it, b) },
        "cancellation_id" to optional(value.cancellationId, b) { text(it, b) },
        "delivery" to optional(value.delivery, b) { writeDelivery(it, b) },
        "execution" to writeExecution(value.execution, b),
        "table_name" to text(value.tableName, b),
        "threshold" to optional(value.threshold, b) { count(it, b) },
        "participant_count" to optional(value.participantCount, b) { count(it, b) },
        "initial_member_name" to optional(value.initialMemberName, b) { text(it, b) },
    )
    private fun readDelivery(value: JsonElement): RoundtableDeliveryProgress {
        val v = fields(value, "phase", "received", "total", "local_receipts")
        return RoundtableDeliveryProgress(
            phase = phase(v.getValue("phase")),
            received = count(v.getValue("received")),
            total = count(v.getValue("total")),
            localReceipts = items(v.getValue("local_receipts")).map { readReceipt(it) },
        )
    }
    private fun writeDelivery(value: RoundtableDeliveryProgress, b: Budget): JsonElement = record(b,
        "phase" to phase(value.phase, b),
        "received" to count(value.received, b),
        "total" to count(value.total, b),
        "local_receipts" to items(value.localReceipts, b) { writeReceipt(it, b) },
    )
    private fun readReceipt(value: JsonElement): RoundtableLocalReceipt {
        val v = fields(value, "seat_number", "status")
        return RoundtableLocalReceipt(
            seatNumber = count(v.getValue("seat_number")),
            status = status(v.getValue("status")),
        )
    }
    private fun writeReceipt(value: RoundtableLocalReceipt, b: Budget): JsonElement = record(b,
        "seat_number" to count(value.seatNumber, b),
        "status" to status(value.status, b),
    )
    private fun readExecution(value: JsonElement): RoundtableExecution {
        val v = fields(value, "relay_active", "service_eligible", "service_deadline_unix", "next_wake_unix", "retry_available")
        return RoundtableExecution(
            relayActive = bool(v.getValue("relay_active")),
            serviceEligible = bool(v.getValue("service_eligible")),
            serviceDeadlineUnix = optional(v.getValue("service_deadline_unix")) { i64(it) },
            nextWakeUnix = optional(v.getValue("next_wake_unix")) { i64(it) },
            retryAvailable = bool(v.getValue("retry_available")),
        )
    }
    private fun writeExecution(value: RoundtableExecution, b: Budget): JsonElement = record(b,
        "relay_active" to bool(value.relayActive, b),
        "service_eligible" to bool(value.serviceEligible, b),
        "service_deadline_unix" to optional(value.serviceDeadlineUnix, b) { i64(it, b) },
        "next_wake_unix" to optional(value.nextWakeUnix, b) { i64(it, b) },
        "retry_available" to bool(value.retryAvailable, b),
    )
}
