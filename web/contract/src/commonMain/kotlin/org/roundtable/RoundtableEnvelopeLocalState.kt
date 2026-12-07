/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.u64
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.EnvelopeJson.record

/** Public local-state request family; the host retains original owners and deadlines. */
sealed interface RoundtableLocalStateAction {
    data class ApproveFormation(val candidateId: String) : RoundtableLocalStateAction
    data object RejectFormation : RoundtableLocalStateAction
    data object RetryFormation : RoundtableLocalStateAction
    data object ResumeDelivery : RoundtableLocalStateAction
    data class Republish(val txid: String) : RoundtableLocalStateAction
    data class CheckSavedSignatures(val txid: String) : RoundtableLocalStateAction
    data class Hide(val txid: String) : RoundtableLocalStateAction
    data class Restore(val txid: String) : RoundtableLocalStateAction
    data class AcknowledgeClosures(val highWater: ULong) : RoundtableLocalStateAction
    data object Snapshot : RoundtableLocalStateAction
    data object RefreshExecution : RoundtableLocalStateAction
    data class StopPaymentWork(val txid: String) : RoundtableLocalStateAction
    data class DiscardPreparation(val txid: String, val incarnation: ULong) : RoundtableLocalStateAction
    fun passive(): Boolean = this == Snapshot || this == RefreshExecution
    fun matches(result: RoundtableLocalStateResult): Boolean = if (this is CheckSavedSignatures)
        result is RoundtableLocalStateResult.Repair else result is RoundtableLocalStateResult.Snapshot
}
sealed interface RoundtableLocalStateResult {
    data class Snapshot(val snapshot: RoundtableSessionSnapshot) : RoundtableLocalStateResult
    data class Repair(val status: RoundtableSessionTallyRepairStatus) : RoundtableLocalStateResult
}
internal object RoundtableEnvelopeLocalState {
    fun readAction(value: JsonElement): RoundtableLocalStateAction {
        val (kind, data) = if (value is JsonPrimitive) text(value) to JsonNull else variant(value)
        return when (kind) {
            "ApproveFormation" -> fields(data, "candidate_id").let {
                RoundtableLocalStateAction.ApproveFormation(text(it.getValue("candidate_id")))
            }
            "RejectFormation" -> { if (data != JsonNull) malformed(); RoundtableLocalStateAction.RejectFormation }
            "RetryFormation" -> { if (data != JsonNull) malformed(); RoundtableLocalStateAction.RetryFormation }
            "ResumeDelivery" -> { if (data != JsonNull) malformed(); RoundtableLocalStateAction.ResumeDelivery }
            "Republish" -> fields(data, "txid").let {
                RoundtableLocalStateAction.Republish(text(it.getValue("txid")))
            }
            "CheckSavedSignatures" -> fields(data, "txid").let {
                RoundtableLocalStateAction.CheckSavedSignatures(text(it.getValue("txid")))
            }
            "Hide" -> fields(data, "txid").let {
                RoundtableLocalStateAction.Hide(text(it.getValue("txid")))
            }
            "Restore" -> fields(data, "txid").let {
                RoundtableLocalStateAction.Restore(text(it.getValue("txid")))
            }
            "AcknowledgeClosures" -> fields(data, "high_water").let {
                RoundtableLocalStateAction.AcknowledgeClosures(u64(it.getValue("high_water")))
            }
            "Snapshot" -> { if (data != JsonNull) malformed(); RoundtableLocalStateAction.Snapshot }
            "RefreshExecution" -> { if (data != JsonNull) malformed(); RoundtableLocalStateAction.RefreshExecution }
            "StopPaymentWork" -> fields(data, "txid").let {
                RoundtableLocalStateAction.StopPaymentWork(text(it.getValue("txid")))
            }
            "DiscardPreparation" -> fields(data, "txid", "incarnation").let {
                RoundtableLocalStateAction.DiscardPreparation(text(it.getValue("txid")), u64(it.getValue("incarnation")))
            }
            else -> malformed()
        }
    }
    fun writeAction(value: RoundtableLocalStateAction, b: Budget): JsonElement = when (value) {
        is RoundtableLocalStateAction.ApproveFormation -> record(b, "ApproveFormation" to record(b, "candidate_id" to text(value.candidateId, b)))
        RoundtableLocalStateAction.RejectFormation -> text("RejectFormation", b)
        RoundtableLocalStateAction.RetryFormation -> text("RetryFormation", b)
        RoundtableLocalStateAction.ResumeDelivery -> text("ResumeDelivery", b)
        is RoundtableLocalStateAction.Republish -> record(b, "Republish" to record(b, "txid" to text(value.txid, b)))
        is RoundtableLocalStateAction.CheckSavedSignatures -> record(b, "CheckSavedSignatures" to record(b, "txid" to text(value.txid, b)))
        is RoundtableLocalStateAction.Hide -> record(b, "Hide" to record(b, "txid" to text(value.txid, b)))
        is RoundtableLocalStateAction.Restore -> record(b, "Restore" to record(b, "txid" to text(value.txid, b)))
        is RoundtableLocalStateAction.AcknowledgeClosures -> record(b, "AcknowledgeClosures" to record(b, "high_water" to u64(value.highWater, b)))
        RoundtableLocalStateAction.Snapshot -> text("Snapshot", b)
        RoundtableLocalStateAction.RefreshExecution -> text("RefreshExecution", b)
        is RoundtableLocalStateAction.StopPaymentWork -> record(b, "StopPaymentWork" to record(b, "txid" to text(value.txid, b)))
        is RoundtableLocalStateAction.DiscardPreparation -> record(b, "DiscardPreparation" to record(b, "txid" to text(value.txid, b), "incarnation" to u64(value.incarnation, b)))
    }
    fun readResult(value: JsonElement): RoundtableLocalStateResult {
        val (kind, data) = variant(value)
        return when (kind) {
            "Snapshot" -> RoundtableLocalStateResult.Snapshot(RoundtableEnvelopeProjection.readSnapshot(fields(data,"snapshot").getValue("snapshot")))
            "Repair" -> RoundtableLocalStateResult.Repair(RoundtableEnvelopeProjection.readTallyRepairStatus(fields(data,"status").getValue("status")))
            else -> malformed()
        }
    }
    fun writeResult(value: RoundtableLocalStateResult, b: Budget): JsonElement = when (value) {
        is RoundtableLocalStateResult.Snapshot -> record(b, "Snapshot" to record(b, "snapshot" to RoundtableEnvelopeProjection.writeSnapshot(value.snapshot,b)))
        is RoundtableLocalStateResult.Repair -> record(b, "Repair" to record(b, "status" to RoundtableEnvelopeProjection.writeTallyRepairStatus(value.status,b)))
    }
}
