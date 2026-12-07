/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable
import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.record
import org.roundtable.EnvelopeJson.items
import org.roundtable.EnvelopeJson.u32
import org.roundtable.EnvelopeJson.u64
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.malformed
internal object RoundtableEnvelopeSessionLifecycle {
    fun readAction(value: JsonElement): RoundtableSessionLifecycleAction {
        val (kind,data)=if(value is JsonPrimitive) text(value) to JsonNull else variant(value)
        return when(kind) {
            "Open" -> fields(data,"budget_ms").let { RoundtableSessionLifecycleAction.Open(u64(it.getValue("budget_ms"))) }
            "CreateSoftware" -> fields(data,"network","wallet_kind","name","own_label","members","threshold","formation","wallet").let {
                RoundtableSessionLifecycleAction.CreateSoftware(
                    RoundtableEnvelopeInvitationValues.readReferenceNetwork(it.getValue("network")),
                    RoundtableEnvelopeProjection.readWalletKind(it.getValue("wallet_kind")),
                    text(it.getValue("name")),optional(it.getValue("own_label"),::text),
                    u32(it.getValue("members")),u32(it.getValue("threshold")),
                    items(it.getValue("formation")).map(::text),items(it.getValue("wallet")).map(::text))
            }

            "Restore" -> { if(data!=JsonNull) malformed();RoundtableSessionLifecycleAction.Restore }
            else -> malformed()
        }
    }
    fun writeAction(value: RoundtableSessionLifecycleAction,b: Budget): JsonElement = when(value) {
        is RoundtableSessionLifecycleAction.Open -> record(b,"Open" to record(b,"budget_ms" to u64(value.budgetMs,b)))
        is RoundtableSessionLifecycleAction.CreateSoftware -> record(b,"CreateSoftware" to record(b,
            "network" to RoundtableEnvelopeInvitationValues.writeReferenceNetwork(value.network,b),
            "wallet_kind" to RoundtableEnvelopeProjection.writeWalletKind(value.walletKind,b),
            "name" to text(value.name,b),"own_label" to optional(value.ownLabel,b) { text(it,b) },
            "members" to u32(value.members,b),"threshold" to u32(value.threshold,b),
            "formation" to items(value.formation,b) { text(it,b) },"wallet" to items(value.wallet,b) { text(it,b) }))

        RoundtableSessionLifecycleAction.Restore -> text("Restore",b)
    }
    fun readResult(value: JsonElement): RoundtableSessionLifecycleResult {
        val (kind,data)=variant(value)
        return when(kind) {
            "Opened" -> fields(data,"present").let { RoundtableSessionLifecycleResult.Opened(bool(it.getValue("present"))) }
            "Created" -> { fields(data);RoundtableSessionLifecycleResult.Created }
            "Restored" -> { fields(data);RoundtableSessionLifecycleResult.Restored }
            else -> malformed()
        }
    }
    fun writeResult(value: RoundtableSessionLifecycleResult,b: Budget): JsonElement = when(value) {
        is RoundtableSessionLifecycleResult.Opened -> record(b,"Opened" to record(b,"present" to bool(value.present,b)))
        RoundtableSessionLifecycleResult.Created -> record(b,"Created" to record(b))
        RoundtableSessionLifecycleResult.Restored -> record(b,"Restored" to record(b))
    }
}
