/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.record
import org.roundtable.EnvelopeJson.u64
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.malformed

internal object RoundtableEnvelopeFactorySetup {
    fun readAction(value: JsonElement): RoundtableFactorySetupAction {
        val (kind, data) = if (value is JsonPrimitive) text(value) to JsonNull else variant(value)
        return when (kind) {
            "OpenInvitation" -> fields(data, "network", "budget_ms").let {
                RoundtableFactorySetupAction.OpenInvitation(RoundtableEnvelopeInvitationValues.readReferenceNetwork(it.getValue("network")), u64(it.getValue("budget_ms")))
            }
            "OpenDecisions" -> fields(data, "network", "create", "budget_ms").let {
                RoundtableFactorySetupAction.OpenDecisions(RoundtableEnvelopeInvitationValues.readReferenceNetwork(it.getValue("network")), bool(it.getValue("create")), u64(it.getValue("budget_ms")))
            }
            "StageAttempt" -> fields(data, "retirement_id").let { RoundtableFactorySetupAction.StageAttempt(text(it.getValue("retirement_id"))) }
            "FreshSetup" -> { if (data != JsonNull) malformed(); RoundtableFactorySetupAction.FreshSetup }
            else -> malformed()
        }
    }
    fun writeAction(value: RoundtableFactorySetupAction, b: Budget): JsonElement = when (value) {
        is RoundtableFactorySetupAction.OpenInvitation -> record(b, "OpenInvitation" to record(b,
            "network" to RoundtableEnvelopeInvitationValues.writeReferenceNetwork(value.network, b), "budget_ms" to u64(value.budgetMs, b)))
        is RoundtableFactorySetupAction.OpenDecisions -> record(b, "OpenDecisions" to record(b,
            "network" to RoundtableEnvelopeInvitationValues.writeReferenceNetwork(value.network, b), "create" to bool(value.create, b), "budget_ms" to u64(value.budgetMs, b)))
        is RoundtableFactorySetupAction.StageAttempt -> record(b, "StageAttempt" to record(b, "retirement_id" to text(value.retirementId, b)))
        RoundtableFactorySetupAction.FreshSetup -> text("FreshSetup", b)
    }
    fun readResult(value: JsonElement): RoundtableFactorySetupResult {
        val (kind, data) = variant(value)
        return when (kind) {
            "InvitationOpened" -> { fields(data); RoundtableFactorySetupResult.InvitationOpened }
            "DecisionsOpened" -> fields(data, "present").let { RoundtableFactorySetupResult.DecisionsOpened(bool(it.getValue("present"))) }
            "AttemptStaged" -> fields(data, "retirement_id").let { RoundtableFactorySetupResult.AttemptStaged(text(it.getValue("retirement_id"))) }
            "FreshSetup" -> fields(data, "fresh").let { RoundtableFactorySetupResult.FreshSetup(bool(it.getValue("fresh"))) }
            else -> malformed()
        }
    }
    fun writeResult(value: RoundtableFactorySetupResult, b: Budget): JsonElement = when (value) {
        RoundtableFactorySetupResult.InvitationOpened -> record(b, "InvitationOpened" to record(b))
        is RoundtableFactorySetupResult.DecisionsOpened -> record(b, "DecisionsOpened" to record(b, "present" to bool(value.present, b)))
        is RoundtableFactorySetupResult.AttemptStaged -> record(b, "AttemptStaged" to record(b, "retirement_id" to text(value.retirementId, b)))
        is RoundtableFactorySetupResult.FreshSetup -> record(b, "FreshSetup" to record(b, "fresh" to bool(value.fresh, b)))
    }
}
