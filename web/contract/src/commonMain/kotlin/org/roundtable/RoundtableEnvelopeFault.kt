/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.EnvelopeJson.record

internal object RoundtableEnvelopeFault {
    private fun unit(kind: String): RoundtableOperationFailure = when (kind) {

        "InvalidInput" -> RoundtableOperationFailure.InvalidInput
        "Database" -> RoundtableOperationFailure.Database
        "Protocol" -> RoundtableOperationFailure.Protocol
        "UnsupportedProfile" -> RoundtableOperationFailure.UnsupportedProfile
        "Signing" -> RoundtableOperationFailure.Signing
        "Electrum" -> RoundtableOperationFailure.Electrum
        "Internal" -> RoundtableOperationFailure.Internal
        "RecoveryCustodyMismatch" -> RoundtableOperationFailure.RecoveryCustodyMismatch
        "Unexpected" -> RoundtableOperationFailure.Unexpected
        else -> malformed()
    }
    private fun status(value: JsonElement): RoundtableExecutionStatus {
        val kind = if (value is JsonPrimitive) text(value) else variant(value).let { (kind, data) ->
            if (data != JsonNull) malformed()
            kind
        }
        return when (kind) {
            "Canceled" -> RoundtableExecutionStatus.CANCELED
            "Deadline" -> RoundtableExecutionStatus.DEADLINE
            "Deferred" -> RoundtableExecutionStatus.DEFERRED
            "Limited" -> RoundtableExecutionStatus.LIMITED
            "NeedsReconcile" -> RoundtableExecutionStatus.NEEDS_RECONCILE
            else -> malformed()
        }
    }
    fun read(value: JsonElement): RoundtableOperationFailure {
        if (value is JsonPrimitive) return unit(text(value))
        val (kind, data) = variant(value)
        return when (kind) {
            "Execution" -> RoundtableOperationFailure.Execution(status(fields(data, "status").getValue("status")))
            "WrongRoundtableFile" -> RoundtableOperationFailure.WrongRoundtableFile(bool(fields(data, "found_table").getValue("found_table")))
            else -> { if (data != JsonNull) malformed(); unit(kind) }
        }
    }
    fun write(value: RoundtableOperationFailure, b: Budget): JsonElement = when (value) {

        RoundtableOperationFailure.InvalidInput -> text("InvalidInput", b)
        RoundtableOperationFailure.Database -> text("Database", b)
        RoundtableOperationFailure.Protocol -> text("Protocol", b)
        RoundtableOperationFailure.UnsupportedProfile -> text("UnsupportedProfile", b)
        RoundtableOperationFailure.Signing -> text("Signing", b)
        RoundtableOperationFailure.Electrum -> text("Electrum", b)
        RoundtableOperationFailure.Internal -> text("Internal", b)
        RoundtableOperationFailure.RecoveryCustodyMismatch -> text("RecoveryCustodyMismatch", b)
        RoundtableOperationFailure.Unexpected -> text("Unexpected", b)
        is RoundtableOperationFailure.WrongRoundtableFile -> record(b, "WrongRoundtableFile" to record(b, "found_table" to bool(value.foundTable, b)))
        is RoundtableOperationFailure.Execution -> record(b, "Execution" to record(b, "status" to text(when (value.status) {
            RoundtableExecutionStatus.CANCELED -> "Canceled"
            RoundtableExecutionStatus.DEADLINE -> "Deadline"
            RoundtableExecutionStatus.DEFERRED -> "Deferred"
            RoundtableExecutionStatus.LIMITED -> "Limited"
            RoundtableExecutionStatus.NEEDS_RECONCILE -> "NeedsReconcile"
        }, b)))
    }
}
