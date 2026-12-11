/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.u8
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.EnvelopeJson.record

/** Detached operation and receipt. Neither carries file or custody authority. */
sealed interface RoundtableArchiveAction {
    data class WriteInvitation(val seat: UByte) : RoundtableArchiveAction
    data object ExportRecovery : RoundtableArchiveAction
    data object MatchRecovery : RoundtableArchiveAction
    data object VerifyRecovery : RoundtableArchiveAction
    /** A Post-quantum table's watch-only export: it reveals every address of the table, so it is
     * written only after the user acknowledged that warning. */
    data class ExportWatchOnly(val acknowledgedWarning: Boolean) : RoundtableArchiveAction
}
sealed interface RoundtableArchiveResult {
    data class Matched(val sha256: String) : RoundtableArchiveResult { init { require(sha256.matches(Regex("[0-9a-f]{64}"))) } }
    data object Saved : RoundtableArchiveResult
    data class Verified(val snapshot: RoundtableSessionSnapshot) : RoundtableArchiveResult
}
enum class RoundtableArchiveAccess { READ, WRITE }
internal fun RoundtableArchiveAction.access() = if (this == RoundtableArchiveAction.VerifyRecovery || this == RoundtableArchiveAction.MatchRecovery) RoundtableArchiveAccess.READ else RoundtableArchiveAccess.WRITE
internal fun RoundtableArchiveAction.matches(result: RoundtableArchiveResult) =
    when (this) {
        RoundtableArchiveAction.VerifyRecovery -> result is RoundtableArchiveResult.Verified
        RoundtableArchiveAction.MatchRecovery -> result is RoundtableArchiveResult.Matched
        else -> result == RoundtableArchiveResult.Saved
    }

internal object RoundtableEnvelopeArchive {
    fun readAction(value: JsonElement): RoundtableArchiveAction {
        if (value is JsonPrimitive) return when (text(value)) {
            "ExportRecovery" -> RoundtableArchiveAction.ExportRecovery
            "MatchRecovery" -> RoundtableArchiveAction.MatchRecovery
            "VerifyRecovery" -> RoundtableArchiveAction.VerifyRecovery
            else -> malformed()
        }
        val (kind, data) = variant(value)
        return when (kind) {
            "WriteInvitation" -> RoundtableArchiveAction.WriteInvitation(u8(fields(data, "seat").getValue("seat")))
            "ExportWatchOnly" -> RoundtableArchiveAction.ExportWatchOnly(
                bool(fields(data, "acknowledged_warning").getValue("acknowledged_warning")))
            "ExportRecovery" -> { if (data != JsonNull) malformed(); RoundtableArchiveAction.ExportRecovery }
            "MatchRecovery" -> { if (data != JsonNull) malformed(); RoundtableArchiveAction.MatchRecovery }
            "VerifyRecovery" -> { if (data != JsonNull) malformed(); RoundtableArchiveAction.VerifyRecovery }
            else -> malformed()
        }
    }
    fun writeAction(value: RoundtableArchiveAction, b: Budget): JsonElement = when (value) {
        is RoundtableArchiveAction.WriteInvitation -> record(b, "WriteInvitation" to record(b, "seat" to u8(value.seat, b)))
        RoundtableArchiveAction.ExportRecovery -> text("ExportRecovery", b)
        RoundtableArchiveAction.MatchRecovery -> text("MatchRecovery", b)
        RoundtableArchiveAction.VerifyRecovery -> text("VerifyRecovery", b)
        is RoundtableArchiveAction.ExportWatchOnly -> record(b, "ExportWatchOnly" to record(b,
            "acknowledged_warning" to bool(value.acknowledgedWarning, b)))
    }
    fun readResult(value: JsonElement): RoundtableArchiveResult {
        if (value is JsonPrimitive) { if (text(value) != "Saved") malformed(); return RoundtableArchiveResult.Saved }
        val (kind, data) = variant(value)
        return when (kind) {
            "Saved" -> { if (data != JsonNull) malformed(); RoundtableArchiveResult.Saved }
            "Matched" -> RoundtableArchiveResult.Matched(text(fields(data, "sha256").getValue("sha256")))
            "Verified" -> RoundtableArchiveResult.Verified(RoundtableEnvelopeProjection.readSnapshot(fields(data, "snapshot").getValue("snapshot")))
            else -> malformed()
        }
    }
    fun writeResult(value: RoundtableArchiveResult, b: Budget): JsonElement = when (value) {
        RoundtableArchiveResult.Saved -> text("Saved", b)
        is RoundtableArchiveResult.Matched -> record(b, "Matched" to record(b, "sha256" to text(value.sha256, b)))
        is RoundtableArchiveResult.Verified -> record(b, "Verified" to record(b, "snapshot" to RoundtableEnvelopeProjection.writeSnapshot(value.snapshot, b)))
    }
}
