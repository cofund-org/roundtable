/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.u32
import org.roundtable.EnvelopeJson.u64
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.EnvelopeJson.record

/** Work descriptions only: no execution token, deadline, route or storage authority. */
sealed interface RoundtableWalletOperation {
    data object Poll : RoundtableWalletOperation
    data object Refresh : RoundtableWalletOperation
    data object Sync : RoundtableWalletOperation
    data class Recovery(val stopGap: UInt) : RoundtableWalletOperation
    data class Chain(val currentTimeSeconds: ULong) : RoundtableWalletOperation
    data class ReviewChain(val currentTimeSeconds: ULong) : RoundtableWalletOperation
}
sealed interface RoundtableRelayOperation {
    data object Drive : RoundtableRelayOperation
    data object ContinueSigning : RoundtableRelayOperation
    data class Deliver(val budgetMs: ULong, val electrumEndpoint: String?) : RoundtableRelayOperation
    data object ContinuePublicInbox : RoundtableRelayOperation
}

internal object RoundtableEnvelopeNetwork {
    fun readWallet(value: JsonElement): RoundtableWalletOperation {
        if (value is JsonPrimitive) return when (text(value)) {
            "Poll" -> RoundtableWalletOperation.Poll
            "Refresh" -> RoundtableWalletOperation.Refresh
            "Sync" -> RoundtableWalletOperation.Sync
            else -> malformed()
        }
        val (kind, data) = variant(value)
        return when (kind) {
            "Poll" -> { if (data != JsonNull) malformed(); RoundtableWalletOperation.Poll }
            "Refresh", "Sync" -> {
                if (data != JsonNull) malformed()
                if (kind == "Refresh") RoundtableWalletOperation.Refresh else RoundtableWalletOperation.Sync
            }
            "Recovery" -> RoundtableWalletOperation.Recovery(u32(fields(data, "stop_gap").getValue("stop_gap")))
            "Chain", "ReviewChain" -> {
                val now = u64(fields(data, "current_time_seconds").getValue("current_time_seconds"))
                if (kind == "Chain") RoundtableWalletOperation.Chain(now) else RoundtableWalletOperation.ReviewChain(now)
            }
            else -> malformed()
        }
    }
    fun writeWallet(value: RoundtableWalletOperation, b: Budget): JsonElement = when (value) {
        RoundtableWalletOperation.Poll -> text("Poll", b)
        RoundtableWalletOperation.Refresh -> text("Refresh", b)
        RoundtableWalletOperation.Sync -> text("Sync", b)
        is RoundtableWalletOperation.Recovery -> record(b, "Recovery" to record(b, "stop_gap" to u32(value.stopGap, b)))
        is RoundtableWalletOperation.Chain -> record(b, "Chain" to record(b, "current_time_seconds" to u64(value.currentTimeSeconds, b)))
        is RoundtableWalletOperation.ReviewChain -> record(b, "ReviewChain" to record(b, "current_time_seconds" to u64(value.currentTimeSeconds, b)))
    }
    fun readRelay(value: JsonElement): RoundtableRelayOperation {
        if (value is JsonPrimitive) {
            return when (text(value)) {
                "Drive" -> RoundtableRelayOperation.Drive
                "ContinueSigning" -> RoundtableRelayOperation.ContinueSigning
                "ContinuePublicInbox" -> RoundtableRelayOperation.ContinuePublicInbox
                else -> malformed()
            }
        }
        val (kind, data) = variant(value)
        return when (kind) {
            "Drive" -> { if (data != JsonNull) malformed(); RoundtableRelayOperation.Drive }
            "ContinueSigning" -> { if (data != JsonNull) malformed(); RoundtableRelayOperation.ContinueSigning }
            "ContinuePublicInbox" -> { if (data != JsonNull) malformed(); RoundtableRelayOperation.ContinuePublicInbox }
            "Deliver" -> {
                val v = fields(data, "budget_ms", "electrum_endpoint")
                RoundtableRelayOperation.Deliver(u64(v.getValue("budget_ms")), optional(v.getValue("electrum_endpoint"), ::text))
            }
            else -> malformed()
        }
    }
    fun writeRelay(value: RoundtableRelayOperation, b: Budget): JsonElement = when (value) {
        RoundtableRelayOperation.Drive -> text("Drive", b)
        RoundtableRelayOperation.ContinueSigning -> text("ContinueSigning", b)
        RoundtableRelayOperation.ContinuePublicInbox -> text("ContinuePublicInbox", b)
        is RoundtableRelayOperation.Deliver -> record(b, "Deliver" to record(b,
            "budget_ms" to u64(value.budgetMs, b), "electrum_endpoint" to optional(value.electrumEndpoint, b) { text(it, b) }))
    }
}
