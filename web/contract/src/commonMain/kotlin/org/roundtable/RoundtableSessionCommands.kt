/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.Serializable

/** Host-independent request values. A request is not permission to replay a saved operation. */
sealed interface RoundtableSessionCommand {
    data class PreparePayment(
        val recipient: String, val amountSat: ULong, val feeRateSatPerVb: ULong, val endpoint: String,
    ) : RoundtableSessionCommand
    data class PrepareReplacement(
        val parentTxid: String, val recipient: String, val amountSat: ULong,
        val feeRateSatPerVb: ULong, val endpoint: String,
    ) : RoundtableSessionCommand
    data object Decline : RoundtableSessionCommand
    data class Resume(val endpoint: String, val acknowledgement: String?) : RoundtableSessionCommand
    data class Approve(val endpoint: String, val acknowledgement: String?) : RoundtableSessionCommand
    data class Republish(val txid: String) : RoundtableSessionCommand
}

/** Lookup status stays distinct from the display's NOT_INVOKED status. */
enum class RoundtableSessionCommandStatus { NOT_FOUND, COMPLETED, NEEDS_RECONCILE, DECLINE_NOT_SAVED, APPROVAL_NOT_SAVED }

/** Immutable saved facts, never a live review or a continuation capability. */
data class RoundtableSessionCommandOutcome(
    val operationId: String,
    val status: RoundtableSessionCommandStatus,
    val txid: String?,
    val refreshPending: Boolean,
    val executionGeneration: ULong?,
    val invocation: RoundtableCommandInvocation,
    val signed: Boolean?,
)

/** Closed diagnostic codes shared by controllers and presentation; no remote error text. */
enum class RoundtableCommandFailureReason {
    BUSY, EVIDENCE_CHANGED, BACKEND_UNAVAILABLE, TIMED_OUT, CANCELED,
    INVALID_PAYMENT, INSUFFICIENT_FUNDS, STORAGE_UNAVAILABLE,
    SIGNING_DATA_CHECKING, SIGNING_DATA_INSUFFICIENT, SIGNING_EVIDENCE_UNAVAILABLE,
    CHAIN_UNAVAILABLE, CAPACITY_UNAVAILABLE, SIGNING_RECOVERY_REQUIRED,
    SIGNING_POLICY_CHANGING, SIGNING_ROUTE_BLOCKED, UNKNOWN,
    RECIPIENT_ENCODING, RECIPIENT_NETWORK, SIGNET_RECIPIENT_NETWORK, RECIPIENT_TYPE, PAYMENT_AMOUNT, DUST_AMOUNT, FEE_RATE,
}
enum class RoundtableCommandFailureStage(val code: String) {
    COMMAND("command"), SYNC_WALLET("sync_wallet"), WALLET_OPEN("wallet_open"),
    RESERVED_INPUTS("reserved_inputs"), BUILD_CANDIDATE("build_candidate"),
    COMMIT_CANDIDATE("commit_candidate"), REVIEW_PAYMENT("review_payment"),
    PAYMENT_PROJECTION("payment_projection"), PROJECT_MOTIONS("project_motions"),
    REVIEW("review"), APPROVE("approve"), MUSIG2("musig2"), FROST("frost"), UNKNOWN("unknown");

    companion object {
        /** Unknown host diagnostics never carry raw error text into the common contract. */
        fun fromCode(code: String): RoundtableCommandFailureStage = entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}
@Serializable data class RoundtableCommandFailure(val reason: RoundtableCommandFailureReason, val stage: RoundtableCommandFailureStage)
