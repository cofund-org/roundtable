/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Observations only: no invocation state, retry authority, exception prose or cause. */
enum class RoundtableExecutionStatus { CANCELED, DEADLINE, DEFERRED, LIMITED, NEEDS_RECONCILE }
sealed interface RoundtableOperationFailure {

    data object InvalidInput : RoundtableOperationFailure
    data object Database : RoundtableOperationFailure
    data object Protocol : RoundtableOperationFailure
    data object UnsupportedProfile : RoundtableOperationFailure
    data object Signing : RoundtableOperationFailure
    data object Electrum : RoundtableOperationFailure
    data class Execution(val status: RoundtableExecutionStatus) : RoundtableOperationFailure
    data object Internal : RoundtableOperationFailure
    data object RecoveryCustodyMismatch : RoundtableOperationFailure
    data class WrongRoundtableFile(val foundTable: Boolean) : RoundtableOperationFailure
    data object Unexpected : RoundtableOperationFailure
}
val RoundtableOperationFailure.executionStatus: RoundtableExecutionStatus?
    get() = (this as? RoundtableOperationFailure.Execution)?.status

/** Fixed labels keep private host diagnostics out of public messages. */
val RoundtableOperationFailure.diagnosticCode: String get() = when (this) {

    RoundtableOperationFailure.InvalidInput -> "invalid_input"
    RoundtableOperationFailure.Database -> "database"
    RoundtableOperationFailure.Protocol -> "protocol"
    RoundtableOperationFailure.UnsupportedProfile -> "unsupported_profile"
    RoundtableOperationFailure.Signing -> "signing"
    RoundtableOperationFailure.Electrum -> "electrum"
    is RoundtableOperationFailure.Execution -> "execution.${status.name}"
    RoundtableOperationFailure.Internal -> "internal"
    RoundtableOperationFailure.RecoveryCustodyMismatch -> "recovery_custody_mismatch"
    is RoundtableOperationFailure.WrongRoundtableFile -> "wrong_roundtable_file"
    RoundtableOperationFailure.Unexpected -> "unexpected"
}

/** The original retained job has drained before a host delivers this exception.
 * It never proves that signing did not start, or permits retrying a command.
 * Coroutine cancellation is separate control flow and must never become this value.
 */
class RoundtableOperationException(val failure: RoundtableOperationFailure) :
    Exception("RoundTable operation failed (${failure.diagnosticCode})")
