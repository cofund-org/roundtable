/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.CancellationException

/** Classify only this failure; never inspect private messages, causes or class names.
 * Legacy local/file/device calls retain their native exception until their own
 * owner and result boundary is mapped. Controllers accept both representations.
 */
internal fun roundtableOperationFailure(failure: Throwable): RoundtableOperationFailure = when (failure) {
    is CancellationException -> throw failure
    is RoundtableRecoveryFileRefused -> RoundtableOperationFailure.InvalidInput
    is RoundtableOperationException -> failure.failure
    else -> roundtableNativeFailure(failure) ?: RoundtableOperationFailure.Unexpected
}
internal fun roundtableExecutionStatus(failure: Throwable): RoundtableExecutionStatus? =
    roundtableOperationFailure(failure).executionStatus

internal fun isTemporaryRoundtableReadFailure(failure: Throwable): Boolean =
    when (roundtableExecutionStatus(failure)) {
        RoundtableExecutionStatus.DEADLINE, RoundtableExecutionStatus.DEFERRED -> true
        else -> false
    }

/** Closed diagnostic labels only. Exception messages, causes and class names may contain secrets. */
internal fun roundtableWorkerFailureCode(failure: Exception): String = roundtableOperationFailure(failure).diagnosticCode

/** Only the direct category can retain the existing safe custody retry route.
 * Wrapped/suppressed failures never supply that permission.
 */
internal fun roundtableDirectRecoveryCustodyMismatch(failure: Throwable): Boolean =
    roundtableNativeFailure(failure) === RoundtableOperationFailure.RecoveryCustodyMismatch ||
        (failure as? RoundtableOperationException)?.failure === RoundtableOperationFailure.RecoveryCustodyMismatch
