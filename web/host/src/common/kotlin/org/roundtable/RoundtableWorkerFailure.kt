/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import org.roundtable.engine.BrowserException
import org.roundtable.engine.BrowserExecutionStatus

// The engine's own failure type, in the shared categories. On Android and the desktop it is the
// binding's generated exception; the browser declares the same type and raises it for the
// engine's fault replies. RoundtableFailureClassification.kt builds on this.

/** The shared category of a native failure, or null for any other throwable. */
internal fun roundtableNativeFailure(failure: Throwable?): RoundtableOperationFailure? = when (failure) {
    is BrowserException.Execution -> RoundtableOperationFailure.Execution(when (failure.status) {
        BrowserExecutionStatus.CANCELED -> RoundtableExecutionStatus.CANCELED
        BrowserExecutionStatus.DEADLINE -> RoundtableExecutionStatus.DEADLINE
        BrowserExecutionStatus.DEFERRED -> RoundtableExecutionStatus.DEFERRED
        BrowserExecutionStatus.LIMITED -> RoundtableExecutionStatus.LIMITED
        BrowserExecutionStatus.NEEDS_RECONCILE -> RoundtableExecutionStatus.NEEDS_RECONCILE
    })
    is BrowserException.Database -> RoundtableOperationFailure.Database
    is BrowserException.InvalidInput -> RoundtableOperationFailure.InvalidInput
    is BrowserException.Protocol -> RoundtableOperationFailure.Protocol
    is BrowserException.Signing -> RoundtableOperationFailure.Signing
    is BrowserException.Electrum -> RoundtableOperationFailure.Electrum
    is BrowserException.Internal -> RoundtableOperationFailure.Internal
    is BrowserException.UnsupportedProfile -> RoundtableOperationFailure.UnsupportedProfile
    is BrowserException.RecoveryCustodyMismatch -> RoundtableOperationFailure.RecoveryCustodyMismatch
    is BrowserException.WrongRoundtableFile -> RoundtableOperationFailure.WrongRoundtableFile(failure.foundTable)
    else -> null
}

/** A native invalid-input refusal's closed detail label, or null. */
internal fun roundtableNativeInvalidInputDetails(failure: Throwable?): String? =
    (failure as? BrowserException.InvalidInput)?.details

/** The failure a host-side bounded wait raises, in the form the engine raises its own. */
internal fun roundtableExecutionFailure(status: RoundtableExecutionStatus, message: String): Exception =
    BrowserException.Execution(when (status) {
        RoundtableExecutionStatus.CANCELED -> BrowserExecutionStatus.CANCELED
        RoundtableExecutionStatus.DEADLINE -> BrowserExecutionStatus.DEADLINE
        RoundtableExecutionStatus.DEFERRED -> BrowserExecutionStatus.DEFERRED
        RoundtableExecutionStatus.LIMITED -> BrowserExecutionStatus.LIMITED
        RoundtableExecutionStatus.NEEDS_RECONCILE -> BrowserExecutionStatus.NEEDS_RECONCILE
    }, message)
