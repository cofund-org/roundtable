/*
 * Copyright 2026 Bitcoin MDK contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package org.roundtable

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/**
 * Runs one exported invitation import and completes the Activity flow only while its lifecycle
 * coroutine still owns execution. Cancellation is never projected as an invalid invitation.
 */
internal data class InvitationImportOutcome(
    val admitted: Boolean,
    val message: String? = null,
)

internal suspend fun runInvitationImportFlow(
    importInvitation: suspend () -> InvitationImportOutcome,
    complete: (InvitationImportOutcome) -> Unit,
) {
    currentCoroutineContext().ensureActive()
    val outcome = try {
        importInvitation()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        InvitationImportOutcome(admitted = false)
    }
    currentCoroutineContext().ensureActive()
    complete(outcome)
}
