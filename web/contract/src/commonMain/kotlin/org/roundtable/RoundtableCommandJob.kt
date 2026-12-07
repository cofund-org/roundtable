/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Saved facts are values, not live reviews or permission to invoke again. */
interface RoundtableCommandJob : RoundtableRetainedJob<RoundtableSessionCommandOutcome>

suspend fun awaitRoundtableCommand(
    operationId: String,
    job: RoundtableCommandJob,
    beforeFirstPoll: suspend () -> Unit = {},
): RoundtableSessionCommandOutcome {
    // The host must construct the dormant job before the durable correlation
    // wait. Its original native deadline/permission cannot be recaptured afterward.
    var polling = false
    try {
        currentCoroutineContext().ensureActive()
        beforeFirstPoll()
        currentCoroutineContext().ensureActive()
        polling = true
        val outcome = awaitRoundtableRetainedJob(job) { /* Saved facts need no owner disposal. */ }
        check(outcome.operationId == operationId) { "Command outcome identity mismatch" }
        return outcome
    } finally {
        // A failed/canceled correlation write never polls the dormant command.
        // Once polling begins the shared awaiter alone cancels, drains and closes it.
        if (!polling) { try { job.cancel() } finally { job.close() } }
    }
}
