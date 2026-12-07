/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** A terminal nullable value is distinct from a pending poll. */
data class RoundtableQueryReply<T : Any>(val operationId: String, val value: T?)
interface RoundtableQueryJob<T : Any> : RoundtableRetainedJob<RoundtableQueryReply<T>>

/** Await one original query. Discard any live owner that cannot be delivered. */
suspend fun <T : Any> awaitRoundtableQuery(
    operationId: String,
    job: RoundtableQueryJob<T>,
    discard: (T) -> Unit = {},
): T? {
    val reply = awaitRoundtableRetainedJob(job) { it.value?.let(discard) }
    if (reply.operationId != operationId) {
        reply.value?.let(discard)
        error("Query reply identity mismatch")
    }
    return reply.value
}
