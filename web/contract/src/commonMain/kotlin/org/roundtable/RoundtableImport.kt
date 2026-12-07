/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable

/** Observations about this attempt, never permission to retry or sign. */
enum class RoundtableImportOutcome { NOT_STARTED, MAY_HAVE_STARTED, COMPLETED }

interface RoundtableImportJob<T : Any> : RoundtableRetainedJob<T> {
    fun outcome(): RoundtableImportOutcome
}

/** Keep the original catalogue reservation and dispose any undelivered owner. */
suspend fun <T : Any> awaitRoundtableImport(job: RoundtableImportJob<T>, discard: (T) -> Unit): T =
    awaitRoundtableRetainedJob(job, discard)
