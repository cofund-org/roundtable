/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(ExperimentalAtomicApi::class)
package org.roundtable

import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/** One duplicated host descriptor. Duplication pins the file identity; it does
 * not grant concurrent access to shared offsets/status flags. The caller keeps
 * the original source exclusively lent until the native job has drained.
 */
internal class RoundtableOwnedDescriptor(
    private val captured: Int,
    private val release: (Int) -> Unit,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)
    val descriptor: Int get() { check(!closed.load()) { "The captured descriptor is closed" }; return captured }
    // Never retry a failed close: the OS may already have reused that number.
    override fun close() { if (closed.compareAndSet(false, true)) release(captured) }
}
