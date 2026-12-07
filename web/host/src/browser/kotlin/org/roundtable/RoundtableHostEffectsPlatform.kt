/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

// The browser side of the host's storage effects (RoundtableHostEffects.kt). The worker has one
// thread and its file calls block, so an effect runs when it is submitted and is finished when
// `submit` returns.

internal object RoundtableHostEffects : RoundtableHostEffectDispatcher {
    override fun submit(effect: () -> Unit): Boolean { effect(); return true }
}

/** A time bound by the worker's monotonic clock. */
internal fun nativeRoundtableHostBudget(millis: Long): RoundtableHostBudget {
    val deadline = hostMonotonicNanos() + millis * 1_000_000
    return RoundtableHostBudget { hostMonotonicNanos() >= deadline }
}
