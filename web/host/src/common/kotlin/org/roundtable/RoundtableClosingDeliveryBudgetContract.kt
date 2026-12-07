/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** One optional public-delivery allocation. It cannot authorize an owner or
 * stop mandatory cleanup. Children retain the parent's original clock origin.
 */
internal interface RoundtableClosingDeliveryBudget : AutoCloseable {
    val allocationMillis: Long
    fun remainingMillis(): Long
    fun shareRemaining(tables: Int): RoundtableClosingDeliveryBudget
}

internal fun RoundtableClosingDeliveryBudget?.remainingOrZero(): Long =
    if (this == null) 0 else runCatching { remainingMillis().coerceIn(0, 12_000) }.getOrDefault(0)
