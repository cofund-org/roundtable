/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import org.roundtable.engine.BrowserElapsedBudget

internal class NativeRoundtableClosingDeliveryBudget private constructor(
    val native: BrowserElapsedBudget,
    override val allocationMillis: Long,
) : RoundtableClosingDeliveryBudget {
    constructor(millis: Long) : this(BrowserElapsedBudget(millis.coerceIn(0, 12_000).toULong()), millis.coerceIn(0, 12_000))
    override fun remainingMillis() = native.remainingMillis().toLong()
    override fun shareRemaining(tables: Int): RoundtableClosingDeliveryBudget {
        require(tables > 0)
        val child = native.shareRemaining(tables.toUInt())
        try { return NativeRoundtableClosingDeliveryBudget(child, child.remainingMillis().toLong()) }
        catch (failure: Throwable) {
            try { child.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
            throw failure
        }
    }
    override fun close() = native.close()
}
