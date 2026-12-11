/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.engine

// Wallet handles and wire types used by the browser worker.

enum class BrowserExecutionStatus { CANCELED, DEADLINE, DEFERRED, LIMITED, NEEDS_RECONCILE }

/**
 * The engine's failure, in the binding's own closed categories. In the browser the engine answers
 * a request with a fault reply; the browser session raises it as this type, so the shared code
 * handles one failure type on every platform.
 */
sealed class BrowserException(private val text: String) : Exception() {
    override val message: String get() = text
    class InvalidInput(val details: String) : BrowserException("details=$details")
    class Database(val details: String) : BrowserException("details=$details")
    class Protocol(val details: String) : BrowserException("details=$details")
    class UnsupportedProfile(val profile: String, val capability: String) : BrowserException("profile=$profile, capability=$capability")
    class Signing(val details: String) : BrowserException("details=$details")
    class Electrum(val details: String) : BrowserException("details=$details")
    class Execution(val status: BrowserExecutionStatus, val details: String) : BrowserException("status=$status, details=$details")
    class Internal(val details: String) : BrowserException("details=$details")
    class RecoveryCustodyMismatch(val details: String) : BrowserException("details=$details")
    class WrongRoundtableFile(val foundTable: Boolean) : BrowserException("foundTable=$foundTable")
}

enum class BrowserTableWalletKind { SCRIPT_MULTISIG, MUSIG2, FROST, POST_QUANTUM }

/** Told when a relay has work for the host. */
interface BrowserTableRelayWakeListener {
    fun onRelayWork(ownerEpoch: ULong, revision: ULong)
}

/**
 * A subscription to the engine's relay wake. The browser's engine does not signal one yet: the
 * host's loops find relay work on their own schedule, as before any wake existed.
 */
class BrowserTableRelayWakeSubscription(val epoch: ULong, val listener: BrowserTableRelayWakeListener) : AutoCloseable {
    fun unsubscribe() = Unit
    override fun close() = Unit
}


/**
 * One request's lifetime: an optional time bound from when it is made, ended early by
 * `revoke` or `close`. In the browser the bound is the worker's monotonic clock.
 */
class BrowserExecutionHandle(timeoutMs: ULong?) : AutoCloseable {
    private val deadline = timeoutMs?.let { org.roundtable.hostMonotonicNanos() + it.toLong() * 1_000_000 }
    private var ended = false
    fun isCurrent(): Boolean = !ended && (deadline == null || org.roundtable.hostMonotonicNanos() < deadline)
    /** What is left of the bound, for the engine's own job; nothing if there is no bound. */
    internal fun remainingMillis(): ULong? = deadline?.let {
        if (ended) 0uL else ((it - org.roundtable.hostMonotonicNanos()) / 1_000_000).coerceAtLeast(0).toULong()
    }
    fun revoke() { ended = true }
    override fun close() { ended = true }
}

/** A time allowance that only runs down, and can be split among several tables. */
class BrowserElapsedBudget private constructor(private val deadline: Long) : AutoCloseable {
    constructor(millis: ULong) : this(org.roundtable.hostMonotonicNanos() + millis.toLong() * 1_000_000)
    fun remainingMillis(): ULong = ((deadline - org.roundtable.hostMonotonicNanos()) / 1_000_000).coerceAtLeast(0).toULong()
    fun isExpired(): Boolean = remainingMillis() == 0uL
    /** An equal share of what remains, measured from now. */
    fun shareRemaining(parts: UInt): BrowserElapsedBudget {
        require(parts > 0u)
        return BrowserElapsedBudget(remainingMillis() / parts)
    }
    override fun close() = Unit
}

enum class BrowserTableTableHome { EMPTY, UNCOMMITTED, TABLE }
