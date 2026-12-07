/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.util.concurrent

// JVM names the shared host uses; see atomic/Atomics.kt.

class TimeoutException(message: String? = null) : Exception(message) {
    private var chained: Throwable? = null
    override val cause: Throwable? get() = chained
    fun initCause(cause: Throwable?): Throwable { chained = cause; return this }
}

enum class TimeUnit(private val nanos: Long) {
    NANOSECONDS(1), MICROSECONDS(1_000), MILLISECONDS(1_000_000), SECONDS(1_000_000_000);
    fun toNanos(duration: Long): Long = duration * nanos
    fun toMillis(duration: Long): Long = duration * nanos / 1_000_000
    fun toSeconds(duration: Long): Long = duration * nanos / 1_000_000_000
}
