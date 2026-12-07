/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable

import kotlin.contracts.ExperimentalContracts
import kotlin.contracts.InvocationKind
import kotlin.contracts.contract
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers

// The browser side of the shared host's platform seams (README.md). The JVM side is in
// src/jvm under the same names, or is Kotlin's own declaration of that name.

// Locks. The browser runs the host on one thread, its worker, and no critical section spans a
// suspension point (the JVM forbids that too), so a critical section needs no lock there. These
// keep the shared code's `synchronized`, `@Synchronized` and `@Volatile`; on the JVM the same
// names are Kotlin's own.

@OptIn(ExperimentalContracts::class)
internal inline fun <R> synchronized(@Suppress("UNUSED_PARAMETER") lock: Any, block: () -> R): R {
    contract { callsInPlace(block, InvocationKind.EXACTLY_ONCE) }
    return block()
}

@Target(AnnotationTarget.FUNCTION, AnnotationTarget.PROPERTY_GETTER, AnnotationTarget.PROPERTY_SETTER)
internal annotation class Synchronized

@Target(AnnotationTarget.FIELD)
internal annotation class Volatile

/** Blocking file and native work. The worker has one thread, so it is the default dispatcher. */
internal val hostIoDispatcher: CoroutineDispatcher get() = Dispatchers.Default

/** A file or directory the host owns: the browser's `java.io.File` (src/browser/kotlin/java/io). */
internal typealias HostFile = java.io.File

private fun dateNow(): Double = js("Date.now()")

/** Wall-clock time, in milliseconds since the Unix epoch. */
internal fun hostEpochMillis(): Long = dateNow().toLong()

private fun performanceNow(): Double = js("performance.now()")

/** A monotonic clock in nanoseconds, for measuring elapsed time only. */
internal fun hostMonotonicNanos(): Long = (performanceNow() * 1_000_000.0).toLong()

/** SHA-256 of [bytes]. The browser's own digest is asynchronous, so this is the plain Kotlin one. */
internal fun hostSha256(bytes: ByteArray): ByteArray = portableSha256(bytes)

private fun randomByteValues(count: Int): JsAny = js("crypto.getRandomValues(new Uint8Array(count))")
private fun byteValue(values: JsAny, index: Int): Int = js("values[index]")

/** Fills [bytes] from the browser's secure random source. */
internal fun hostRandomBytes(bytes: ByteArray) {
    // The browser fills at most 65,536 bytes a call.
    var at = 0
    while (at < bytes.size) {
        val count = minOf(bytes.size - at, 65_536)
        val values = randomByteValues(count)
        for (i in 0 until count) bytes[at + i] = byteValue(values, i).toByte()
        at += count
    }
}
