/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.nio.file.attribute.ClassToken

/** The JVM's clock calls, under the name the shared host uses. */
internal object System {
    fun currentTimeMillis(): Long = hostEpochMillis()
    fun nanoTime(): Long = hostMonotonicNanos()
    /** A worker has no environment variables. */
    @Suppress("UNUSED_PARAMETER")
    fun getenv(name: String): String? = null
    val err = ErrorStream()
}

/**
 * The JVM's blocking pause, under the name the shared host uses. A worker has one thread and no
 * blocking sleep; nothing in the browser pauses this way (its waits are coroutine delays), so
 * this only watches the clock until the time has passed.
 */
internal object Thread {
    fun sleep(millis: Long) {
        val until = hostMonotonicNanos() + millis * 1_000_000
        while (hostMonotonicNanos() < until) { /* watch the clock */ }
    }
}

/** The worker's console. */
internal class ErrorStream {
    fun println(line: Any?) = kotlin.io.println(line)
}

/** One frame of a stack trace. The browser gives no structured trace, so there are none. */
internal class StackTraceElement private constructor(val fileName: String?, val lineNumber: Int)
internal val Throwable.stackTrace: Array<StackTraceElement> get() = emptyArray()

/** The JVM's overflow-checked arithmetic, under the name the shared host uses. */
internal object Math {
    fun addExact(a: Long, b: Long): Long {
        val sum = a + b
        if (((a xor sum) and (b xor sum)) < 0) throw ArithmeticException("long overflow")
        return sum
    }
    fun addExact(a: Int, b: Int): Int {
        val sum = a + b
        if (((a xor sum) and (b xor sum)) < 0) throw ArithmeticException("integer overflow")
        return sum
    }
    fun max(a: Long, b: Long): Long = maxOf(a, b)
    fun min(a: Long, b: Long): Long = minOf(a, b)
    fun max(a: Int, b: Int): Int = maxOf(a, b)
    fun min(a: Int, b: Int): Int = minOf(a, b)
}

/** The JVM's named encodings, under the name the shared host uses. */
internal object Charsets {
    val UTF_8 = java.nio.charset.StandardCharsets.UTF_8
    val US_ASCII = java.nio.charset.StandardCharsets.US_ASCII
    val ISO_8859_1 = java.nio.charset.StandardCharsets.ISO_8859_1
}

/** As on the JVM: a character the encoding cannot carry becomes `?`. */
internal fun String.toByteArray(charset: java.nio.charset.Charset = Charsets.UTF_8): ByteArray = when (charset) {
    Charsets.UTF_8 -> encodeToByteArray()
    else -> { val limit = if (charset === Charsets.US_ASCII) 0x80 else 0x100
        ByteArray(length) { index -> this[index].code.let { if (it < limit) it else '?'.code }.toByte() } }
}

/** As on the JVM: a byte the encoding does not define becomes U+FFFD. */
internal fun String(bytes: ByteArray, charset: java.nio.charset.Charset = Charsets.UTF_8): String = when (charset) {
    Charsets.UTF_8 -> bytes.decodeToString()
    else -> { val limit = if (charset === Charsets.US_ASCII) 0x80 else 0x100
        buildString(bytes.size) { for (byte in bytes) (byte.toInt() and 0xff).let { append(if (it < limit) it.toChar() else '\uFFFD') } } }
}

internal fun ByteArray.toString(charset: java.nio.charset.Charset): String = String(this, charset)

/**
 * The few `String.format` patterns the shared host uses: `%s`, `%d` and `%x`, with an optional
 * zero-padded width. A negative `%x` value prints its two's complement at the value's own width,
 * as on the JVM (a byte of -1 is `ff`).
 */
internal fun String.format(vararg args: Any?): String {
    var next = 0
    return Regex("%(0?)(\\d*)([sdx%])").replace(this) { match ->
        val (zero, width, kind) = match.destructured
        if (kind == "%") return@replace "%"
        val arg = args[next++]
        val text = when (kind) {
            "x" -> when (arg) {
                is Byte -> (arg.toInt() and 0xff).toString(16)
                is Short -> (arg.toInt() and 0xffff).toString(16)
                is Int -> arg.toUInt().toString(16)
                is Long -> arg.toULong().toString(16)
                else -> throw IllegalArgumentException("%x needs an integer")
            }
            "d" -> when (arg) { is Byte, is Short, is Int, is Long -> arg.toString(); else -> throw IllegalArgumentException("%d needs an integer") }
            else -> arg.toString()
        }
        if (width.isEmpty()) text else text.padStart(width.toInt(), if (zero == "0") '0' else ' ')
    }
}

internal class SecurityException(message: String? = null) : RuntimeException(message)

/** `Type::class.java`, for the JVM calls that take a class token. */
internal val <T : Any> kotlin.reflect.KClass<T>.java: ClassToken<T> get() = ClassToken(this)

/** The JVM map's `replaceAll`: each value replaced by the function of its key and value. */
internal inline fun <K, V> MutableMap<K, V>.replaceAll(transform: (K, V) -> V) {
    for (entry in entries) entry.setValue(transform(entry.key, entry.value))
}
