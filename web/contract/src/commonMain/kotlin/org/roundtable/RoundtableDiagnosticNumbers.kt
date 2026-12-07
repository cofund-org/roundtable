/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Diagnostics use exact unsigned native values; date libraries have smaller
 * domains. Outside years 1970–9999, display exact Unix milliseconds instead of
 * narrowing to a signed or floating-point calendar value. The filter accepts
 * that same decimal form so even an outlying timestamp remains queryable.
 */
const val MAX_DEVELOPER_LOG_DATE_CHARS = 64

fun formatDeveloperLogMillis(value: ULong, formatUtc: (Long) -> String): String =
    if (value <= 253402300799999uL) formatUtc(value.toLong()) else value.toString()

fun parseDeveloperLogTime(value: String, parseUtc: (String) -> ULong): ULong {
    require(value.length <= MAX_DEVELOPER_LOG_DATE_CHARS)
    val input = value.trim()
    require(input.isNotEmpty())
    return if (input.all { it in '0'..'9' }) requireNotNull(input.toULongOrNull())
        else parseUtc(input)
}

/** Preserve the original truncation of sub-millisecond fractions, with checked
 * arithmetic before multiplying a parsed, nonnegative Unix-seconds value.
 */
fun developerLogEpochMillis(seconds: ULong, nanos: UInt): ULong {
    require(nanos < 1_000_000_000u)
    val fraction = (nanos / 1_000_000u).toULong()
    require(seconds <= (ULong.MAX_VALUE - fraction) / 1_000u)
    return seconds * 1_000u + fraction
}
