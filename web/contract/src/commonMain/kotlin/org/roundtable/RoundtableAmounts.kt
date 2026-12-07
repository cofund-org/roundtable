/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** U+2212 MINUS SIGN — the design (and the tests) use it for debits, never a hyphen. */
const val MINUS_SIGN: Char = '−'

/** `fmt(n)`: `1,250,000` with U+002C separators; negatives carry [MINUS_SIGN]. */
fun formatSats(sats: Long): String {
    val digits = if (sats < 0) sats.toString().removePrefix("-") else sats.toString()
    val grouped = StringBuilder(digits.length + digits.length / 3)
    digits.forEachIndexed { index, ch ->
        val remaining = digits.length - index
        if (index > 0 && remaining % 3 == 0) grouped.append(',')
        grouped.append(ch)
    }
    return if (sats < 0) "$MINUS_SIGN$grouped" else grouped.toString()
}
