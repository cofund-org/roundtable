/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Canonical scalar rules for the future worker bridge. This does not install a bridge or signer. */
object RoundtableBridgeValues {
    /** Reject numbers, signs, whitespace, exponents, leading zeros and overflow; never round. */
    fun unsigned64(value: Any?): ULong? {
        val text = value as? String ?: return null
        if (text.isEmpty() || text.length > 20 || (text.length > 1 && text[0] == '0')) return null
        if (text.any { it !in '0'..'9' }) return null
        return text.toULongOrNull()
    }

    fun decimal(value: ULong): String = value.toString()

    /** Exact wallet deltas, including Long.MIN_VALUE; never take the absolute value first. */
    fun signed64(value: Any?): Long? {
        val text = value as? String ?: return null
        if (text.isEmpty() || text.length > 20) return null
        val start = if (text[0] == '-') 1 else 0
        if (start == text.length) return null
        if (text[start] == '0' && (start != 0 || text.length != 1)) return null
        for (index in start until text.length) if (text[index] !in '0'..'9') return null
        return text.toLongOrNull()
    }

    fun decimal(value: Long): String = value.toString()

    /** Exact public transaction identifier; decoding cannot normalize a different spelling. */
    fun transactionId(value: Any?): String? = (value as? String)?.takeIf { text ->
        text.length == 64 && text.all { it in '0'..'9' || it in 'a'..'f' }
    }

    /** Preserve the native operation ID's existing 1–128 ASCII-byte bound without normalization. */
    fun operationId(value: Any?): String? = (value as? String)?.takeIf { text ->
        text.length in 1..128 && text.all { it.code <= 127 }
    }
}
