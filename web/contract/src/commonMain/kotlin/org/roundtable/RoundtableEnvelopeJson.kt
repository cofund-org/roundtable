/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.*

/** Closed errors: parser input, paths and remote text are never attached as a cause. */
enum class RoundtableEnvelopeError { SIZE, MALFORMED, VERSION, IDENTITY, CORRELATION, RETIRED, CONSUMED, CAPACITY, EXHAUSTED }
class RoundtableEnvelopeException(val reason: RoundtableEnvelopeError) :
    IllegalArgumentException("Application message rejected: ${reason.name}")

/** Internal JSON mechanics, shared by explicit command mappings and generated projection mappings. */
internal object EnvelopeJson {
    const val MAX_STRING = 4096
    const val MAX_ITEMS = 256
    const val MAX_DEPTH = 24
    const val MAX_NODES = 32768
    fun malformed(): Nothing = throw RoundtableEnvelopeException(RoundtableEnvelopeError.MALFORMED)
    fun size(): Nothing = throw RoundtableEnvelopeException(RoundtableEnvelopeError.SIZE)
    fun identity(): Nothing = throw RoundtableEnvelopeException(RoundtableEnvelopeError.IDENTITY)

    fun parse(bytes: ByteArray, limit: Int): JsonElement {
        if (bytes.isEmpty() || bytes.size > limit) size()
        val source = try { bytes.decodeToString(throwOnInvalidSequence = true) }
        catch (_: CharacterCodingException) { malformed() }
        preflight(source)
        return parseJson(source)
    }
    private fun parseJson(source: String): JsonElement = try { Json.parseToJsonElement(source) }
    catch (_: SerializationException) { malformed() }
    catch (_: IllegalArgumentException) { malformed() }

    /** Runs before constructing a JSON tree or wallet objects. Keys are compared after unescaping. */
    internal fun preflight(source: String) { Scan(source).run() }
    private class Scan(val s: String) {
        var at = 0
        var nodes = 0
        fun run() { value(0); space(); if (at != s.length) malformed() }
        fun space() { while (at < s.length && s[at] in " \t\r\n") at++ }
        fun take(c: Char): Boolean {
            space()
            if (at < s.length && s[at] == c) { at++; return true }
            return false
        }
        fun require(c: Char) { if (!take(c)) malformed() }
        fun value(depth: Int) {
            if (depth > MAX_DEPTH || ++nodes > MAX_NODES) malformed()
            space()
            if (at == s.length) malformed()
            when (s[at]) {
                '"' -> string(MAX_STRING)
                '{' -> {
                    at++
                    val keys = mutableSetOf<String>()
                    if (!take('}')) {
                        do {
                            space()
                            if (keys.size == 64 || !keys.add(string(128))) malformed()
                            require(':'); value(depth + 1)
                        } while (take(','))
                        require('}')
                    }
                }
                '[' -> {
                    at++
                    var count = 0
                    if (!take(']')) {
                        do {
                            if (++count > MAX_ITEMS) malformed()
                            value(depth + 1)
                        } while (take(','))
                        require(']')
                    }
                }
                't' -> literal("true")
                'f' -> literal("false")
                'n' -> literal("null")
                in '0'..'9' -> {
                    val start = at++
                    while (at < s.length && s[at] in '0'..'9') at++
                    if (at - start > 10 || (at - start > 1 && s[start] == '0') ||
                        s.substring(start, at).toUIntOrNull() == null) malformed()
                }
                else -> malformed()
            }
        }
        fun literal(value: String) {
            if (!s.startsWith(value, at)) malformed()
            at += value.length
        }
        fun string(limit: Int): String {
            if (at == s.length || s[at] != '"') malformed()
            val start = at++
            while (at < s.length) {
                // Even a maximally escaped string is bounded before substring/JSON allocation.
                if (at - start > 6 * limit + 1) malformed()
                val c = s[at++]
                if (c == '"') {
                    val decoded = (parseJson(s.substring(start, at)) as? JsonPrimitive)?.content ?: malformed()
                    stringBytes(decoded, limit)
                    return decoded
                }
                if (c.code < 32) malformed()
                if (c == '\\') {
                    if (at == s.length) malformed()
                    when (s[at++]) {
                        '"', '\\', '/', 'b', 'f', 'n', 'r', 't' -> Unit
                        'u' -> repeat(4) {
                            if (at == s.length || s[at++] !in "0123456789abcdefABCDEF") malformed()
                        }
                        else -> malformed()
                    }
                }
            }
            malformed()
        }
    }

    /** Validate Unicode and count UTF-8/JSON bytes without allocating an encoded copy. */
    private fun stringBytes(value: String, limit: Int): Pair<Int, Int> {
        if (value.length > limit) malformed()
        var utf8 = 0
        var json = 2
        var i = 0
        while (i < value.length) {
            val c = value[i++]
            val bytes = when {
                c.isHighSurrogate() -> {
                    if (i == value.length || !value[i++].isLowSurrogate()) malformed()
                    4
                }
                c.isLowSurrogate() -> malformed()
                c.code < 0x80 -> 1
                c.code < 0x800 -> 2
                else -> 3
            }
            utf8 += bytes
            if (utf8 > limit) malformed()
            json += when (c) {
                '"', '\\', '\b', '\u000c', '\n', '\r', '\t' -> 2
                else -> if (c.code < 32) 6 else bytes
            }
        }
        return utf8 to json
    }

    /** Counts before retaining each bounded piece. This is not a heap-size guarantee. */
    class Budget(private val limit: Int) {
        var bytes = 0; private set
        private var nodes = 0
        fun add(count: Int, node: Boolean = true) {
            if (count > limit - bytes) size()
            bytes += count
            if (node && ++nodes > MAX_NODES) malformed()
        }
    }
    fun finish(value: JsonElement, limit: Int): ByteArray {
        val result = value.toString().encodeToByteArray()
        if (result.size > limit) size()
        preflight(result.decodeToString())
        return result
    }
    fun fields(value: JsonElement, vararg expected: String): JsonObject {
        val obj = value as? JsonObject ?: malformed()
        if (obj.size != expected.size || expected.any { it !in obj }) malformed()
        return obj
    }
    fun variant(value: JsonElement): Pair<String, JsonElement> {
        val obj = value as? JsonObject ?: malformed()
        if (obj.size != 1) malformed()
        return obj.entries.single().let { it.key to it.value }
    }
    fun text(value: JsonElement): String = (value as? JsonPrimitive)?.takeIf { it.isString }?.content ?: malformed()
    fun bool(value: JsonElement): Boolean {
        val v = value as? JsonPrimitive ?: malformed()
        if (v.isString) malformed()
        return when (v.content) { "true" -> true; "false" -> false; else -> malformed() }
    }
    fun u32(value: JsonElement): UInt {
        val v = value as? JsonPrimitive ?: malformed()
        if (v.isString || v.content.isEmpty() || v.content.any { it !in '0'..'9' } ||
            (v.content.length > 1 && v.content[0] == '0')) malformed()
        return v.content.toUIntOrNull() ?: malformed()
    }
    fun u8(value: JsonElement): UByte = u32(value).let { if (it > UByte.MAX_VALUE.toUInt()) malformed(); it.toUByte() }
    fun u16(value: JsonElement): UShort = u32(value).let { if (it > UShort.MAX_VALUE.toUInt()) malformed(); it.toUShort() }
    fun u64(value: JsonElement): ULong = RoundtableBridgeValues.unsigned64(text(value)) ?: malformed()
    fun i64(value: JsonElement): Long = RoundtableBridgeValues.signed64(text(value)) ?: malformed()
    fun <T> optional(value: JsonElement, read: (JsonElement) -> T): T? = if (value == JsonNull) null else read(value)
    fun items(value: JsonElement): JsonArray = (value as? JsonArray)?.takeIf { it.size <= MAX_ITEMS } ?: malformed()

    fun text(value: String, b: Budget): JsonElement { b.add(stringBytes(value, MAX_STRING).second); return JsonPrimitive(value) }
    fun bool(value: Boolean, b: Budget): JsonElement { b.add(if (value) 4 else 5); return JsonPrimitive(value) }
    fun u32(value: UInt, b: Budget): JsonElement { b.add(value.toString().length); return JsonPrimitive(value.toLong()) }
    fun u8(value: UByte, b: Budget): JsonElement = u32(value.toUInt(), b)
    fun u16(value: UShort, b: Budget): JsonElement = u32(value.toUInt(), b)
    fun u64(value: ULong, b: Budget): JsonElement = text(value.toString(), b)
    fun i64(value: Long, b: Budget): JsonElement = text(value.toString(), b)
    fun <T> optional(value: T?, b: Budget, write: (T) -> JsonElement): JsonElement = if (value == null) {
        b.add(4); JsonNull
    } else write(value)
    fun <T> items(value: List<T>, b: Budget, write: (T) -> JsonElement): JsonElement {
        if (value.size > MAX_ITEMS) malformed()
        b.add(2 + (value.size - 1).coerceAtLeast(0))
        return JsonArray(value.map(write))
    }
    fun record(b: Budget, vararg fields: Pair<String, JsonElement>): JsonElement {
        if (fields.size > 64) malformed()
        b.add(2 + (fields.size - 1).coerceAtLeast(0))
        val map = linkedMapOf<String, JsonElement>()
        for ((key, value) in fields) {
            b.add(stringBytes(key, 128).second + 1, node = false)
            if (map.put(key, value) != null) malformed()
        }
        return JsonObject(map)
    }
}
