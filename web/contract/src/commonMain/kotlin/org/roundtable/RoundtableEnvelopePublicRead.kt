/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.*
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.items
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.record
import org.roundtable.EnvelopeJson.malformed

/** Public observations only; original native verification and lifetime still apply. */
enum class RoundtablePublicRead {
    DESCRIPTORS, AGREEMENT, DIAGNOSTICS;
    fun matches(result: RoundtablePublicReadResult): Boolean = when (this) {
        DESCRIPTORS -> result is RoundtablePublicReadResult.Descriptors
        AGREEMENT -> result is RoundtablePublicReadResult.Agreement
        DIAGNOSTICS -> result is RoundtablePublicReadResult.Diagnostics
    }
}
sealed interface RoundtablePublicReadResult {
    data class Descriptors(val descriptors: RoundtableSessionPublicDescriptors) : RoundtablePublicReadResult
    class Agreement(bytes: ByteArray?) : RoundtablePublicReadResult {
        private val saved = bytes?.copyOf()
        val bytes: ByteArray? get() = saved?.copyOf()
    }
    data class Diagnostics(val diagnostics: RoundtableInvitationDiagnostics) : RoundtablePublicReadResult
}
internal object RoundtableEnvelopePublicRead {
    const val MAX_AGREEMENT_BYTES = 65536
    private const val CHUNK_BYTES = 2048
    fun readAction(value: JsonElement): RoundtablePublicRead {
        val kind = if (value is JsonPrimitive) text(value) else variant(value).let { (name, data) ->
            if (data != JsonNull) malformed()
            name
        }
        return when (kind) {
            "PublicDescriptors" -> RoundtablePublicRead.DESCRIPTORS
            "PublicAgreement" -> RoundtablePublicRead.AGREEMENT
            "InvitationDiagnostics" -> RoundtablePublicRead.DIAGNOSTICS
            else -> malformed()
        }
    }
    fun writeAction(value: RoundtablePublicRead, b: Budget): JsonElement = text(when (value) {
        RoundtablePublicRead.DESCRIPTORS -> "PublicDescriptors"
        RoundtablePublicRead.AGREEMENT -> "PublicAgreement"
        RoundtablePublicRead.DIAGNOSTICS -> "InvitationDiagnostics"
    }, b)

    // Chunking is framing within one reply, never pagination or another read.
    // Empty bytes and absence remain distinct; this does not verify an agreement.
    private fun readBytes(value: JsonElement): ByteArray {
        val chunks = items(value).map(::text)
        if (chunks.size > MAX_AGREEMENT_BYTES / CHUNK_BYTES) malformed()
        chunks.forEachIndexed { i, s ->
            if (s.isEmpty() || s.length > 2 * CHUNK_BYTES || s.length % 2 != 0 ||
                (i + 1 < chunks.size && s.length != 2 * CHUNK_BYTES) ||
                s.any { it !in '0'..'9' && it !in 'a'..'f' }) malformed()
        }
        val bytes = ByteArray(chunks.sumOf { it.length / 2 })
        var at = 0
        for (s in chunks) for (i in s.indices step 2) {
            bytes[at++] = ((s[i].digitToInt(16) shl 4) or s[i + 1].digitToInt(16)).toByte()
        }
        return bytes
    }
    private fun writeBytes(bytes: ByteArray, b: Budget): JsonElement {
        if (bytes.size > MAX_AGREEMENT_BYTES) malformed()
        val hex = "0123456789abcdef"
        return items((bytes.indices step CHUNK_BYTES).toList(), b) { start ->
            text(buildString {
                for (i in start until minOf(start + CHUNK_BYTES, bytes.size)) {
                    val n = bytes[i].toInt() and 255
                    append(hex[n ushr 4]); append(hex[n and 15])
                }
            }, b)
        }
    }
    fun readResult(value: JsonElement): RoundtablePublicReadResult {
        val (kind, data) = variant(value)
        return when (kind) {
            "Descriptors" -> {
                val v = fields(data, "external_descriptor", "external_checksum", "internal_descriptor", "internal_checksum")
                RoundtablePublicReadResult.Descriptors(RoundtableSessionPublicDescriptors(
                    text(v.getValue("external_descriptor")), text(v.getValue("external_checksum")),
                    text(v.getValue("internal_descriptor")), text(v.getValue("internal_checksum"))))
            }
            "Agreement" -> RoundtablePublicReadResult.Agreement(optional(fields(data, "bytes").getValue("bytes"), ::readBytes))
            "Diagnostics" -> RoundtablePublicReadResult.Diagnostics(RoundtableEnvelopeScreen.readDiagnostics(fields(data, "diagnostics").getValue("diagnostics")))
            else -> malformed()
        }
    }
    fun writeResult(value: RoundtablePublicReadResult, b: Budget): JsonElement = when (value) {
        is RoundtablePublicReadResult.Descriptors -> value.descriptors.let {
            record(b, "Descriptors" to record(b,
                "external_descriptor" to text(it.externalDescriptor, b), "external_checksum" to text(it.externalChecksum, b),
                "internal_descriptor" to text(it.internalDescriptor, b), "internal_checksum" to text(it.internalChecksum, b)))
        }
        is RoundtablePublicReadResult.Agreement -> record(b, "Agreement" to record(b, "bytes" to optional(value.bytes, b) { writeBytes(it, b) }))
        is RoundtablePublicReadResult.Diagnostics -> record(b, "Diagnostics" to record(b, "diagnostics" to RoundtableEnvelopeScreen.writeDiagnostics(value.diagnostics, b)))
    }
}
