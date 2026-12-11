/*
 * Copyright 2026 RoundTable Contributors.
 * Licensed under the MIT License.
 */
package org.roundtable

internal const val ROUNDTABLE_SECRET_VAULT_MAX_PLAINTEXT_BYTES = 1024 * 1024
internal const val ROUNDTABLE_SECRET_VAULT_NONCE_BYTES = 12
internal const val ROUNDTABLE_SECRET_VAULT_TAG_BYTES = 16

internal enum class RoundtableBitcoinNetwork(val wireName: String) {
    Signet("signet"),
    Mutinynet("mutinynet"),
    /** Shrincsnet's custom Signet, for Post-quantum tables only (design §6.2). */
    Shrincsnet("shrincsnet"),
    Regtest("regtest"),
}

internal class RoundtableSecretPurpose private constructor(
    val wireName: String,
    val fileName: String,
) {
    override fun equals(other: Any?) = other is RoundtableSecretPurpose && wireName == other.wireName && fileName == other.fileName
    override fun hashCode() = 31 * wireName.hashCode() + fileName.hashCode()
    companion object {
        val RuntimeCustody = RoundtableSecretPurpose("runtime-custody", "runtime-custody.vault")

        val InvitationDecisionCustody = RoundtableSecretPurpose("invitation-decisions", "invitation-decisions.vault")
        fun runtimeAttempt(id: String): RoundtableSecretPurpose {
            require(Regex("[a-f0-9]{64}").matches(id))
            return RoundtableSecretPurpose("runtime-attempt-$id", "runtime-attempt-$id.vault")
        }
        fun runtimeTable(id: String): RoundtableSecretPurpose {
            require(Regex("[a-f0-9]{64}").matches(id))
            return RoundtableSecretPurpose("runtime-table-$id", "runtime-table-$id.vault")
        }
    }
}

/** Non-secret context authenticated alongside a secret-vault ciphertext. */
internal class RoundtableSecretVaultScope(
    val applicationId: String,
    val bitcoinNetwork: RoundtableBitcoinNetwork,
    val purpose: RoundtableSecretPurpose,
) {
    init {
        require(APPLICATION_ID.matches(applicationId)) {
            "Application ID is not valid secret-vault context"
        }
    }

    fun associatedData(): ByteArray {
        // The application ID pattern and both wire names are ASCII, so UTF-8 is their ASCII.
        val applicationIdBytes = applicationId.encodeToByteArray()
        val networkBytes = bitcoinNetwork.wireName.encodeToByteArray()
        val purposeBytes = purpose.wireName.encodeToByteArray()
        require(applicationIdBytes.size <= MAX_CONTEXT_COMPONENT_BYTES)
        require(networkBytes.size <= MAX_CONTEXT_COMPONENT_BYTES)
        require(purposeBytes.size <= MAX_CONTEXT_COMPONENT_BYTES)

        return BigEndianWriter(
            AAD_DOMAIN.size +
                1 +
                2 + applicationIdBytes.size +
                2 + networkBytes.size +
                2 + purposeBytes.size,
        ).apply {
            put(AAD_DOMAIN)
            put(AAD_VERSION)
            putLengthPrefixed(applicationIdBytes)
            putLengthPrefixed(networkBytes)
            putLengthPrefixed(purposeBytes)
        }.array()
    }

    private fun BigEndianWriter.putLengthPrefixed(value: ByteArray) {
        putShort(value.size)
        put(value)
    }

    private companion object {
        const val MAX_CONTEXT_COMPONENT_BYTES = 0xffff
        val APPLICATION_ID = Regex("[A-Za-z][A-Za-z0-9_.]{0,254}")
        val AAD_DOMAIN = "bitcoin-mdk/roundtable/secret-vault".encodeToByteArray()
        const val AAD_VERSION: Byte = 1
    }
}

/**
 * The only accepted on-disk envelope. It intentionally carries no mutable or
 * unauthenticated metadata; application, network, and purpose live in AAD.
 */
internal class RoundtableSecretVaultEnvelope private constructor(
    val nonce: ByteArray,
    val ciphertextAndTag: ByteArray,
) {
    fun encode(): ByteArray {
        validateParts(nonce, ciphertextAndTag)
        return BigEndianWriter(HEADER_BYTES + nonce.size + ciphertextAndTag.size)
            .apply {
                put(MAGIC)
                put(VERSION)
                put(ALGORITHM_AES_256_GCM)
                put(NONCE_LENGTH)
                put(TAG_LENGTH)
                putInt(ciphertextAndTag.size)
                put(nonce)
                put(ciphertextAndTag)
            }.array()
    }

    companion object {
        private val MAGIC = byteArrayOf(
            'R'.code.toByte(),
            'T'.code.toByte(),
            'S'.code.toByte(),
            'V'.code.toByte(),
            'L'.code.toByte(),
            'T'.code.toByte(),
            0,
            0,
        )
        private const val VERSION: Byte = 1
        private const val ALGORITHM_AES_256_GCM: Byte = 1
        private const val NONCE_LENGTH: Byte = ROUNDTABLE_SECRET_VAULT_NONCE_BYTES.toByte()
        private const val TAG_LENGTH: Byte = ROUNDTABLE_SECRET_VAULT_TAG_BYTES.toByte()
        private const val HEADER_BYTES = 8 + 1 + 1 + 1 + 1 + 4
        const val MAX_ENVELOPE_BYTES =
            HEADER_BYTES +
                ROUNDTABLE_SECRET_VAULT_NONCE_BYTES +
                ROUNDTABLE_SECRET_VAULT_MAX_PLAINTEXT_BYTES +
                ROUNDTABLE_SECRET_VAULT_TAG_BYTES
        const val MIN_ENVELOPE_BYTES =
            HEADER_BYTES + ROUNDTABLE_SECRET_VAULT_NONCE_BYTES + ROUNDTABLE_SECRET_VAULT_TAG_BYTES + 1

        fun create(nonce: ByteArray, ciphertextAndTag: ByteArray): RoundtableSecretVaultEnvelope {
            validateParts(nonce, ciphertextAndTag)
            return RoundtableSecretVaultEnvelope(nonce.copyOf(), ciphertextAndTag.copyOf())
        }

        fun decode(encoded: ByteArray): RoundtableSecretVaultEnvelope {
            if (encoded.size !in MIN_ENVELOPE_BYTES..MAX_ENVELOPE_BYTES) {
                throw RoundtableSecretVaultInvalidEnvelopeException()
            }
            val input = BigEndianReader(encoded)
            val magic = ByteArray(MAGIC.size)
            input.get(magic)
            if (!magic.contentEquals(MAGIC) ||
                input.get() != VERSION ||
                input.get() != ALGORITHM_AES_256_GCM ||
                input.get() != NONCE_LENGTH ||
                input.get() != TAG_LENGTH
            ) {
                throw RoundtableSecretVaultInvalidEnvelopeException()
            }
            val ciphertextLength = input.int()
            if (ciphertextLength !in (ROUNDTABLE_SECRET_VAULT_TAG_BYTES + 1)..
                (ROUNDTABLE_SECRET_VAULT_MAX_PLAINTEXT_BYTES + ROUNDTABLE_SECRET_VAULT_TAG_BYTES) ||
                input.remaining() != ROUNDTABLE_SECRET_VAULT_NONCE_BYTES + ciphertextLength
            ) {
                throw RoundtableSecretVaultInvalidEnvelopeException()
            }
            val nonce = ByteArray(ROUNDTABLE_SECRET_VAULT_NONCE_BYTES)
            val ciphertextAndTag = ByteArray(ciphertextLength)
            input.get(nonce)
            input.get(ciphertextAndTag)
            return RoundtableSecretVaultEnvelope(nonce, ciphertextAndTag)
        }

        private fun validateParts(nonce: ByteArray, ciphertextAndTag: ByteArray) {
            if (nonce.size != ROUNDTABLE_SECRET_VAULT_NONCE_BYTES ||
                ciphertextAndTag.size !in (ROUNDTABLE_SECRET_VAULT_TAG_BYTES + 1)..
                (ROUNDTABLE_SECRET_VAULT_MAX_PLAINTEXT_BYTES + ROUNDTABLE_SECRET_VAULT_TAG_BYTES)
            ) {
                throw RoundtableSecretVaultInvalidEnvelopeException()
            }
        }
    }
}

/** A fixed-size big-endian writer: the part of `java.nio.ByteBuffer` the envelope used. */
private class BigEndianWriter(size: Int) {
    private val bytes = ByteArray(size)
    private var position = 0
    fun put(value: Byte) { bytes[position++] = value }
    fun put(value: ByteArray) { value.copyInto(bytes, position); position += value.size }
    /** The low 16 bits, as `putShort(value.toShort())` wrote them. */
    fun putShort(value: Int) { put((value ushr 8).toByte()); put(value.toByte()) }
    fun putInt(value: Int) { putShort(value ushr 16); putShort(value) }
    fun array(): ByteArray { check(position == bytes.size); return bytes }
}

/** A big-endian reader that, like `java.nio.ByteBuffer`, fails on reading past the end. */
private class BigEndianReader(private val bytes: ByteArray) {
    private var position = 0
    fun get(): Byte { if (position >= bytes.size) throw IndexOutOfBoundsException(); return bytes[position++] }
    fun get(into: ByteArray) {
        if (into.size > remaining()) throw IndexOutOfBoundsException()
        bytes.copyInto(into, 0, position, position + into.size); position += into.size
    }
    fun int(): Int = (0 until 4).fold(0) { value, _ -> (value shl 8) or (get().toInt() and 0xff) }
    fun remaining(): Int = bytes.size - position
}

internal inline fun withZeroizedSecretBytes(
    size: Int,
    operation: (ByteArray) -> Unit,
) {
    require(size in 1..ROUNDTABLE_SECRET_VAULT_MAX_PLAINTEXT_BYTES)
    val secret = ByteArray(size)
    try {
        operation(secret)
    } finally {
        secret.fill(0)
    }
}

internal sealed class RoundtableSecretVaultException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

internal class RoundtableSecretVaultAlreadyExistsException :
    RoundtableSecretVaultException("RoundTable secret vault already exists")

internal class RoundtableSecretVaultMissingException :
    RoundtableSecretVaultException("RoundTable secret vault does not exist")

internal class RoundtableSecretVaultAuthenticationException(cause: Throwable? = null) :
    RoundtableSecretVaultException("RoundTable secret vault authentication failed", cause)

internal class RoundtableSecretVaultInvalidEnvelopeException(cause: Throwable? = null) :
    RoundtableSecretVaultException("RoundTable secret vault envelope is invalid", cause)

internal class RoundtableSecretVaultKeyException(cause: Throwable? = null) :
    RoundtableSecretVaultException("RoundTable secret-vault key is unavailable", cause)

internal class RoundtableSecretVaultStorageException(cause: Throwable? = null) :
    RoundtableSecretVaultException("RoundTable secret-vault storage operation failed", cause)
