/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.security

import org.roundtable.hostRandomBytes
import org.roundtable.hostSha256

// See java/io/JavaIo.kt.

class NoSuchAlgorithmException(message: String) : Exception(message)

/** SHA-256 only: the one digest the shared host asks for. */
class MessageDigest private constructor() {
    private var pending = ByteArray(0)
    companion object {
        fun getInstance(algorithm: String): MessageDigest {
            if (algorithm != "SHA-256") throw NoSuchAlgorithmException(algorithm)
            return MessageDigest()
        }
        /** Compares every byte whatever the first difference, as the JVM's does for equal lengths. */
        fun isEqual(a: ByteArray?, b: ByteArray?): Boolean {
            if (a == null || b == null) return a === b
            if (a.size != b.size) return false
            var difference = 0
            for (i in a.indices) difference = difference or (a[i].toInt() xor b[i].toInt())
            return difference == 0
        }
    }
    fun update(input: ByteArray) { pending += input }
    fun update(input: Byte) { pending += input }
    fun reset() { pending = ByteArray(0) }
    fun digest(): ByteArray = hostSha256(pending).also { reset() }
    fun digest(input: ByteArray): ByteArray { update(input); return digest() }
}

class SecureRandom {
    fun nextBytes(bytes: ByteArray) = hostRandomBytes(bytes)
    fun nextLong(): Long = ByteArray(8).also(::hostRandomBytes).fold(0L) { value, byte -> (value shl 8) or (byte.toLong() and 0xff) }
}
