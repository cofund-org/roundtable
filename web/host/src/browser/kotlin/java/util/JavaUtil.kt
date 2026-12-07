/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.util

import org.roundtable.hostRandomBytes

// See java/io/JavaIo.kt.

/** A random (version 4) identifier in the JVM's text form. */
class UUID private constructor(private val bytes: ByteArray) {
    companion object {
        fun randomUUID(): UUID {
            val bytes = ByteArray(16).also(::hostRandomBytes)
            bytes[6] = ((bytes[6].toInt() and 0x0f) or 0x40).toByte()
            bytes[8] = ((bytes[8].toInt() and 0x3f) or 0x80).toByte()
            return UUID(bytes)
        }
    }
    override fun toString(): String {
        val hex = bytes.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}"
    }
    override fun equals(other: Any?): Boolean = other is UUID && other.bytes.contentEquals(bytes)
    override fun hashCode(): Int = bytes.contentHashCode()
}

/**
 * An insertion-ordered map which, with [accessOrder], moves an entry to the end whenever it is
 * read or written: the JVM class the shared host uses to keep its most recently used entries.
 */
class LinkedHashMap<K, V>(initialCapacity: Int = 16, loadFactor: Float = 0.75f, private val accessOrder: Boolean = false) :
    AbstractMutableMap<K, V>() {
    private val entriesInOrder = kotlin.collections.LinkedHashMap<K, V>(initialCapacity, loadFactor)
    override val entries: MutableSet<MutableMap.MutableEntry<K, V>> get() = entriesInOrder.entries
    override val size: Int get() = entriesInOrder.size
    override fun containsKey(key: K): Boolean = entriesInOrder.containsKey(key)
    override fun get(key: K): V? {
        if (!accessOrder || !entriesInOrder.containsKey(key)) return entriesInOrder[key]
        @Suppress("UNCHECKED_CAST") val value = entriesInOrder.remove(key) as V
        entriesInOrder[key] = value
        return value
    }
    override fun put(key: K, value: V): V? {
        val previous = if (accessOrder && entriesInOrder.containsKey(key)) entriesInOrder.remove(key) else entriesInOrder[key]
        entriesInOrder[key] = value
        return previous
    }
    override fun remove(key: K): V? = entriesInOrder.remove(key)
    override fun clear() = entriesInOrder.clear()
}
