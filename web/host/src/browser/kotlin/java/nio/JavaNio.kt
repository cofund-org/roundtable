/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.nio

// See java/io/JavaIo.kt: the JVM names the shared host uses, for the browser.

class BufferUnderflowException : RuntimeException()
class BufferOverflowException : RuntimeException()

/** A heap buffer, big-endian, with the JVM's position and limit rules. */
class ByteBuffer private constructor(private val bytes: ByteArray) {
    private var position = 0
    private var limit = bytes.size
    companion object {
        fun wrap(bytes: ByteArray): ByteBuffer = ByteBuffer(bytes)
        fun allocate(capacity: Int): ByteBuffer = ByteBuffer(ByteArray(capacity))
    }
    fun array(): ByteArray = bytes
    fun capacity(): Int = bytes.size
    fun position(): Int = position
    fun position(newPosition: Int): ByteBuffer { require(newPosition in 0..limit); position = newPosition; return this }
    fun limit(): Int = limit
    fun limit(newLimit: Int): ByteBuffer { require(newLimit in 0..bytes.size); limit = newLimit; if (position > limit) position = limit; return this }
    fun remaining(): Int = limit - position
    fun hasRemaining(): Boolean = position < limit
    fun flip(): ByteBuffer { limit = position; position = 0; return this }
    fun clear(): ByteBuffer { position = 0; limit = bytes.size; return this }
    fun rewind(): ByteBuffer { position = 0; return this }

    fun get(): Byte { if (position >= limit) throw BufferUnderflowException(); return bytes[position++] }
    fun get(into: ByteArray): ByteBuffer {
        if (into.size > remaining()) throw BufferUnderflowException()
        bytes.copyInto(into, 0, position, position + into.size); position += into.size; return this
    }
    fun put(value: Byte): ByteBuffer { if (position >= limit) throw BufferOverflowException(); bytes[position++] = value; return this }
    fun put(from: ByteArray): ByteBuffer = put(from, 0, from.size)
    fun put(from: ByteArray, offset: Int, length: Int): ByteBuffer {
        if (length > remaining()) throw BufferOverflowException()
        from.copyInto(bytes, position, offset, offset + length); position += length; return this
    }
    fun putShort(value: Short): ByteBuffer = put((value.toInt() ushr 8).toByte()).put(value.toByte())
    fun putInt(value: Int): ByteBuffer { for (shift in 24 downTo 0 step 8) put((value ushr shift).toByte()); return this }
    fun putLong(value: Long): ByteBuffer { for (shift in 56 downTo 0 step 8) put((value ushr shift).toByte()); return this }
    fun getShort(): Short = (((get().toInt() and 0xff) shl 8) or (get().toInt() and 0xff)).toShort()
    fun getInt(): Int = (0 until 4).fold(0) { value, _ -> (value shl 8) or (get().toInt() and 0xff) }
    fun getLong(): Long = (0 until 8).fold(0L) { value, _ -> (value shl 8) or (get().toLong() and 0xff) }
}
