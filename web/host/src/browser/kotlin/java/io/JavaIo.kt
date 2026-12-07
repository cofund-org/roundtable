/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.io

import org.roundtable.HostFs

// The shared host's stores are written against the JVM's file classes. In the browser these are
// small classes of the same names over the engine's file helper (HostFs), each with the members
// the shared code uses and the JVM's behaviour for them (apps/roundtable-host/README.md).

open class IOException(message: String? = null, cause: Throwable? = null) : Exception(message, cause)
class EOFException(message: String? = null) : IOException(message)
class FileNotFoundException(message: String? = null) : IOException(message)

/** A path in the wallet's browser storage. Every path there is absolute; there are no links. */
class File(pathname: String) : Comparable<File> {
    val path: String = pathname.split('/').filter { it.isNotEmpty() }.joinToString("/", prefix = if (pathname.startsWith("/")) "/" else "")
    /** As on the JVM, a missing parent leaves the child path as it is. */
    constructor(parent: File?, child: String) : this(if (parent == null) child else parent.path + "/" + child)
    constructor(parent: String, child: String) : this("$parent/$child")

    val name: String get() = path.substringAfterLast('/')
    val parent: String? get() = when {
        '/' !in path || path == "/" -> null
        else -> path.substringBeforeLast('/').ifEmpty { "/" }
    }
    val parentFile: File? get() = parent?.let(::File)
    val absolutePath: String get() = path
    val absoluteFile: File get() = this
    val canonicalPath: String get() {
        val parts = ArrayList<String>()
        for (part in path.split('/')) when (part) { "", "." -> {}; ".." -> if (parts.isNotEmpty()) parts.removeAt(parts.size - 1); else -> parts.add(part) }
        return "/" + parts.joinToString("/")
    }
    val canonicalFile: File get() = File(canonicalPath)
    val isFile: Boolean get() = HostFs.stat(path)?.directory == false
    val isDirectory: Boolean get() = HostFs.stat(path)?.directory == true

    fun exists(): Boolean = HostFs.stat(path) != null
    fun length(): Long = HostFs.stat(path)?.takeIf { !it.directory }?.size ?: 0
    fun lastModified(): Long = HostFs.stat(path)?.modifiedMillis ?: 0
    fun toPath(): java.nio.file.Path = java.nio.file.Path(path)
    fun resolve(relative: String): File = File(this, relative)
    fun delete(): Boolean = try { HostFs.remove(path); true } catch (_: IOException) { false }
    fun mkdir(): Boolean = try { HostFs.mkdir(path); true } catch (_: IOException) { false }
    fun mkdirs(): Boolean {
        if (exists()) return false
        parentFile?.let { if (!it.exists()) it.mkdirs() }
        return mkdir()
    }
    fun list(): Array<String>? = if (!isDirectory) null else HostFs.list(path).map { it.first }.toTypedArray()
    fun listFiles(): Array<File>? = list()?.map { File(this, it) }?.toTypedArray()
    fun renameTo(destination: File): Boolean =
        try { HostFs.rename(path, destination.path, false); true } catch (_: IOException) { false }
    fun deleteRecursively(): Boolean {
        var deleted = true
        if (isDirectory) for (child in listFiles().orEmpty()) deleted = child.deleteRecursively() && deleted
        return (delete() || !exists()) && deleted
    }

    fun readBytes(): ByteArray {
        val handle = HostFs.open(path, create = false, createNew = false, truncate = false)
        try {
            val size = HostFs.size(handle)
            if (size > Int.MAX_VALUE) throw IOException("$path is too large")
            val bytes = HostFs.read(handle, size.toInt(), 0)
            if (bytes.size.toLong() != size) throw IOException("$path changed while it was read")
            return bytes
        } finally { HostFs.close(handle) }
    }
    fun writeBytes(bytes: ByteArray) {
        val handle = HostFs.open(path, create = true, createNew = false, truncate = true)
        try {
            var written = 0
            while (written < bytes.size) written += HostFs.write(handle, bytes, written, bytes.size - written, written.toLong())
        } finally { HostFs.close(handle) }
    }
    fun readText(charset: java.nio.charset.Charset = java.nio.charset.StandardCharsets.UTF_8): String =
        org.roundtable.String(readBytes(), charset)
    fun writeText(text: String) = writeBytes(text.encodeToByteArray())
    /** The file's lines; a final line ending adds no empty line. */
    fun readLines(): List<String> = readText().let { text ->
        if (text.isEmpty()) emptyList() else text.removeSuffix("\n").split("\n").map { it.removeSuffix("\r") }
    }
    /** The path with `.` and `..` resolved, without asking the storage. */
    fun normalize(): File = canonicalFile

    override fun compareTo(other: File): Int = path.compareTo(other.path)
    override fun equals(other: Any?): Boolean = other is File && other.path == path
    override fun hashCode(): Int = path.hashCode()
    override fun toString(): String = path
}

abstract class InputStream : AutoCloseable {
    /** The next byte as 0..255, or -1 at the end. */
    abstract fun read(): Int
    open fun read(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size): Int {
        if (length == 0) return 0
        var count = 0
        while (count < length) { val next = read(); if (next < 0) break; bytes[offset + count++] = next.toByte() }
        return if (count == 0) -1 else count
    }
    open fun available(): Int = 0
    override fun close() = Unit
}

abstract class OutputStream : AutoCloseable {
    abstract fun write(value: Int)
    open fun write(bytes: ByteArray) = write(bytes, 0, bytes.size)
    open fun write(bytes: ByteArray, offset: Int, length: Int) { for (i in offset until offset + length) write(bytes[i].toInt()) }
    open fun flush() = Unit
    override fun close() = Unit
}

class ByteArrayInputStream(private val bytes: ByteArray) : InputStream() {
    private var position = 0
    override fun read(): Int = if (position < bytes.size) bytes[position++].toInt() and 0xff else -1
    override fun available(): Int = bytes.size - position
}

class ByteArrayOutputStream(size: Int = 32) : OutputStream() {
    private var bytes = ByteArray(maxOf(size, 16))
    private var count = 0
    override fun write(value: Int) {
        if (count == bytes.size) bytes = bytes.copyOf(bytes.size * 2)
        bytes[count++] = value.toByte()
    }
    fun size(): Int = count
    fun toByteArray(): ByteArray = bytes.copyOf(count)
}

/** Big-endian values, as the JVM writes them. */
class DataOutputStream(private val out: OutputStream) : OutputStream() {
    override fun write(value: Int) = out.write(value)
    fun writeBoolean(value: Boolean) = out.write(if (value) 1 else 0)
    fun writeByte(value: Int) = out.write(value)
    fun writeShort(value: Int) { out.write(value ushr 8); out.write(value) }
    fun writeInt(value: Int) { for (shift in 24 downTo 0 step 8) out.write(value ushr shift) }
    fun writeLong(value: Long) { for (shift in 56 downTo 0 step 8) out.write((value ushr shift).toInt()) }
    override fun flush() = out.flush()
    override fun close() = out.close()
}

/** Big-endian values, as the JVM reads them; reading past the end is an [EOFException]. */
class DataInputStream(private val input: InputStream) : InputStream() {
    override fun read(): Int = input.read()
    override fun available(): Int = input.available()
    private fun next(): Int = input.read().also { if (it < 0) throw EOFException() }
    fun readBoolean(): Boolean = next() != 0
    fun readByte(): Byte = next().toByte()
    fun readUnsignedByte(): Int = next()
    fun readShort(): Short = ((next() shl 8) or next()).toShort()
    fun readInt(): Int = (next() shl 24) or (next() shl 16) or (next() shl 8) or next()
    fun readLong(): Long = (readInt().toLong() shl 32) or (readInt().toLong() and 0xffffffffL)
    fun readFully(bytes: ByteArray) = readFully(bytes, 0, bytes.size)
    fun readFully(bytes: ByteArray, offset: Int, length: Int) { for (i in offset until offset + length) bytes[i] = next().toByte() }
    override fun close() = input.close()
}

class FileDescriptor internal constructor(private val handle: Int) {
    fun sync() = HostFs.flush(handle)
}

/** A file opened for reading and writing, with a position, as the stores use it to write a new file. */
class RandomAccessFile(file: File, mode: String) : AutoCloseable {
    private val handle = HostFs.open(file.path, create = 'w' in mode, createNew = false, truncate = false)
    private var position = 0L
    val fd = FileDescriptor(handle)
    fun write(bytes: ByteArray) {
        var written = 0
        while (written < bytes.size) written += HostFs.write(handle, bytes, written, bytes.size - written, position + written)
        position += bytes.size
    }
    fun length(): Long = HostFs.size(handle)
    override fun close() = HostFs.close(handle)
}
