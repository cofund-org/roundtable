/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.nio.channels

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.NoSuchFileException
import java.nio.file.OpenOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.FileAttribute
import org.roundtable.HostFs

// See java/io/JavaIo.kt.

class ClosedChannelException : IOException()

/** The exclusive lock on a channel's file, held until released or the channel closes. */
class FileLock internal constructor(private val channel: FileChannel, private val id: Int) : AutoCloseable {
    var isValid: Boolean = true
        private set
    fun release() { if (isValid) { isValid = false; HostFs.unlock(id); channel.released(this) } }
    override fun close() = release()
}

/**
 * An open file, with the JVM's position rules. A folder can be opened for reading too, as the
 * stores do to flush one after a change; in the browser that flush has nothing left to do.
 */
class FileChannel private constructor(private val path: String, private val handle: Int?) : AutoCloseable {
    private var position = 0L
    private var open = true
    private val locks = ArrayList<FileLock>()

    companion object {
        fun open(path: Path, vararg options: OpenOption): FileChannel = open(path, options.toSet())
        fun open(path: Path, options: Set<OpenOption>, vararg attributes: FileAttribute<*>): FileChannel {
            val name = path.toString()
            if (HostFs.stat(name)?.directory == true) return FileChannel(name, null)
            return FileChannel(name, HostFs.open(name,
                create = StandardOpenOption.CREATE in options,
                createNew = StandardOpenOption.CREATE_NEW in options,
                truncate = StandardOpenOption.TRUNCATE_EXISTING in options))
        }
    }

    private fun file(): Int { if (!open) throw ClosedChannelException(); return handle ?: throw IOException("$path is a folder") }
    fun isOpen(): Boolean = open
    fun size(): Long = HostFs.size(file())
    fun position(): Long = position
    fun position(newPosition: Long): FileChannel { require(newPosition >= 0); position = newPosition; return this }

    /** Bytes read into the buffer, or -1 at the end of the file. */
    fun read(destination: ByteBuffer): Int {
        val handle = file()
        if (!destination.hasRemaining()) return 0
        val bytes = HostFs.read(handle, destination.remaining(), position)
        if (bytes.isEmpty()) return -1
        destination.put(bytes)
        position += bytes.size
        return bytes.size
    }
    fun write(source: ByteBuffer): Int {
        val handle = file()
        if (!source.hasRemaining()) return 0
        val written = HostFs.write(handle, source.array(), source.position(), source.remaining(), position)
        source.position(source.position() + written)
        position += written
        return written
    }
    fun force(metaData: Boolean) { if (!open) throw ClosedChannelException(); handle?.let(HostFs::flush) }

    /** The file's exclusive lock, or null while another holder has it. */
    fun tryLock(): FileLock? {
        file()
        return HostFs.lock(path)?.let { FileLock(this, it).also(locks::add) }
    }
    internal fun released(lock: FileLock) { locks.remove(lock) }

    override fun close() {
        if (!open) return
        open = false
        locks.toList().forEach(FileLock::release)
        handle?.let(HostFs::close)
    }
}
