/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.nio.file

import java.io.File
import java.io.IOException
import java.nio.file.attribute.FileAttribute
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.attribute.UserPrincipal
import org.roundtable.HostFs

// See java/io/JavaIo.kt: the JVM's file calls the shared host's stores use, over the engine's
// file helper. A move replaces its target in one step, as the helper's rename does (kill-tested
// in piece 3). A folder needs no flush of its own: the helper's create, remove and rename are
// each durable when they return.

interface OpenOption
interface CopyOption
enum class LinkOption : OpenOption, CopyOption { NOFOLLOW_LINKS }
enum class StandardOpenOption : OpenOption { READ, WRITE, APPEND, TRUNCATE_EXISTING, CREATE, CREATE_NEW, SYNC, DSYNC }
enum class StandardCopyOption : CopyOption { REPLACE_EXISTING, COPY_ATTRIBUTES, ATOMIC_MOVE }

open class FileSystemException(val file: String?, reason: String? = null) : IOException(listOfNotNull(file, reason).joinToString(": "))
class NoSuchFileException(file: String?) : FileSystemException(file)
class FileAlreadyExistsException(file: String?) : FileSystemException(file)
class DirectoryNotEmptyException(file: String?) : FileSystemException(file)
class NotDirectoryException(file: String?) : FileSystemException(file)

class Path internal constructor(private val file: File) {
    constructor(path: String) : this(File(path))
    fun toFile(): File = file
    val fileName: Path get() = Path(file.name)
    val parent: Path? get() = file.parentFile?.let(::Path)
    fun resolve(other: String): Path = Path(File(file, other))
    /** The path with `.` and `..` resolved, without asking the storage. */
    fun normalize(): Path = Path(file.canonicalFile)
    override fun equals(other: Any?): Boolean = other is Path && other.file == file
    override fun hashCode(): Int = file.hashCode()
    override fun toString(): String = file.path
}

class DirectoryStream<T> internal constructor(private val entries: List<T>) : Iterable<T>, AutoCloseable {
    override fun iterator(): Iterator<T> = entries.iterator()
    override fun close() = Unit
}

object Files {
    private val ORIGIN = UserPrincipal("origin")
    private val FOLDER_MODE = PosixFilePermissions.fromString("rwx------")
    private val FILE_MODE = PosixFilePermissions.fromString("rw-------")
    private fun stat(path: Path): HostFs.Stat = HostFs.stat(path.toString()) ?: throw NoSuchFileException(path.toString())

    fun exists(path: Path, vararg options: LinkOption): Boolean = HostFs.stat(path.toString()) != null
    fun isDirectory(path: Path, vararg options: LinkOption): Boolean = HostFs.stat(path.toString())?.directory == true
    fun isRegularFile(path: Path, vararg options: LinkOption): Boolean = HostFs.stat(path.toString())?.directory == false
    fun isSymbolicLink(path: Path): Boolean = false
    fun size(path: Path): Long = stat(path).size
    fun getLastModifiedTime(path: Path, vararg options: LinkOption): FileTime = FileTime(stat(path).modifiedMillis)
    fun getOwner(path: Path, vararg options: LinkOption): UserPrincipal { stat(path); return ORIGIN }
    fun getPosixFilePermissions(path: Path, vararg options: LinkOption): Set<PosixFilePermission> =
        if (stat(path).directory) FOLDER_MODE else FILE_MODE
    fun setPosixFilePermissions(path: Path, permissions: Set<PosixFilePermission>): Path { stat(path); return path }
    /** Only the link count is asked for: an entry in an origin's storage has exactly one name. */
    fun getAttribute(path: Path, attribute: String, vararg options: LinkOption): Any {
        stat(path)
        require(attribute == "unix:nlink") { "Unsupported attribute" }
        return 1
    }

    fun createDirectory(path: Path, vararg attributes: FileAttribute<*>): Path { HostFs.mkdir(path.toString()); return path }
    fun createDirectories(path: Path, vararg attributes: FileAttribute<*>): Path {
        if (!isDirectory(path)) { path.parent?.let { createDirectories(it) }; createDirectory(path) }
        return path
    }
    fun createFile(path: Path, vararg attributes: FileAttribute<*>): Path {
        HostFs.close(HostFs.open(path.toString(), create = false, createNew = true, truncate = false))
        return path
    }
    fun delete(path: Path) = HostFs.remove(path.toString())
    fun deleteIfExists(path: Path): Boolean = try { HostFs.remove(path.toString()); true } catch (_: NoSuchFileException) { false }
    fun move(source: Path, target: Path, vararg options: CopyOption): Path {
        HostFs.rename(source.toString(), target.toString(), noReplace = StandardCopyOption.REPLACE_EXISTING !in options)
        return target
    }
    fun newDirectoryStream(path: Path): DirectoryStream<Path> {
        if (!stat(path).directory) throw NotDirectoryException(path.toString())
        return DirectoryStream(HostFs.list(path.toString()).map { path.resolve(it.first) })
    }
    fun readAllBytes(path: Path): ByteArray = path.toFile().readBytes()
    @Suppress("UNCHECKED_CAST", "UNUSED_PARAMETER")
    fun <A : Any> readAttributes(path: Path, type: java.nio.file.attribute.ClassToken<A>, vararg options: LinkOption): A =
        stat(path).let { java.nio.file.attribute.BasicFileAttributes(it.directory, it.size, it.id, it.modifiedMillis) as A }
    /** A new, empty file with a random name in [directory]. */
    fun createTempFile(directory: Path, prefix: String?, suffix: String?, vararg attributes: FileAttribute<*>): Path {
        while (true) {
            val random = ByteArray(8).also { org.roundtable.hostRandomBytes(it) }.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
            val path = directory.resolve((prefix ?: "") + random + (suffix ?: ".tmp"))
            try { return createFile(path) } catch (_: FileAlreadyExistsException) { }
        }
    }
    fun write(path: Path, bytes: ByteArray, vararg options: OpenOption): Path {
        val handle = HostFs.open(path.toString(),
            create = options.isEmpty() || StandardOpenOption.CREATE in options,
            createNew = StandardOpenOption.CREATE_NEW in options,
            truncate = options.isEmpty() || StandardOpenOption.TRUNCATE_EXISTING in options)
        try {
            var written = 0
            while (written < bytes.size) written += HostFs.write(handle, bytes, written, bytes.size - written, written.toLong())
            if (StandardOpenOption.SYNC in options || StandardOpenOption.DSYNC in options) HostFs.flush(handle)
        } finally { HostFs.close(handle) }
        return path
    }
}
