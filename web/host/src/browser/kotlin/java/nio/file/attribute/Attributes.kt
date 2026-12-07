/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.nio.file.attribute

// See java/io/JavaIo.kt. A browser origin's private storage has no owners, modes or links: every
// entry is this origin's alone. So an entry reports the owner-only mode of its kind, and the one
// owner. The shared code's privacy checks hold there by construction.

interface FileAttribute<T> { fun value(): T }

enum class PosixFilePermission {
    OWNER_READ, OWNER_WRITE, OWNER_EXECUTE, GROUP_READ, GROUP_WRITE, GROUP_EXECUTE, OTHERS_READ, OTHERS_WRITE, OTHERS_EXECUTE,
}

object PosixFilePermissions {
    /** `rwxr-x---` and the like, as the JVM parses it. */
    fun fromString(permissions: String): Set<PosixFilePermission> {
        require(permissions.length == 9) { "Invalid mode" }
        val all = PosixFilePermission.entries
        return permissions.mapIndexedNotNull { index, char ->
            when (char) { "rwxrwxrwx"[index] -> all[index]; '-' -> null; else -> throw IllegalArgumentException("Invalid mode") }
        }.toSet()
    }
    fun asFileAttribute(permissions: Set<PosixFilePermission>): FileAttribute<Set<PosixFilePermission>> =
        object : FileAttribute<Set<PosixFilePermission>> { override fun value() = permissions }
}

/** The origin: the only owner its storage has. */
class UserPrincipal internal constructor(val name: String) {
    override fun equals(other: Any?): Boolean = other is UserPrincipal && other.name == name
    override fun hashCode(): Int = name.hashCode()
}

class FileTime internal constructor(private val millis: Long) : Comparable<FileTime> {
    fun toMillis(): Long = millis
    override fun compareTo(other: FileTime): Int = millis.compareTo(other.millis)
}

/** What one entry is, read once. Its key identifies the entry while this worker runs. */
class BasicFileAttributes internal constructor(val isDirectory: Boolean, private val bytes: Long, private val key: Any, private val modified: Long) {
    val isRegularFile: Boolean get() = !isDirectory
    val isSymbolicLink: Boolean get() = false
    fun size(): Long = bytes
    fun fileKey(): Any = key
    fun lastModifiedTime(): FileTime = FileTime(modified)
}

/** A class token, as `Type::class.java` gives one on the JVM. */
class ClassToken<T : Any>(val kotlin: kotlin.reflect.KClass<T>)
