/*
 * Copyright 2026 Bitcoin MDK contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package org.roundtable

import java.io.File
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID

/*
 * The private invitation-artifact stores. Both take the directory they own as a constructor
 * argument and speak only java.io/java.nio, so they are shared source: the platform decides WHERE
 * the directory lives (RoundtableStorage on Android, DesktopRoundtableStorage on the desktop) and
 * these classes enforce the same 0600 regular-file contract over it on either host.
 */

internal class InvitationImportStore(
    directory: File,
    private val cleanupFileOps: InvitationImportCleanupFileOps =
        SystemInvitationImportCleanupFileOps,
    private val beforeAllocation: () -> Unit = {},
    private val beforeDeletion: () -> Unit = {},
) {
    private val artifacts = InvitationExportStore(directory)

    fun createEmptyArtifact(): File { beforeAllocation(); return artifacts.createEmptyArtifact() }

    fun deleteOwned(artifact: File): Boolean { beforeDeletion(); return artifacts.deleteOwned(artifact) }

    fun isPrivateRegularArtifact(artifact: File): Boolean =
        artifacts.isPrivateRegularArtifact(artifact)

    fun isEmpty(): Boolean = artifacts.isEmpty()

    /** A staged provider attachment has no recovery authority and never survives startup. */
    fun clear() {
        val directory = artifacts.directory()
        val candidates = cleanupFileOps.listFiles(directory)
            ?: throw IOException("Could not enumerate private invitation import artifacts")
        candidates
            .filter { it.name.endsWith(ROUNDTABLE_INVITATION_FILE_SUFFIX) }
            .forEach { candidate ->
                if (!artifacts.owns(candidate) || !cleanupFileOps.delete(candidate)) {
                    throw IOException("Could not remove private invitation import artifact")
                }
            }
        val remaining = cleanupFileOps.listFiles(directory)
            ?: throw IOException("Could not verify private invitation import cleanup")
        if (remaining.any { it.name.endsWith(ROUNDTABLE_INVITATION_FILE_SUFFIX) }) {
            throw IOException("Private invitation import artifact survived cleanup")
        }
    }
}

internal interface InvitationImportCleanupFileOps {
    fun listFiles(directory: File): Array<File>?

    fun delete(artifact: File): Boolean
}

private object SystemInvitationImportCleanupFileOps : InvitationImportCleanupFileOps {
    override fun listFiles(directory: File): Array<File>? = directory.listFiles()

    override fun delete(artifact: File): Boolean = !artifact.exists() || artifact.delete()
}

internal enum class InvitationExportCleanupProblem { ENUMERATION, OVERFLOW, INSPECTION, UNLINK }

/** Carries no filename or URI into logs while preserving the failed cleanup phase. */
internal class InvitationExportCleanupException(
    val problem: InvitationExportCleanupProblem,
) : IOException("Private invitation export cleanup failed: ${problem.name.lowercase()}")

internal interface InvitationExportCleanupFileOps {
    fun listFiles(directory: File): Array<File>?
    fun delete(artifact: File): Boolean
}

internal object SystemInvitationExportCleanupFileOps : InvitationExportCleanupFileOps {
    override fun listFiles(directory: File): Array<File>? = directory.listFiles()

    override fun delete(artifact: File): Boolean =
        runCatching { Files.deleteIfExists(artifact.toPath()); true }.getOrDefault(false)
}

internal class InvitationExportStore(
    private val directory: File,
    private val cleanupFileOps: InvitationExportCleanupFileOps = SystemInvitationExportCleanupFileOps,
) {
    private val canonicalDirectory: File = directory.canonicalFile

    fun createEmptyArtifact(): File {
        repeat(4) {
            val candidate = File(
                canonicalDirectory,
                "roundtable-invitation-${UUID.randomUUID()}$ROUNDTABLE_INVITATION_FILE_SUFFIX",
            )
            try {
                val path = Files.createFile(
                    candidate.toPath(),
                    PosixFilePermissions.asFileAttribute(PRIVATE_FILE_PERMISSIONS),
                )
                Files.setPosixFilePermissions(path, PRIVATE_FILE_PERMISSIONS)
                if (!isPrivateRegularArtifact(candidate)) {
                    Files.deleteIfExists(path)
                    throw IOException("Invitation handoff attachment is not a private regular file")
                }
                return candidate
            } catch (_: FileAlreadyExistsException) {
                // The name is random; retry a bounded number of times.
            } catch (error: IOException) {
                runCatching { Files.deleteIfExists(candidate.toPath()) }
                throw IOException("Could not allocate private invitation handoff attachment", error)
            } catch (error: UnsupportedOperationException) {
                runCatching { Files.deleteIfExists(candidate.toPath()) }
                throw IOException("Invitation handoff storage does not support POSIX permissions", error)
            } catch (error: SecurityException) {
                runCatching { Files.deleteIfExists(candidate.toPath()) }
                throw IOException("Invitation handoff attachment permissions could not be verified", error)
            }
        }
        throw IOException("Could not allocate invitation handoff attachment")
    }

    fun deleteOwned(artifact: File): Boolean {
        if (!owns(artifact)) return false
        return runCatching {
            cleanupFileOps.delete(artifact) && !Files.exists(artifact.toPath(), LinkOption.NOFOLLOW_LINKS)
        }.getOrDefault(false)
    }

    fun pruneOlderThan(cutoffMillis: Long) {
        val listed = listedArtifacts()
        var failedUnlink = false
        listed.files.forEach { candidate ->
            if (!owns(candidate)) return@forEach
            if (modifiedAt(candidate)?.let { it < cutoffMillis } == true && !deleteOwned(candidate)) {
                failedUnlink = true
            }
        }
        val remaining = listedArtifacts()
        if (failedUnlink) {
            throw InvitationExportCleanupException(InvitationExportCleanupProblem.UNLINK)
        }
        if (listed.overflow || remaining.overflow) {
            throw InvitationExportCleanupException(InvitationExportCleanupProblem.OVERFLOW)
        }
        if (remaining.files.any { owns(it) && modifiedAt(it)?.let { age -> age < cutoffMillis } == true }) {
            throw InvitationExportCleanupException(InvitationExportCleanupProblem.UNLINK)
        }
    }

    fun deleteAll() {
        val listed = listedArtifacts()
        var failedUnlink = false
        listed.files.forEach { candidate ->
            if (owns(candidate) && !deleteOwned(candidate)) failedUnlink = true
        }
        val remaining = listedArtifacts()
        if (failedUnlink) {
            throw InvitationExportCleanupException(InvitationExportCleanupProblem.UNLINK)
        }
        if (listed.overflow || remaining.overflow) {
            throw InvitationExportCleanupException(InvitationExportCleanupProblem.OVERFLOW)
        }
        if (remaining.files.any(::owns)) {
            throw InvitationExportCleanupException(InvitationExportCleanupProblem.UNLINK)
        }
    }

    /** Lexical ownership lets cleanup unlink a replaced symlink without following its target. */
    fun owns(artifact: File): Boolean =
        artifact.absoluteFile.toPath().normalize().parent == canonicalDirectory.toPath() &&
            ARTIFACT_NAME.matches(artifact.name)

    fun isPrivateRegularArtifact(artifact: File): Boolean {
        if (!owns(artifact)) return false
        val path = artifact.toPath()
        return runCatching {
            Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) &&
                Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS) ==
                PRIVATE_FILE_PERMISSIONS &&
                (Files.getAttribute(
                    path,
                    "unix:nlink",
                    LinkOption.NOFOLLOW_LINKS,
                ) as Number).toLong() == 1L
        }.getOrDefault(false)
    }

    fun directory(): File = canonicalDirectory

    fun isEmpty(): Boolean = listedArtifacts().let { listed ->
        if (listed.overflow) throw InvitationExportCleanupException(InvitationExportCleanupProblem.OVERFLOW)
        listed.files.none(::owns)
    }

    private data class ListedArtifacts(val files: List<File>, val overflow: Boolean)

    private fun listedArtifacts(): ListedArtifacts {
        val files = try { cleanupFileOps.listFiles(canonicalDirectory) }
        catch (_: Exception) { null }
            ?: throw InvitationExportCleanupException(InvitationExportCleanupProblem.ENUMERATION)
        return ListedArtifacts(files.take(MAX_CLEANUP_ENTRIES), files.size > MAX_CLEANUP_ENTRIES)
    }

    private fun modifiedAt(candidate: File): Long? = try {
        Files.getLastModifiedTime(candidate.toPath(), LinkOption.NOFOLLOW_LINKS).toMillis()
    } catch (_: java.nio.file.NoSuchFileException) {
        null
    } catch (_: Exception) {
        throw InvitationExportCleanupException(InvitationExportCleanupProblem.INSPECTION)
    }

    private companion object {
        const val MAX_CLEANUP_ENTRIES = 256
        val ARTIFACT_NAME = Regex(
            "roundtable-invitation-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" +
                Regex.escape(ROUNDTABLE_INVITATION_FILE_SUFFIX),
        )
        val PRIVATE_FILE_PERMISSIONS: Set<PosixFilePermission> = setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
        )
    }
}
