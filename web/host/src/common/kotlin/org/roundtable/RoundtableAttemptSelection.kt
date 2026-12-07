/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

/**
 * A bounded two-phase selector. Only a native retirement receipt authorizes stage(). The prior
 * directory and vault are never renamed or deleted. A committed stage is replayed with the same
 * custody purpose after a crash; setup still requires an explicit Create action afterwards.
 * The decisions owner holds the process-wide native writer lease while this selector is used.
 */
internal class RoundtableAttemptSelection(
    private val originalHome: File,
    private val originalCustody: RoundtableRuntimeCustody,
    private val custodyFor: (RoundtableSecretPurpose) -> RoundtableRuntimeCustody,
) {
    private val directory = File(originalHome.parentFile, "attempt-selection")
    private val active = File(directory, "active")
    private val staged = File(directory, "staged")
    data class Selected(val id: String?, val home: File, val custody: RoundtableRuntimeCustody)

    @Synchronized fun selected(recoverStaged: Boolean = true): Selected {
        if (!Files.exists(directory.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            requireNoUnselectedAttempts()
            return Selected(null, originalHome, originalCustody)
        }
        verifyDirectory(directory)
        val entries = directory.listFiles() ?: error("Attempt selection is unavailable")
        check(entries.size <= 3 && entries.all { it.name in setOf("active", "staged", "active.pending") })
        // An interrupted atomic selector write is never selected. Its stage remains authoritative.
        File(directory, "active.pending").takeIf { Files.exists(it.toPath(), LinkOption.NOFOLLOW_LINKS) }?.let {
            readId(it)
            check(staged.exists()) { "Attempt selection is ambiguous" }
        }
        if (Files.exists(staged.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            check(recoverStaged) { "Invitation decisions must be opened before attempt recovery" }
            finishStage(readId(staged))
        }
        return if (Files.exists(active.toPath(), LinkOption.NOFOLLOW_LINKS)) forId(readId(active), staging = false)
            else { requireNoUnselectedAttempts(); Selected(null, originalHome, originalCustody) }
    }

    @Synchronized fun stage(retirementId: String): Selected {
        require(ID.matches(retirementId))
        ensureDirectory(directory)
        val current = selected()
        if (current.id == retirementId) return current
        check(!Files.exists(File(originalHome.parentFile, "attempts/$retirementId").toPath(), LinkOption.NOFOLLOW_LINKS)) {
            "A retained attempt cannot be selected as a new table"
        }
        check(!staged.exists())
        writeExclusive(staged, retirementId)
        syncDirectory(directory)
        finishStage(retirementId)
        return forId(retirementId, staging = false)
    }

    private fun finishStage(id: String) {
        val selected = forId(id, staging = true)
        ensureDirectory(selected.home)
        if (selected.custody.authoritativeStatePresent()) check(selected.custody.exists())
        else createSoftwareTableCustody(selected.custody)
        val pending = File(directory, "active.pending")
        if (Files.exists(pending.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            check(readId(pending) == id)
        } else writeExclusive(pending, id)
        if (Files.exists(active.toPath(), LinkOption.NOFOLLOW_LINKS)) readId(active)
        Files.move(pending.toPath(), active.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        syncDirectory(directory)
        check(readId(staged) == id)
        Files.delete(staged.toPath())
        syncDirectory(directory)
    }

    private fun forId(id: String, staging: Boolean): Selected {
        val attempts = File(originalHome.parentFile, "attempts")
        if (staging) ensureDirectory(attempts) else verifyDirectory(attempts)
        val entries = attempts.listFiles() ?: error("Retained attempts are unavailable")
        check(entries.size <= 128 && entries.all { ID.matches(it.name) })
        entries.forEach(::verifyDirectory)
        val home = File(attempts, id)
        val protected = custodyFor(RoundtableSecretPurpose.runtimeAttempt(id))
        if (staging) {
            if (!home.exists()) check(entries.size < 128) { "Retained attempt capacity reached" }
        } else {
            verifyDirectory(home)
            check(protected.authoritativeStatePresent() && protected.exists()) { "Selected attempt custody is unavailable" }
        }
        return Selected(id, home, protected)
    }

    private fun writeExclusive(file: File, id: String) {
        FileChannel.open(file.toPath(), setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use {
            val bytes = java.nio.ByteBuffer.wrap((id + "\n").toByteArray(Charsets.US_ASCII))
            while (bytes.hasRemaining()) it.write(bytes)
            it.force(true)
        }
    }

    private fun requireNoUnselectedAttempts() {
        val attempts = File(originalHome.parentFile, "attempts")
        if (Files.exists(attempts.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            verifyDirectory(attempts)
            check(attempts.listFiles()?.isEmpty() == true) { "Attempt selection is missing" }
        }
    }

    private fun readId(file: File): String {
        val path = file.toPath()
        check(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && Files.size(path) == 65L)
        check(Files.getAttribute(path, "unix:nlink", LinkOption.NOFOLLOW_LINKS) == 1)
        check(Files.getPosixFilePermissions(path) == PosixFilePermissions.fromString("rw-------"))
        check(Files.getOwner(path, LinkOption.NOFOLLOW_LINKS) == Files.getOwner(checkNotNull(originalHome.parentFile).toPath(), LinkOption.NOFOLLOW_LINKS))
        val text = file.readText(Charsets.US_ASCII)
        check(text.endsWith('\n') && ID.matches(text.dropLast(1)))
        return text.dropLast(1)
    }

    private fun ensureDirectory(file: File) {
        if (!Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectory(file.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            syncDirectory(checkNotNull(file.parentFile))
        }
        verifyDirectory(file)
    }
    private fun verifyDirectory(file: File) {
        check(Files.isDirectory(file.toPath(), LinkOption.NOFOLLOW_LINKS))
        check(Files.getPosixFilePermissions(file.toPath()) == PosixFilePermissions.fromString("rwx------"))
        check(Files.getOwner(file.toPath(), LinkOption.NOFOLLOW_LINKS) == Files.getOwner(checkNotNull(originalHome.parentFile).toPath(), LinkOption.NOFOLLOW_LINKS))
    }
    private fun syncDirectory(file: File) = FileChannel.open(file.toPath(), StandardOpenOption.READ).use { it.force(true) }
    private companion object { val ID = Regex("[a-f0-9]{64}") }
}
