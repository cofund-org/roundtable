/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

/**
 * One status file per catalog id under `recovery-kit/` at the workspace root.
 * Contents are only `pending` or `done`. Never words, descriptors, or custody bytes.
 */
internal class RecoveryKitStore(
    private val root: File,
    /** Deterministic persistence cut for tests; absent in production. */
    private val writeCheckpoint: () -> Unit = {},
) {
    suspend fun readRetained(tableId: String) = awaitRoundtableHostEffect { read(tableId) }
    suspend fun writeRetained(tableId: String, record: RecoveryKitRecord) =
        awaitRoundtableHostEffect { write(tableId, record) }

    fun read(tableId: String): RecoveryKitRecord {
        checkId(tableId)
        val file = file(tableId)
        if (!Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)) return RecoveryKitRecord.NONE
        check(Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) { "Recovery kit status is unusable" }
        check(Files.getPosixFilePermissions(file.toPath()) == FILE_PERMISSIONS) { "Recovery kit status is unusable" }
        return when (file.readText().trim()) {
            "pending" -> RecoveryKitRecord.PENDING
            "done" -> RecoveryKitRecord.DONE
            else -> error("Recovery kit status is unusable")
        }
    }

    @Synchronized
    fun write(tableId: String, record: RecoveryKitRecord) {
        checkId(tableId)
        ensureRoot()
        val file = file(tableId)
        if (record == RecoveryKitRecord.NONE) {
            Files.deleteIfExists(file.toPath())
            return
        }
        val body = when (record) {
            RecoveryKitRecord.PENDING -> "pending\n"
            RecoveryKitRecord.DONE -> "done\n"
            RecoveryKitRecord.NONE -> error("unreachable")
        }
        val tmp = File(root, ".$tableId.tmp")
        Files.deleteIfExists(tmp.toPath())
        Files.write(
            tmp.toPath(),
            body.toByteArray(),
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE,
        )
        Files.setPosixFilePermissions(tmp.toPath(), FILE_PERMISSIONS)
        writeCheckpoint()
        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        java.nio.channels.FileChannel.open(root.toPath(), StandardOpenOption.READ).use { it.force(true) }
    }

    private fun ensureRoot() {
        if (!Files.exists(root.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectory(
                root.toPath(),
                PosixFilePermissions.asFileAttribute(DIR_PERMISSIONS),
            )
            root.parentFile?.let { parent ->
                java.nio.channels.FileChannel.open(parent.toPath(), StandardOpenOption.READ).use { it.force(true) }
            }
        }
        check(Files.isDirectory(root.toPath(), LinkOption.NOFOLLOW_LINKS))
        Files.setPosixFilePermissions(root.toPath(), DIR_PERMISSIONS)
    }

    private fun file(tableId: String) = File(root, tableId)

    companion object {
        private val ID = Regex("[a-f0-9]{64}|standalone")
        private val DIR_PERMISSIONS = PosixFilePermissions.fromString("rwx------")
        private val FILE_PERMISSIONS = PosixFilePermissions.fromString("rw-------")

        fun checkId(tableId: String) {
            check(ID.matches(tableId)) { "Recovery kit id is unusable" }
        }
    }
}
