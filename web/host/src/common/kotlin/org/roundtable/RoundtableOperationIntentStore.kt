/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.channels.FileChannel
import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest

/** Crash-safe correlation only. These records carry no review, signature, or authority to dispatch. */
internal class RoundtableOperationIntentStore(
    private val directory: File,
    private val capacityMessage: String = "Prior operations must be reconciled first",
    /** Deterministic persistence cut for tests; production supplies no callback. */
    private val writeCheckpoint: (String) -> Unit = {},
) {
    data class Intent(val executionId: String, val walletId: String, val paymentId: String, val requestDigest: String, val declining: Boolean = false, val approving: Boolean = false)
    suspend fun readRetained(tableId: String): List<Intent> = awaitRoundtableHostEffect { read(tableId) }
    suspend fun rememberRetained(tableId: String, intent: Intent) = awaitRoundtableHostEffect { remember(tableId, intent) }
    suspend fun forgetRetained(tableId: String, executionIds: List<String>) {
        val original = executionIds.toList()
        awaitRoundtableHostEffect { original.forEach { forget(tableId, it) } }
    }
    private var parentKey: Any? = null
    private var directoryKey: Any? = null
    private var directoryObserved = false
    /** Only an absent optional file under the same accessible store means no correlation.
     * Boolean exists/isDirectory APIs also return false on denied or failed lookups. */
    private fun attributes(file: File): BasicFileAttributes? = try {
        Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
    } catch (_: NoSuchFileException) { null }
    private fun existingDirectory(): BasicFileAttributes? {
        val parent = checkNotNull(directory.absoluteFile.parentFile)
        val parentAttributes = checkNotNull(attributes(parent)) { "The intent workspace is unavailable" }
        check(parentAttributes.isDirectory) { "The intent workspace is unavailable" }
        parentKey?.let { check(it == parentAttributes.fileKey()) { "The intent workspace changed" } }
        parentKey = parentAttributes.fileKey()
        val current = attributes(directory)
        if (current == null) {
            check(!directoryObserved) { "The intent store is unavailable" }
            return null
        }
        check(current.isDirectory) { "The intent store is unavailable" }
        directoryKey?.let { check(it == current.fileKey()) { "The intent store changed" } }
        directoryObserved = true
        directoryKey = current.fileKey()
        return current
    }
    private fun file(tableId: String): File {
        require(tableId == "standalone" || tableId.matches(Regex("[0-9a-f]{64}")))
        return File(directory, "$tableId.intents")
    }
    @Synchronized fun read(tableId: String): List<Intent> {
        val file = file(tableId)
        if (existingDirectory() == null) return emptyList()
        val current = attributes(file) ?: run {
            // Missing ancestors must not be mistaken for a missing optional file.
            checkNotNull(existingDirectory())
            return emptyList()
        }
        check(current.isRegularFile && current.size() <= 16_384)
        return file.readLines().map { line ->
            val fields = line.split(' ')
            check((fields.size == 4 || fields.size == 5 && fields[4] in setOf("decline", "approve")) && fields.take(4).all { it.matches(Regex("[0-9a-f]{64}")) })
            Intent(fields[0], fields[1], fields[2], fields[3], declining = fields.getOrNull(4) == "decline", approving = fields.getOrNull(4) == "approve")
        }.also { check(it.size <= 32 && it.distinctBy { row -> row.executionId }.size == it.size) }
    }
    @Synchronized fun remember(tableId: String, intent: Intent) {
        require(listOf(intent.executionId, intent.walletId, intent.paymentId, intent.requestDigest).all { it.matches(Regex("[0-9a-f]{64}")) })
        val rows = read(tableId)
        rows.firstOrNull { it.executionId == intent.executionId }?.let { check(it == intent); return }
        check(rows.size < 32) { capacityMessage }
        write(tableId, rows + intent)
    }
    @Synchronized fun forget(tableId: String, executionId: String) = write(tableId, read(tableId).filterNot { it.executionId == executionId })
    private fun write(tableId: String, rows: List<Intent>) {
        if (existingDirectory() == null) {
            try { Files.createDirectory(directory.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))) }
            catch (_: FileAlreadyExistsException) { /* Another table may have created this shared directory. */ }
        }
        checkNotNull(existingDirectory())
        Files.setPosixFilePermissions(directory.toPath(), PosixFilePermissions.fromString("rwx------"))
        val target = file(tableId)
        val temp = Files.createTempFile(directory.toPath(), "intent-", ".tmp", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        try {
            RandomAccessFile(temp.toFile(), "rw").use { output ->
                output.write(rows.joinToString("\n", postfix = if (rows.isEmpty()) "" else "\n") {
                    listOf(it.executionId, it.walletId, it.paymentId, it.requestDigest).joinToString(" ") + when { it.declining -> " decline"; it.approving -> " approve"; else -> "" }
                }.toByteArray(Charsets.US_ASCII))
                output.fd.sync()
            }
            writeCheckpoint("before-rename")
            Files.move(temp, target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } finally { Files.deleteIfExists(temp) }
    }
    companion object {
        fun executionId(): String = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        fun digest(vararg fields: String?): String {
            val hash = MessageDigest.getInstance("SHA-256")
            fields.forEach { field ->
                val bytes = field?.toByteArray(Charsets.UTF_8)
                hash.update(java.nio.ByteBuffer.allocate(4).putInt(bytes?.size ?: -1).array())
                if (bytes != null) hash.update(bytes)
            }
            return hash.digest().joinToString("") { "%02x".format(it) }
        }
    }
}
