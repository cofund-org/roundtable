/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * One private, bounded, atomic catalog under an OS writer lease. It owns no signing authority.
 * A mutation's return means its file and parent directory have been synced; an uncertain write
 * poisons this handle until reopen. Native stores, custody vaults and old selectors are never moved.
 */
internal class RoundtableTableCatalog(
    private val root: File,
    private val network: RoundtableBitcoinNetwork,
    private val memberLimit: Int = ROUNDTABLE_LOADED_TABLE_LIMIT,
    private val fillRandom: (ByteArray) -> Unit = SecureRandom()::nextBytes,
    /** A deterministic crash seam for transaction tests; production uses no callback. */
    private val writeCheckpoint: (String) -> Unit = {},
) : AutoCloseable {
    private val directory = File(root, "table-catalog")
    private val committed = File(directory, "catalog.bin")
    private val pending = File(directory, "catalog.pending")
    private val leaseChannel: FileChannel
    private val lease: FileLock
    private var current = RoundtableCatalogSnapshot()
    private var generation = 0L
    private var closed = false
    private var uncertain = false

    init {
        require(memberLimit > 0)
        verifyDirectory(root)
        ensureDirectory(directory)
        val lockFile = File(directory, "catalog.lease")
        val channel = FileChannel.open(lockFile.toPath(), setOf(StandardOpenOption.CREATE,
            StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS), FILE_ATTRIBUTE)
        var acquired: FileLock? = null
        try {
            verifyFile(lockFile, 0)
            acquired = channel.tryLock() ?: error("The table catalog is already open")
            val children = directory.listFiles() ?: error("The table catalog is unavailable")
            check(children.size <= 3 && children.all { it.name in setOf("catalog.lease", "catalog.bin", "catalog.pending") }) {
                "The table catalog has unrecognized entries"
            }
            if (exists(committed)) {
                val decoded = readCatalog(committed)
                generation = decoded.first
                current = decoded.second
            } else {
                val tables = File(root, "tables")
                if (exists(tables)) {
                    verifyDirectory(tables)
                    check(tables.listFiles()?.isEmpty() == true) { "The table catalog is missing beside saved tables" }
                }
            }
            if (exists(pending)) {
                // The temporary file has no authority before rename, and a crash can leave it
                // truncated anywhere. Validate its private bounded file shape, not its contents;
                // requiring a complete checksum here would strand a valid committed catalog.
                verifyFile(pending, MAX_FILE_BYTES.toLong())
                Files.delete(pending.toPath())
                syncDirectory(directory)
            }
            leaseChannel = channel
            lease = requireNotNull(acquired)
        } catch (failure: Throwable) {
            runCatching { acquired?.release() }
            runCatching { channel.close() }
            throw failure
        }
    }

    @Synchronized fun snapshot(): RoundtableCatalogSnapshot {
        requireUsable()
        return current.copy(entries = current.entries.toList(), installation = current.installation?.copy(
            walletRelayUrls = current.installation!!.walletRelayUrls.toList(),
            formationRelayUrls = current.installation!!.formationRelayUrls.toList()))
    }

    /** Shape discovery only: the caller opens decisions/recovers selection and verifies native data. */
    @Synchronized fun discoverLegacyTargets(): List<RoundtableStoreTarget> {
        requireUsable()
        val targets = ArrayList<RoundtableStoreTarget>()
        val original = RoundtableStoreTarget(RoundtableStoreKind.ORIGINAL)
        if (exists(original.home(root))) {
            verifyDirectory(original.home(root))
            targets.add(original)
        }
        val attempts = File(root, "attempts")
        if (exists(attempts)) {
            verifyDirectory(attempts)
            val files = attempts.listFiles() ?: error("Retained attempts are unavailable")
            check(files.size <= 128 && files.all { validCatalogId(it.name) }) { "Retained attempt layout is invalid" }
            files.sortedBy { it.name }.forEach {
                verifyDirectory(it)
                targets.add(RoundtableStoreTarget(RoundtableStoreKind.ATTEMPT, it.name))
            }
        }
        return targets
    }

    /** Publish verified legacy references once. Recovery and migration are exempt from admission limits. */
    @Synchronized fun initializeMigration(
        entries: List<RoundtableCatalogEntry>,
        installation: RoundtableInstallation? = null,
        lastSelectedId: String? = null,
    ) {
        requireUsable()
        val migrated = RoundtableCatalogSnapshot(entries.toList(), installation, lastSelectedId, false)
        if (!current.migrationRequired) {
            check(current == migrated) { "The table catalog has already been initialized" }
            return
        }
        check(entries.all { it.target?.kind != RoundtableStoreKind.TABLE } &&
            installation?.target?.kind != RoundtableStoreKind.TABLE) { "Only legacy targets may be migrated" }
        write(migrated)
    }

    @Synchronized fun reserveCreate(
        draft: RoundtableTableDraft,
        walletRelayUrls: List<String>,
        formationRelayUrls: List<String>,
    ): RoundtableInstallation {
        requireInitialized()
        validateDraft(draft)
        val wallets = validateRelays(walletRelayUrls)
        val formation = validateRelays(formationRelayUrls)
        current.installation?.let {
            check(it.kind == RoundtableInstallationKind.CREATE && it.createDraft == draft &&
                it.walletRelayUrls == wallets && it.formationRelayUrls == formation) { "Another table installation is pending" }
            return it
        }
        requireCapacity()
        val id = newLocalId()
        val value = RoundtableInstallation(id, RoundtableStoreTarget(RoundtableStoreKind.TABLE, id),
            RoundtableInstallationKind.CREATE, seatNumber = 1, createDraft = draft,
            walletRelayUrls = wallets, formationRelayUrls = formation)
        write(current.copy(installation = value))
        return value
    }

    @Synchronized fun reserveAcceptance(contextFingerprint: String, seatNumber: Int): RoundtableInstallation {
        requireInitialized()
        require(validCatalogId(contextFingerprint) && seatNumber in 2..5)
        current.installation?.let {
            check(it.kind == RoundtableInstallationKind.ACCEPT && it.contextFingerprint == contextFingerprint &&
                it.seatNumber == seatNumber) { "Another table installation is pending" }
            return it
        }
        check(current.context(contextFingerprint) == null) { "This table is already retained" }
        requireCapacity()
        val id = newLocalId()
        val value = RoundtableInstallation.acceptance(RoundtableStoreTarget(RoundtableStoreKind.TABLE, id),
            contextFingerprint, seatNumber)
        write(current.copy(installation = value))
        return value
    }

    /**
     * Empty TABLE reservation for a restore. Identity and signer arrive only after native
     * `restore_table` succeeds; CREATE needs a draft and ACCEPT needs a fingerprint.
     */
    @Synchronized fun reserveRestore(): RoundtableInstallation {
        requireInitialized()
        current.installation?.let {
            check(it.kind == RoundtableInstallationKind.RESTORE && it.createDraft == null &&
                it.contextFingerprint == null && it.seatNumber == null) { "Another table installation is pending" }
            return it
        }
        requireCapacity()
        val id = newLocalId()
        val value = RoundtableInstallation(id, RoundtableStoreTarget(RoundtableStoreKind.TABLE, id),
            RoundtableInstallationKind.RESTORE)
        write(current.copy(installation = value))
        return value
    }

    /**
     * Whether another member slot could be reserved right now. This is the one rule both
     * reservations enforce, so a preflight that asks it cannot drift from what they would do; it
     * reserves nothing, and only the reservation itself is the authority.
     */
    @Synchronized fun memberSlotAvailable(): Boolean = current.occupiedMemberSlots < memberLimit

    /** Create/verify only the path belonging to an already durable entry or reservation. */
    @Synchronized fun prepareTarget(target: RoundtableStoreTarget): File {
        requireInitialized()
        check(current.installation?.target == target || current.entries.any { it.target == target }) {
            "The table target has not been reserved"
        }
        val creatingNewReservation = current.installation?.target == target &&
            target.kind == RoundtableStoreKind.TABLE && current.entries.none { it.target == target }
        if (target.kind != RoundtableStoreKind.ORIGINAL) {
            val parent = checkNotNull(target.home(root).parentFile)
            if (creatingNewReservation) ensureDirectory(parent) else verifyDirectory(parent)
        }
        if (creatingNewReservation) ensureDirectory(target.home(root)) else verifyDirectory(target.home(root))
        return target.home(root)
    }

    @Synchronized fun completeInstallation(
        localId: String,
        contextFingerprint: String,
        seatNumber: Int,
        walletId: String? = null,
        tableName: String? = null,
    ): RoundtableCatalogEntry = completeMember(localId, contextFingerprint, seatNumber, walletId, tableName, false)

    /** The digest comes only from a successfully authenticated native restored session. */
    @Synchronized fun completeRestoredInstallation(
        localId: String,
        contextFingerprint: String,
        seatNumber: Int,
        walletId: String?,
        tableName: String?,
        verifiedRecoveryDigest: String? = null,
    ): RoundtableCatalogEntry {
        return completeMember(localId, contextFingerprint, seatNumber, walletId, tableName, true, verifiedRecoveryDigest)
    }

    private fun completeMember(localId: String, contextFingerprint: String, seatNumber: Int,
        walletId: String?, tableName: String?, restored: Boolean, verifiedRecoveryDigest: String? = null): RoundtableCatalogEntry {
        requireInitialized()
        val installation = current.installation
        if (installation == null) return requireNotNull(current.entry(localId)).also {
            check(it.kind == RoundtableCatalogEntryKind.MEMBER && it.contextFingerprint == contextFingerprint &&
                it.seatNumber == seatNumber && (walletId == null || it.walletId == walletId) &&
                it.restored == restored && (verifiedRecoveryDigest == null || it.verifiedRecoveryDigest == verifiedRecoveryDigest))
        }
        check(installation.localId == localId)
        check((installation.kind == RoundtableInstallationKind.RESTORE) == restored)
        verifyInstallationIdentity(installation, contextFingerprint, seatNumber)
        current.entry(localId)?.let { prior ->
            check(prior.kind == RoundtableCatalogEntryKind.MEMBER)
            check(prior.contextFingerprint == null || prior.contextFingerprint == contextFingerprint)
            check(prior.seatNumber == null || prior.seatNumber == seatNumber)
            check(prior.walletId == null || walletId == null || prior.walletId == walletId)
        }
        val prior = current.entry(localId)
        val entry = RoundtableCatalogEntry(localId, RoundtableCatalogEntryKind.MEMBER, installation.target,
            contextFingerprint, seatNumber, walletId ?: prior?.walletId, tableName ?: prior?.tableName,
            restored = restored, verifiedRecoveryDigest = verifiedRecoveryDigest ?: prior?.verifiedRecoveryDigest)
        val entries = replaceEntry(entry)
        write(current.copy(entries = entries, installation = null, lastSelectedId = localId))
        return entry
    }

    /** Native proved cancellation instead of installation; any reserved artifacts remain referenced. */
    @Synchronized fun completeCanceledInstallation(
        localId: String,
        contextFingerprint: String,
        seatNumber: Int,
        tableName: String? = null,
    ): RoundtableCatalogEntry {
        requireInitialized()
        val installation = current.installation
        if (installation == null) return requireNotNull(current.entry(localId)).also {
            check(it.kind == RoundtableCatalogEntryKind.NOTICE && it.contextFingerprint == contextFingerprint)
        }
        check(installation.localId == localId && installation.kind == RoundtableInstallationKind.ACCEPT)
        verifyInstallationIdentity(installation, contextFingerprint, seatNumber)
        val existing = current.context(contextFingerprint)
        check(existing == null || existing.localId == localId) { "Cancellation conflicts with a retained member" }
        val entry = RoundtableCatalogEntry(localId, RoundtableCatalogEntryKind.NOTICE, installation.target,
            contextFingerprint, seatNumber, tableName = tableName)
        write(current.copy(entries = replaceEntry(entry), installation = null, lastSelectedId = localId))
        return entry
    }

    /** Called only after the native decision store durably retained this exact cancellation. */
    @Synchronized fun retainNotice(contextFingerprint: String, tableName: String? = null): RoundtableCatalogEntry {
        requireInitialized()
        require(validCatalogId(contextFingerprint))
        check(current.installation?.contextFingerprint != contextFingerprint) {
            "The accepted table's cancellation requires installation recovery"
        }
        current.context(contextFingerprint)?.let { return it }
        val id = catalogHash("roundtable/local-notice/v1/$contextFingerprint")
        check(current.entry(id) == null) { "The notice identity conflicts with a retained entry" }
        val entry = RoundtableCatalogEntry(id, RoundtableCatalogEntryKind.NOTICE,
            contextFingerprint = contextFingerprint, tableName = tableName)
        write(current.copy(entries = current.entries + entry))
        return entry
    }

    /** Update once after native authentication, including formerly unavailable legacy references. */
    @Synchronized fun bindVerifiedMember(
        localId: String,
        contextFingerprint: String,
        seatNumber: Int,
        walletId: String? = null,
        tableName: String? = null,
    ): RoundtableCatalogEntry {
        requireInitialized()
        val prior = requireNotNull(current.entry(localId))
        check(prior.kind != RoundtableCatalogEntryKind.NOTICE)
        check(prior.contextFingerprint == null || prior.contextFingerprint == contextFingerprint)
        check(prior.seatNumber == null || prior.seatNumber == seatNumber)
        check(prior.walletId == null || walletId == null || prior.walletId == walletId)
        val next = prior.copy(contextFingerprint = contextFingerprint, seatNumber = seatNumber,
            walletId = walletId ?: prior.walletId, tableName = tableName ?: prior.tableName)
        if (next != prior) write(current.copy(entries = replaceEntry(next)))
        return next
    }

    /** A digest is only a file lookup hint. The caller records it after native readback. */
    @Synchronized fun recordVerifiedRecovery(localId: String, walletId: String, digest: String) {
        requireInitialized()
        require(validCatalogId(digest))
        val entry = requireNotNull(current.entry(localId))
        check(entry.kind == RoundtableCatalogEntryKind.MEMBER && entry.walletId == walletId &&
            entry.selectable && !entry.retirementPending)
        if (entry.verifiedRecoveryDigest != digest)
            write(current.copy(entries = replaceEntry(entry.copy(verifiedRecoveryDigest = digest))))
    }

    @Synchronized fun beginUnload(localId: String, revision: Long): RoundtableCatalogEntry {
        requireInitialized()
        val entry = requireNotNull(current.entry(localId))
        check(entry.loadRevision == revision && entry.kind == RoundtableCatalogEntryKind.MEMBER &&
            entry.selectable && !entry.retirementPending && entry.walletId != null && entry.verifiedRecoveryDigest != null)
        check(current.installation == null) { "Finish opening the pending table first" }
        val next = entry.copy(load = RoundtableMemberLoad.UNLOADING, loadRevision = Math.addExact(revision, 1L))
        val rows = replaceEntry(next)
        val selected = if (current.lastSelectedId == localId)
            rows.firstOrNull { it.kind == RoundtableCatalogEntryKind.MEMBER && it.selectable }?.localId
        else current.lastSelectedId
        write(current.copy(entries = rows, lastSelectedId = selected))
        return next
    }

    @Synchronized fun beginReload(localId: String, revision: Long): RoundtableCatalogEntry {
        requireInitialized()
        val entry = requireNotNull(current.entry(localId))
        check(entry.load == RoundtableMemberLoad.UNLOADED && entry.loadRevision == revision)
        check(current.installation == null) { "Finish opening the pending table first" }
        requireCapacity()
        val next = entry.copy(load = RoundtableMemberLoad.RELOADING, loadRevision = Math.addExact(revision, 1L))
        write(current.copy(entries = replaceEntry(next)))
        return next
    }

    /** A crash before activation can always finish unloading or abandon a reload to its original store. */
    @Synchronized fun finishLoadChange(localId: String, revision: Long, activate: Boolean, digest: String? = null): RoundtableCatalogEntry {
        requireInitialized()
        val entry = requireNotNull(current.entry(localId))
        check(entry.loadRevision == revision)
        val target = if (activate) RoundtableMemberLoad.LOADED else RoundtableMemberLoad.UNLOADED
        require(digest == null || (activate && validCatalogId(digest)))
        if (entry.load == target) return entry.also { check(digest == null || entry.verifiedRecoveryDigest == digest) }
        check(entry.load == RoundtableMemberLoad.RELOADING || (!activate && entry.load == RoundtableMemberLoad.UNLOADING))
        val next = entry.copy(load = target, verifiedRecoveryDigest = digest ?: entry.verifiedRecoveryDigest)
        write(current.copy(entries = replaceEntry(next), lastSelectedId = if (activate) localId else current.lastSelectedId))
        return next
    }

    @Synchronized fun beginRetirement(localId: String): RoundtableCatalogEntry {
        requireInitialized()
        val prior = requireNotNull(current.entry(localId))
        if (prior.kind == RoundtableCatalogEntryKind.RETIRED_MEMBER || prior.retirementPending) return prior
        check(prior.selectable && prior.kind == RoundtableCatalogEntryKind.MEMBER && prior.contextFingerprint != null)
        val next = prior.copy(retirementPending = true)
        write(current.copy(entries = replaceEntry(next)))
        return next
    }

    /** Native transfer and borrower draining must have succeeded before the workspace calls this. */
    @Synchronized fun completeRetirement(localId: String): RoundtableCatalogEntry {
        requireInitialized()
        val prior = requireNotNull(current.entry(localId))
        if (prior.kind == RoundtableCatalogEntryKind.RETIRED_MEMBER) return prior
        check(prior.kind == RoundtableCatalogEntryKind.MEMBER && prior.retirementPending)
        val next = prior.copy(kind = RoundtableCatalogEntryKind.RETIRED_MEMBER, retirementPending = false)
        write(current.copy(entries = replaceEntry(next)))
        return next
    }

    @Synchronized fun select(localId: String?) {
        requireInitialized()
        require(localId == null || current.entry(localId)?.selectable == true)
        if (current.lastSelectedId != localId) write(current.copy(lastSelectedId = localId))
    }

    /** Only a verified clean reservation may be forgotten; the catalog never deletes artifacts. */
    @Synchronized fun abandonCleanInstallation(localId: String, verifyNoAuthority: (RoundtableStoreTarget) -> Boolean) {
        requireInitialized()
        val installation = requireNotNull(current.installation)
        check(installation.localId == localId && current.entry(localId) == null)
        check(verifyNoAuthority(installation.target)) { "This installation retains authority and cannot be abandoned" }
        write(current.copy(installation = null))
    }

    @Synchronized override fun close() {
        if (closed) return
        closed = true
        try { lease.release() } finally { leaseChannel.close() }
    }

    private fun replaceEntry(entry: RoundtableCatalogEntry): List<RoundtableCatalogEntry> =
        if (current.entries.any { it.localId == entry.localId }) current.entries.map { if (it.localId == entry.localId) entry else it }
        else current.entries + entry

    private fun verifyInstallationIdentity(installation: RoundtableInstallation, fingerprint: String, seat: Int) {
        require(validCatalogId(fingerprint) && seat in 1..5)
        check(installation.contextFingerprint == null || installation.contextFingerprint == fingerprint)
        check(installation.seatNumber == null || installation.seatNumber == seat)
    }
    private fun requireUsable() { check(!closed && !uncertain) { "The table catalog requires reopening" } }
    private fun requireInitialized() { requireUsable(); check(!current.migrationRequired) { "The table catalog requires migration" } }
    private fun requireCapacity() {
        if (!memberSlotAvailable()) throw RoundtableTableCapacityException(memberLimit)
    }

    private fun newLocalId(): String {
        repeat(16) {
            val bytes = ByteArray(32).also(fillRandom)
            val id = bytes.joinToString("") { "%02x".format(it) }
            if (current.entries.none { entry -> entry.localId == id || entry.target?.storageId == id } &&
                !exists(File(root, "tables/$id"))) return id
        }
        error("A new table identity could not be allocated")
    }

    private fun write(next: RoundtableCatalogSnapshot) {
        requireUsable()
        validate(next)
        val nextGeneration = Math.addExact(generation, 1)
        val encoded = encode(nextGeneration, next)
        check(encoded.size <= MAX_FILE_BYTES)
        try {
            check(!exists(pending)) { "The catalog has an unresolved write" }
            FileChannel.open(pending.toPath(), setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS), FILE_ATTRIBUTE).use { channel ->
                val buffer = ByteBuffer.wrap(encoded)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
            writeCheckpoint("pending-synced")
            if (exists(committed)) verifyFile(committed, MAX_FILE_BYTES.toLong())
            Files.move(pending.toPath(), committed.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            writeCheckpoint("catalog-renamed")
            syncDirectory(directory)
            writeCheckpoint("directory-synced")
            current = next.copy(entries = next.entries.toList(), installation = next.installation?.copy(
                walletRelayUrls = next.installation.walletRelayUrls.toList(),
                formationRelayUrls = next.installation.formationRelayUrls.toList()))
            generation = nextGeneration
        } catch (failure: Throwable) {
            uncertain = true
            throw failure
        }
    }

    private fun validate(value: RoundtableCatalogSnapshot) {
        check(!value.migrationRequired && value.entries.size <= MAX_ENTRIES)
        check(value.entries.map { it.localId }.distinct().size == value.entries.size)
        check(value.entries.mapNotNull { it.target }.distinct().size == value.entries.count { it.target != null })
        check(value.entries.mapNotNull { it.contextFingerprint }.distinct().size == value.entries.count { it.contextFingerprint != null })
        value.entries.forEach { entry ->
            check(validCatalogId(entry.localId))
            check(entry.contextFingerprint == null || validCatalogId(entry.contextFingerprint))
            check(entry.walletId == null || validCatalogId(entry.walletId))
            check(entry.seatNumber == null || entry.seatNumber in 1..5)
            check(entry.target == null || entry.localId == entry.target.localId)
            entry.tableName?.let { check(tableNameProblem(it) == null) }

            check(entry.loadRevision >= 0L)
            if (entry.verifiedRecoveryDigest != null) check(validCatalogId(entry.verifiedRecoveryDigest) &&
                entry.walletId != null && entry.target != null)
            if (!entry.selectable) check(entry.kind == RoundtableCatalogEntryKind.MEMBER && !entry.retirementPending &&
                entry.loadRevision > 0L && entry.verifiedRecoveryDigest != null && entry.contextFingerprint != null && entry.seatNumber != null)
            if (entry.restored) {
                check(entry.kind != RoundtableCatalogEntryKind.NOTICE && entry.target != null &&
                    entry.contextFingerprint != null && entry.seatNumber != null && entry.walletId != null)
            }
            if (entry.kind != RoundtableCatalogEntryKind.NOTICE) {
                check(entry.target != null && entry.localId == entry.target.localId)
                if (entry.kind == RoundtableCatalogEntryKind.RETIRED_MEMBER) check(entry.contextFingerprint != null)
            } else check(entry.contextFingerprint != null && entry.walletId == null)
            check(!entry.retirementPending || (entry.kind == RoundtableCatalogEntryKind.MEMBER && entry.contextFingerprint != null))
        }
        check(value.lastSelectedId == null || value.entry(value.lastSelectedId)?.selectable == true)
        value.installation?.let { installation ->
            check(validCatalogId(installation.localId) && installation.localId == installation.target.localId)
            val existing = value.entry(installation.localId)
            check(existing == null || (existing.kind == RoundtableCatalogEntryKind.MEMBER && existing.target == installation.target))
            check(value.entries.none { it.localId != installation.localId &&
                (it.target == installation.target || (installation.contextFingerprint != null && it.contextFingerprint == installation.contextFingerprint)) })

            when (installation.kind) {
                RoundtableInstallationKind.CREATE -> {

                    check(installation.contextFingerprint == null && installation.seatNumber == 1)
                    validateDraft(requireNotNull(installation.createDraft))
                    validateRelays(installation.walletRelayUrls)
                    validateRelays(installation.formationRelayUrls)
                }
                RoundtableInstallationKind.ACCEPT -> {
                    check(validCatalogId(installation.contextFingerprint) && installation.seatNumber != null && installation.seatNumber in 2..5)
                    check(installation.createDraft == null && installation.walletRelayUrls.isEmpty() && installation.formationRelayUrls.isEmpty())
                }
                RoundtableInstallationKind.RESTORE -> {
                    check(installation.contextFingerprint == null && installation.seatNumber == null)
                    check(installation.createDraft == null && installation.walletRelayUrls.isEmpty() && installation.formationRelayUrls.isEmpty())
                }
            }
        }
    }

    private fun readCatalog(file: File): Pair<Long, RoundtableCatalogSnapshot> {
        verifyFile(file, MAX_FILE_BYTES.toLong())
        val encoded = FileChannel.open(file.toPath(), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val size = channel.size()
            check(size in (MAGIC.size + 32L)..MAX_FILE_BYTES.toLong())
            val bytes = ByteBuffer.allocate(size.toInt())
            while (bytes.hasRemaining()) check(channel.read(bytes) > 0) { "The catalog is truncated" }
            check(channel.read(ByteBuffer.allocate(1)) == -1)
            bytes.array()
        }
        val body = encoded.copyOf(encoded.size - 32)
        check(MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(body), encoded.takeLast(32).toByteArray())) {
            "The table catalog checksum is invalid"
        }
        return DataInputStream(ByteArrayInputStream(body)).use { input ->
            val magic = ByteArray(MAGIC.size).also(input::readFully)
            check(magic.contentEquals(MAGIC))
            input.readInt().also { check(it == 6) { "Unsupported table catalog format" } }
            check(input.text() == network.wireName) { "The table catalog belongs to another network" }
            val revision = input.readLong().also { check(it > 0) }
            val count = input.readInt().also { check(it in 0..MAX_ENTRIES) }
            val entries = List(count) {
                RoundtableCatalogEntry(input.text(), input.enumValue<RoundtableCatalogEntryKind>(), input.target(),
                    input.optionalText(), input.optionalInt(), input.optionalText(), input.optionalText(), input.flag(),
                    input.flag(), input.enumValue<RoundtableMemberLoad>(), input.readLong(), input.optionalText())
            }
            val installation = if (!input.flag()) null else {
                val id = input.text()
                val target = requireNotNull(input.target())
                val kind = input.enumValue<RoundtableInstallationKind>()
                val context = input.optionalText()
                val seat = input.optionalInt()
                val draft = if (!input.flag()) null else {
                    // Earlier formats never saved the spending mechanism. Even a
                    // 2-of-2 draft is ambiguous; do not resume it as script multisig.

                    val name = input.text()
                    val ownName = input.optionalText()
                    val members = input.readInt()
                    val threshold = input.readInt()
                    val quorum = RoundtableQuorum.entries.single { it.members == members && it.threshold == threshold }
                    val walletType = input.enumValue<RoundtableWalletType>()
                    RoundtableTableDraft(name, quorum, ownName, walletType = walletType)
                }
                val wallets = input.strings(); val formation = input.strings()
                RoundtableInstallation(id, target, kind, context, seat, draft, wallets, formation)
            }
            val selected = input.optionalText()
            check(input.available() == 0) { "The table catalog has trailing data" }
            val state = RoundtableCatalogSnapshot(entries, installation, selected, false)
            validate(state)
            revision to state
        }
    }

    private fun encode(revision: Long, state: RoundtableCatalogSnapshot): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { output ->
            output.write(MAGIC); output.writeInt(6); output.text(network.wireName); output.writeLong(revision)
            output.writeInt(state.entries.size)
            state.entries.forEach { entry ->
                output.text(entry.localId); output.text(entry.kind.name); output.target(entry.target)
                output.optionalText(entry.contextFingerprint); output.optionalInt(entry.seatNumber)
                output.optionalText(entry.walletId); output.optionalText(entry.tableName); output.writeBoolean(entry.retirementPending)
                output.writeBoolean(entry.restored)
                output.text(entry.load.name); output.writeLong(entry.loadRevision); output.optionalText(entry.verifiedRecoveryDigest)
            }
            output.writeBoolean(state.installation != null)
            state.installation?.let { installation ->
                output.text(installation.localId); output.target(installation.target); output.text(installation.kind.name)
                output.optionalText(installation.contextFingerprint); output.optionalInt(installation.seatNumber)
                output.writeBoolean(installation.createDraft != null)
                installation.createDraft?.let { draft ->
                    output.text(draft.name); output.optionalText(draft.initialMemberName)
                    output.writeInt(draft.members); output.writeInt(draft.threshold)
                    output.text(draft.walletType.name)
                }
                output.strings(installation.walletRelayUrls); output.strings(installation.formationRelayUrls)
            }
            output.optionalText(state.lastSelectedId)
        }
        val body = bytes.toByteArray()
        return body + MessageDigest.getInstance("SHA-256").digest(body)
    }

    private fun ensureDirectory(file: File) {
        if (!exists(file)) {
            Files.createDirectory(file.toPath(), DIRECTORY_ATTRIBUTE)
            syncDirectory(requireNotNull(file.parentFile))
        }
        verifyDirectory(file)
    }
    private fun verifyDirectory(file: File) {
        val path = file.toPath()
        check(Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(path)) { "Catalog storage is not a private directory" }
        check(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS) == DIRECTORY_PERMISSIONS)
        check(Files.getOwner(path, LinkOption.NOFOLLOW_LINKS) == Files.getOwner(root.toPath(), LinkOption.NOFOLLOW_LINKS))
    }
    private fun verifyFile(file: File, maximum: Long) {
        val path = file.toPath()
        check(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && Files.size(path) <= maximum)
        check(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS) == FILE_PERMISSIONS)
        check(Files.getAttribute(path, "unix:nlink", LinkOption.NOFOLLOW_LINKS) == 1)
        check(Files.getOwner(path, LinkOption.NOFOLLOW_LINKS) == Files.getOwner(root.toPath(), LinkOption.NOFOLLOW_LINKS))
    }
    private fun exists(file: File) = Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)
    private fun syncDirectory(file: File) = FileChannel.open(file.toPath(), StandardOpenOption.READ).use { it.force(true) }

    private companion object {
        val MAGIC = "RTCAT001".toByteArray(Charsets.US_ASCII)
        const val MAX_FILE_BYTES = 1024 * 1024
        const val MAX_ENTRIES = 512
        val FILE_PERMISSIONS = PosixFilePermissions.fromString("rw-------")
        val DIRECTORY_PERMISSIONS = PosixFilePermissions.fromString("rwx------")
        val FILE_ATTRIBUTE = PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS)
        val DIRECTORY_ATTRIBUTE = PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS)
        fun validateDraft(draft: RoundtableTableDraft) {
            require(tableNameProblem(draft.name) == null && initialMemberNameProblem(draft.initialMemberName) == null)
            require(draft.quorum in RoundtableQuorum.offered(draft.walletType))
        }
        fun validateRelays(relays: List<String>): List<String> =
            RoundtableRuntimeConfiguration.validateWalletRelays(relays).toList()
    }
}

private fun DataOutputStream.text(value: String) {
    val bytes = value.toByteArray(Charsets.UTF_8)
    require(bytes.size <= 16_384)
    writeInt(bytes.size); write(bytes)
}
private fun DataInputStream.text(): String {
    val count = readInt().also { check(it in 0..16_384 && it <= available()) }
    val bytes = ByteArray(count).also(::readFully)
    val decoded = bytes.toString(Charsets.UTF_8)
    check(decoded.toByteArray(Charsets.UTF_8).contentEquals(bytes)) { "Invalid catalog UTF-8" }
    return decoded
}
private fun DataOutputStream.optionalText(value: String?) { writeBoolean(value != null); value?.let(::text) }
private fun DataInputStream.optionalText(): String? = if (flag()) text() else null
private fun DataOutputStream.optionalInt(value: Int?) { writeBoolean(value != null); value?.let(::writeInt) }
private fun DataInputStream.optionalInt(): Int? = if (flag()) readInt() else null
private fun DataInputStream.flag(): Boolean = when (readUnsignedByte()) { 0 -> false; 1 -> true; else -> error("Invalid catalog boolean") }
private inline fun <reified T : Enum<T>> DataInputStream.enumValue(): T = enumValueOf(text())
private fun DataOutputStream.target(value: RoundtableStoreTarget?) {
    writeBoolean(value != null)
    value?.let { text(it.kind.name); optionalText(it.storageId) }
}
private fun DataInputStream.target(): RoundtableStoreTarget? =
    if (flag()) RoundtableStoreTarget(enumValue(), optionalText()) else null
private fun DataOutputStream.strings(values: List<String>) { writeInt(values.size); values.forEach(::text) }
private fun DataInputStream.strings(): List<String> = List(readInt().also { check(it in 0..16) }) { text() }
