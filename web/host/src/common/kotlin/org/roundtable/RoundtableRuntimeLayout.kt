/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import java.nio.file.Files


/**
 * Native recognises its own table folder (S16). The host keeps no copy of native's file
 * names, kinds or limits; a copy drifted once and refused every folder native wrote.
 * Implementations throw when native refuses the folder.
 */
internal fun interface RoundtableTableHomeRecognizer {
    fun recognize(v3: File): RoundtableTableHome

    companion object {
        /** A build without V3 native support can only see whether V3 state exists. */
        val PRESENCE_ONLY = RoundtableTableHomeRecognizer { v3 ->
            val occupied = Files.newDirectoryStream(v3.toPath()).use { it.iterator().hasNext() }
            if (occupied) RoundtableTableHome.TABLE else RoundtableTableHome.EMPTY
        }
    }
}

/**
 * Read-only layout recognition. The host checks its own files: the runtime home, custody,
 * and the legacy profile's tree. Native recognises the `v3` folder; native open alone
 * authenticates the context and database.
 */
internal class RoundtableRuntimeLayout(
    private val home: File,
    private val custody: RoundtableRuntimeCustody,
    private val recognizer: RoundtableTableHomeRecognizer,
    private val inspector: RoundtablePathInspector = AndroidRoundtablePathInspector,
) {
    fun inspect(implementation: RoundtableImplementation): RoundtableStoredLayout = try {
        inspectChecked(implementation)
    } catch (failure: RoundtableStorageUnavailable) { throw failure }
    catch (_: Exception) { throw RoundtableStorageUnavailable() }

    private fun inspectChecked(implementation: RoundtableImplementation): RoundtableStoredLayout {
        var legacy = false
        var v3 = false
        var temporary = false
        inspector.stat(home)?.let { requireDirectory(it) }
        for (file in children(home)) {
            val stat = checkNotNull(inspector.stat(file))
            when (file.name) {
                "v3" -> {
                    requireDirectory(stat)
                    // A refusal throws: the saved table is unavailable, never guessed at.
                    when (recognizer.recognize(file)) {
                        RoundtableTableHome.TABLE -> v3 = true
                        RoundtableTableHome.UNCOMMITTED -> temporary = true
                        RoundtableTableHome.EMPTY -> {}
                    }
                }
                "session.meta" -> { requireFile(stat); legacy = true }
                in LEGACY_LOCKS -> { requireFile(stat); check(stat.size == 0L) }
                in LEGACY_DIAGNOSTICS -> { requireFile(stat); check(stat.size in 0..8L * 1024 * 1024) }
                in LEGACY_DIRECTORIES -> {
                    requireDirectory(stat)
                    if (inspectLegacyTree(file, 0)) legacy = true
                }
                else -> {
                    check(LEGACY_PROVISIONAL.matches(file.name))
                    requireFile(stat)
                    check(stat.size in 0..MAX_LEGACY_PROVISIONAL_BYTES)
                    legacy = true
                }
            }
        }
        if (legacy && (v3 || temporary)) throw RoundtableStorageUnavailable(RoundtableUnavailableReason.AMBIGUOUS_SAVED_TABLE)
        // Presence must include malformed/empty authoritative vaults. exists() alone is insufficient.
        val present = custody.authoritativeStatePresent()
        if (present) {
            check(custody.exists())
            custody.withSecretFileDescriptor { check(it >= 0) }
        } else check(!legacy && !v3 && !temporary)
        if (legacy && implementation == RoundtableImplementation.V3) {
            throw RoundtableStorageUnavailable(RoundtableUnavailableReason.LEGACY_SAVED_TABLE)
        }
        if ((v3 || temporary) && implementation == RoundtableImplementation.LEGACY) {
            throw RoundtableStorageUnavailable(RoundtableUnavailableReason.V3_SAVED_TABLE)
        }
        return when {
            legacy -> RoundtableStoredLayout.LEGACY
            v3 -> RoundtableStoredLayout.V3
            temporary -> RoundtableStoredLayout.UNCOMMITTED_V3
            else -> RoundtableStoredLayout.EMPTY
        }
    }

    private fun inspectLegacyTree(directory: File, depth: Int): Boolean {
        check(depth < 8)
        var substantive = false
        for (file in children(directory)) {
            val stat = checkNotNull(inspector.stat(file))
            if (stat.directory) {
                requireDirectory(stat)
                if (inspectLegacyTree(file, depth + 1)) substantive = true
            } else {
                requireFile(stat)
                if (file.name in LEGACY_LOCKS) check(stat.size == 0L) else substantive = true
            }
        }
        return substantive
    }

    private fun children(directory: File, maxEntries: Int = 256): List<File> {
        if (inspector.stat(directory) == null) return emptyList()
        return Files.newDirectoryStream(directory.toPath()).use { stream ->
            val result = ArrayList<File>()
            for (entry in stream) { check(result.size < maxEntries); result.add(entry.toFile()) }
            result
        }
    }
    private fun requireDirectory(stat: RoundtablePathStat) { check(stat.directory && stat.owned && stat.private) }
    private fun requireFile(stat: RoundtablePathStat) { check(stat.regular && stat.owned && stat.private && stat.singleLink) }

    private companion object {
        const val MAX_LEGACY_PROVISIONAL_BYTES = 512L * 1024
        // roundtable_telemetry.rs opens these bounded non-authoritative Android diagnostics.
        val LEGACY_DIAGNOSTICS = setOf("performance-relay-feed-v4.jsonl", "performance-telemetry-v1.jsonl")
        val LEGACY_LOCKS = setOf(".roundtable-private-write.lock", ".roundtable-session.lock")
        val LEGACY_PROVISIONAL = Regex("\\.rt-mobile-[0-9a-f]{32}\\.provisional")
        val LEGACY_DIRECTORIES = setOf("protocol", "protected-anchor", "witness", "wallet", "invitations")
    }
}
