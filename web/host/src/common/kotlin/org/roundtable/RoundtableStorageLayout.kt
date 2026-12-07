/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

internal class RoundtableStorageUnavailable(
    val reason: RoundtableUnavailableReason = RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE,
) : IllegalStateException(reason.message)

internal enum class RoundtableImplementation { V3, LEGACY }
internal enum class RoundtableStoredLayout { EMPTY, UNCOMMITTED_V3, V3, LEGACY }

internal data class RoundtablePathStat(
    val directory: Boolean,
    val regular: Boolean,
    val owned: Boolean,
    val private: Boolean,
    val singleLink: Boolean,
    val size: Long,
)

/** Missing is distinct from unreadable; implementations must not follow symbolic links. */
internal fun interface RoundtablePathInspector {
    fun stat(file: HostFile): RoundtablePathStat?
}

/** What a table's native `v3` folder holds, as native itself recognises it. */
internal enum class RoundtableTableHome { EMPTY, UNCOMMITTED, TABLE }
