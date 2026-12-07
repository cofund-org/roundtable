/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.flow.StateFlow

internal class RoundtableUnloadUnavailable(message: String) : IllegalStateException(message)

/** Local, authenticated refusals which the UI can explain without disclosing native details. */
internal enum class RecoveryFileRefusal(val notice: String) {
    WRONG_NETWORK("This recovery file belongs to a different Bitcoin network."),
    EXISTING_SEAT("This profile already holds a seat at this table. Open the recovery file saved for that seat."),
}
internal class RoundtableRecoveryFileRefused(val reason: RecoveryFileRefusal) : IllegalArgumentException(reason.notice)

/** Safe admission feedback; native/transport exception messages never cross the UI boundary. */
internal class RoundtableTableCapacityException(val limit: Int) :
    IllegalStateException("This device has reached its limit of $limit open tables")



/**
 * The selected projection exists for UI compatibility only. Commands queued by the UI capture
 * [tableRepository] first; changing selection never changes an in-flight command's owner.
 * [executionSnapshots] is the independent aggregate used by the one process lifecycle owner.
 */
internal interface MultiTableRoundtableRepository : RoundtableRepository {
    val tables: StateFlow<List<RoundtableTableSummary>>
    val selectedTableId: StateFlow<String?>
    /** Authenticated members currently admitting native commands, independent of the displayed snapshot. */
    val readyTableIds: StateFlow<Set<String>>
    val executionSnapshots: StateFlow<RoundtableSnapshot>
    val supportsMultipleTables: Boolean get() = true
    val memberLimit: Int get() = ROUNDTABLE_LOADED_TABLE_LIMIT
    fun tableRepository(tableId: String): RoundtableRepository
    /** A missing presentation owner is distinct from a failed/uncertain catalog lookup. */
    fun tableRepositoryOrNull(tableId: String): RoundtableRepository? =
        if (tables.value.any { it.id == tableId }) tableRepository(tableId) else null
    suspend fun unloadTable(tableId: String, revision: Long) { error("Unloading is unavailable") }
    suspend fun identifyRecoveryFile(file: HostFile): RoundtableSavedTableFile? = null
    suspend fun loadSavedTable(file: HostFile, expected: RoundtableSavedTableFile) { error("Loading is unavailable") }
    fun selectTable(tableId: String)
    /** The table the person opened last, in this run or an earlier one, while it is still in [tables]. */
    val lastOpenedTableId: String? get() = null
    /**
     * The table fingerprint of the invitation the workspace holds open, if any. An open invitation,
     * a declined one included, is shown over every table until it is closed.
     */
    val openInvitationContext: String? get() = null
    val invitationContexts: kotlinx.coroutines.flow.Flow<String?>
        get() = kotlinx.coroutines.flow.flowOf(openInvitationContext)
    /** Foreground presentation priority only; null means the collection or an admission screen. */
    fun setDisplayedTable(tableId: String?) = Unit
    /** Explicit collection entry asks for one fair freshness pass; it grants no routine polling. */
    fun requestWalletOverviewRefresh() = Unit
    /** Remember collection demand across initial owner loading, separately from other overlays. */
    fun setWalletOverviewVisible(visible: Boolean) = Unit
}

internal val RoundtableRepository.executionSnapshots: StateFlow<RoundtableSnapshot>
    get() = (this as? MultiTableRoundtableRepository)?.executionSnapshots ?: snapshots
