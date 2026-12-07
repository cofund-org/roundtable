package org.roundtable

import kotlinx.serialization.Serializable

/** Public accepted-invitation facts only; no installed member or signing authority. */
@Serializable data class RoundtableSetupContext(
    val localId: String,
    val tableFingerprint: String,
    val network: String,
    val tableName: String?,
    val threshold: Int?,
    val participantCount: Int?,
    val seatNumber: Int?,
    val walletType: RoundtableWalletType?,
    val decisionId: String? = null,
)

enum class RoundtableSetupPendingPhase { CHECKING, NEEDS_RECHECK }

/** Local collection identity is independent of a user-chosen name and native wallet identity. */
@Serializable data class RoundtableTableSummary(
    val id: String,
    val snapshot: RoundtableSnapshot,
    val occupied: Boolean = true,

    val loadRevision: Long = 0L,
    val recoveryFileVerified: Boolean = false,
)

/** The public name supplied by this catalog entry, when known. */
val RoundtableTableSummary.savedTableName: String? get() = when (val snapshot = snapshot) {
    is RoundtableSnapshot.Opening -> snapshot.tableName
    is RoundtableSnapshot.SetupPending -> snapshot.context.tableName
    is RoundtableSnapshot.Wallet -> snapshot.tableName
    is RoundtableSnapshot.CreatorFormation -> snapshot.tableName
    is RoundtableSnapshot.Joining -> snapshot.tableName
    is RoundtableSnapshot.FormationFailed -> snapshot.tableName
    is RoundtableSnapshot.Canceled -> snapshot.cancellation.tableName
    is RoundtableSnapshot.InvitationReview -> snapshot.facts.tableName
    else -> null
}

/** A saved table that cannot open, or a completed setup retirement, offers no replacement custody. */
enum class RoundtableUnavailableReason(val message: String) {
    SETUP_ENDED("This table setup has ended. Its retained public updates remain saved on this device."),
    LEGACY_SAVED_TABLE("This saved table needs the earlier app implementation. Its data has been preserved."),
    V3_SAVED_TABLE("This saved table needs the current app implementation. Its data has been preserved."),
    AMBIGUOUS_SAVED_TABLE("More than one saved table layout was found. The saved data has been preserved."),
    SAVED_TABLE_UNAVAILABLE("The saved table could not be opened. Its data has been preserved."),
}
