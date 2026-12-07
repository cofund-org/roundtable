/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

internal enum class RoundtableStoreKind { ORIGINAL, ATTEMPT, TABLE }

/** An immutable descriptor, never a caller-supplied filesystem path or custody alias. */
internal data class RoundtableStoreTarget(
    val kind: RoundtableStoreKind,
    val storageId: String? = null,
) {
    init {
        require(if (kind == RoundtableStoreKind.ORIGINAL) storageId == null else validCatalogId(storageId))
    }
    val localId: String get() = storageId ?: catalogHash("roundtable/original-local-table/v1")
    val custodyPurpose: RoundtableSecretPurpose get() = when (kind) {
        RoundtableStoreKind.ORIGINAL -> RoundtableSecretPurpose.RuntimeCustody
        RoundtableStoreKind.ATTEMPT -> RoundtableSecretPurpose.runtimeAttempt(requireNotNull(storageId))
        RoundtableStoreKind.TABLE -> RoundtableSecretPurpose.runtimeTable(requireNotNull(storageId))
    }
    fun home(root: HostFile): HostFile = when (kind) {
        RoundtableStoreKind.ORIGINAL -> HostFile(root, "runtime")
        RoundtableStoreKind.ATTEMPT -> HostFile(root, "attempts/${requireNotNull(storageId)}")
        RoundtableStoreKind.TABLE -> HostFile(root, "tables/${requireNotNull(storageId)}")
    }
    fun nativeHome(root: HostFile): HostFile = HostFile(home(root), "v3")
    companion object {
        fun original() = RoundtableStoreTarget(RoundtableStoreKind.ORIGINAL)
        fun attempt(id: String) = RoundtableStoreTarget(RoundtableStoreKind.ATTEMPT, id)
        fun table(id: String) = RoundtableStoreTarget(RoundtableStoreKind.TABLE, id)
    }
}

internal enum class RoundtableCatalogEntryKind { MEMBER, NOTICE, RETIRED_MEMBER }
/** Loading is local to this profile; membership, custody and the protected store survive unload. */
internal enum class RoundtableMemberLoad { LOADED, UNLOADING, UNLOADED, RELOADING }
internal enum class RoundtableInstallationKind { CREATE, ACCEPT, RESTORE }

/** Display metadata is advisory. The workspace authenticates native identity before using it. */
internal data class RoundtableCatalogEntry(
    val localId: String,
    val kind: RoundtableCatalogEntryKind,
    val target: RoundtableStoreTarget? = null,
    val contextFingerprint: String? = null,
    val seatNumber: Int? = null,
    val walletId: String? = null,
    val tableName: String? = null,
    val retirementPending: Boolean = false,

    /** RESTORE learns its signer from authenticated native state, never an enrollment choice. */
    val restored: Boolean = false,
    val load: RoundtableMemberLoad = RoundtableMemberLoad.LOADED,
    val loadRevision: Long = 0L,
    val verifiedRecoveryDigest: String? = null,
) {
    val occupiesMemberSlot: Boolean get() = kind == RoundtableCatalogEntryKind.MEMBER && load != RoundtableMemberLoad.UNLOADED
    val selectable: Boolean get() = load == RoundtableMemberLoad.LOADED
}

/**
 * The routing half of a native installation transaction. ACCEPT deliberately stores no bearer
 * capsule; the native decision store owns consent and its frozen initial member-name choice.
 */
internal data class RoundtableInstallation(
    val localId: String,
    val target: RoundtableStoreTarget,
    val kind: RoundtableInstallationKind,
    val contextFingerprint: String? = null,
    val seatNumber: Int? = null,
    val createDraft: RoundtableTableDraft? = null,
    val walletRelayUrls: List<String> = emptyList(),
    val formationRelayUrls: List<String> = emptyList(),

) {
    companion object {
        fun acceptance(
            target: RoundtableStoreTarget,
            contextFingerprint: String,
            seatNumber: Int,
            localId: String = target.localId,

        ) = RoundtableInstallation(localId, target, RoundtableInstallationKind.ACCEPT,
            contextFingerprint, seatNumber)
    }
}

internal data class RoundtableCatalogSnapshot(
    val entries: List<RoundtableCatalogEntry> = emptyList(),
    val installation: RoundtableInstallation? = null,
    val lastSelectedId: String? = null,
    val migrationRequired: Boolean = true,
) {
    val occupiedMemberSlots: Int get() = (entries.filter { it.occupiesMemberSlot }.map { it.localId } +
        listOfNotNull(installation?.localId)).distinct().size
    fun entry(localId: String): RoundtableCatalogEntry? = entries.firstOrNull { it.localId == localId }
    fun context(contextFingerprint: String): RoundtableCatalogEntry? =
        entries.firstOrNull { it.contextFingerprint == contextFingerprint }
}

internal fun validCatalogId(value: String?): Boolean = value != null && Regex("[a-f0-9]{64}").matches(value)
internal fun catalogHash(value: String): String =
    hostSha256(value.encodeToByteArray()).joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
