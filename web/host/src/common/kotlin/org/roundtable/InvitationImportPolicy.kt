/*
 * Copyright 2026 Bitcoin MDK contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package org.roundtable

internal const val ROUNDTABLE_INVITATION_MIME =
    "application/vnd.roundtable-invitation"
internal const val ROUNDTABLE_INVITATION_EXTENSION = "seat"
internal const val ROUNDTABLE_INVITATION_FILE_SUFFIX = ".$ROUNDTABLE_INVITATION_EXTENSION"
internal const val ROUNDTABLE_TABLE_EXTENSION = "table"
internal const val ROUNDTABLE_TABLE_FILE_SUFFIX = ".$ROUNDTABLE_TABLE_EXTENSION"
internal const val ROUNDTABLE_TABLE_MIME = "application/vnd.roundtable-table"
// Host copy bound; V3's native attachment decoder is the final authority.
internal const val ROUNDTABLE_TABLE_MAX_BYTES = 128 * 1024

internal enum class OpenFileNameKind { Seat, Table, Bin, Other }

internal fun openFileNameKind(name: String?): OpenFileNameKind {
    val value = name?.takeIf { it.isNotBlank() } ?: return OpenFileNameKind.Other
    return when {
        value.endsWith(".bin") -> OpenFileNameKind.Bin
        value.endsWith(ROUNDTABLE_INVITATION_FILE_SUFFIX) -> OpenFileNameKind.Seat
        value.endsWith(ROUNDTABLE_TABLE_FILE_SUFFIX) -> OpenFileNameKind.Table
        else -> OpenFileNameKind.Other
    }
}

internal fun withFileSuffix(name: String, suffix: String, otherSuffix: String): String = when {
    name.endsWith(suffix) -> name
    name.endsWith(otherSuffix) -> name.dropLast(otherSuffix.length) + suffix
    else -> name + suffix
}

internal fun looksLikeTableFilePrefix(bytes: ByteArray): Boolean {
    if (bytes.size < 8) return false
    val head = bytes.copyOf(8)
    return head.contentEquals(TABLE_RECOVERY_MAGIC) || head.contentEquals(FROST_RECOVERY_MAGIC)
}

private val TABLE_RECOVERY_MAGIC = "RTBLRCV1".encodeToByteArray()
private val FROST_RECOVERY_MAGIC = "RTBLF445".encodeToByteArray()

internal enum class ExportedInvitationLocation {
    DATA,
    STREAM,
}

internal object InvitationImportPolicy {
    fun exportedLocation(
        action: String?,
        mimeType: String?,
        hasData: Boolean,
        hasStream: Boolean,
        clipItemCount: Int,
        clipMatchesStream: Boolean,
        clipHasExtraPayload: Boolean,
        hasNestedIntent: Boolean,
    ): ExportedInvitationLocation? {
        if (
            mimeType != ROUNDTABLE_INVITATION_MIME || hasNestedIntent
        ) {
            return null
        }
        return when (action) {
            "android.intent.action.VIEW" ->
                ExportedInvitationLocation.DATA.takeIf {
                    hasData && !hasStream && clipItemCount == 0
                }
            "android.intent.action.SEND" ->
                ExportedInvitationLocation.STREAM.takeIf {
                    !hasData &&
                        hasStream &&
                        clipItemCount in 0..1 &&
                        !clipHasExtraPayload &&
                        (clipItemCount == 0 || clipMatchesStream)
                }
            else -> null
        }
    }

    fun acceptsExportedMetadata(reportedMimeType: String?, size: Long?): Boolean =
        reportedMimeType == ROUNDTABLE_INVITATION_MIME && isBoundedSize(size)

    fun acceptsPickerMetadata(
        reportedMimeType: String?,
        displayName: String?,
        size: Long?,
    ): Boolean {
        if (!isBoundedSize(size)) return false
        val missingName = displayName.isNullOrBlank()
        val kind = if (missingName) null else openFileNameKind(displayName)
        if (reportedMimeType == ROUNDTABLE_INVITATION_MIME) {
            return missingName || kind == OpenFileNameKind.Seat || kind == OpenFileNameKind.Bin
        }
        if (reportedMimeType != null && reportedMimeType != "application/octet-stream") {
            return false
        }
        return kind == OpenFileNameKind.Seat || kind == OpenFileNameKind.Bin
    }

    fun effectiveSize(descriptorSize: Long, reportedSize: Long?): Long? = when {
        descriptorSize >= 0 -> descriptorSize
        reportedSize != null && reportedSize >= 0 -> reportedSize
        else -> null
    }

    fun acceptsContentUri(scheme: String?, authority: String?): Boolean =
        scheme == "content" && !authority.isNullOrBlank()

    private fun isBoundedSize(size: Long?): Boolean =
        size != null && size in 1..ROUNDTABLE_INVITATION_MAX_BYTES
}
