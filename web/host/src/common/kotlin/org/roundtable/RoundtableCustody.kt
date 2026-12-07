/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

internal const val TABLE_CUSTODY_BYTES = 96

internal data class RoundtableSoftwareCustodyMint(
    val blob: ByteArray,
    val words: List<String>,
)

internal fun writeTableCustody(
    custody: RoundtableRuntimeCustody,
    softwareCustody: ByteArray,
) {
    if (custody.authoritativeStatePresent()) {
        check(custody.exists()) { "The table custody is unavailable" }
        softwareCustody.fill(0)
        return
    }
    try {
        require(softwareCustody.size == TABLE_CUSTODY_BYTES) { "The table custody is unusable" }
        custody.createExclusive(TABLE_CUSTODY_BYTES) { dest -> softwareCustody.copyInto(dest) }
    } finally {
        softwareCustody.fill(0)
    }
}

/** Create fresh mnemonic-backed custody for an uninitialized software wallet. */
internal fun createSoftwareTableCustody(custody: RoundtableRuntimeCustody) {
    writeTableCustody(custody, org.roundtable.engine.browserTableMintSoftwareCustody().blob)
}
