/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.roundtable.RoundtableRecoveryKit
import org.roundtable.recoveryArchiveFileName

class RecoveryKitCopyTest {
    @Test fun theScreenSaysExactlyWhatWasAgreed() {
        assertEquals("Formed", RecoveryKitCopy.Formed)
        assertEquals("Recovery kit", RecoveryKitCopy.Kicker)
        assertEquals("Two things bring this wallet back", RecoveryKitCopy.Title)
        assertEquals("Recovery phrase", RecoveryKitCopy.KeyTitle)
        assertEquals("Reveal", RecoveryKitCopy.Reveal)
        assertEquals("I wrote them down", RecoveryKitCopy.WrittenDown)
        assertEquals("Table file (.table)", RecoveryKitCopy.FileTitle)
        assertEquals("Save file", RecoveryKitCopy.SaveFile)
        assertEquals("Copy descriptors", RecoveryKitCopy.CopyDescriptor)
        assertEquals("Open wallet", RecoveryKitCopy.OpenWallet)
        assertEquals("Paper or metal. Never a photo.", RecoveryKitCopy.PaperNote)
    }

    @Test fun theFileTypeThisScreenNamesIsTheOneTheHostWrites() {
        assertTrue(RecoveryKitCopy.FileTitle.endsWith("(.table)"))
        for (line in RecoveryKitCopy.All) {
            assertFalse(line.contains(".seat"), "\"$line\" names .seat")
            assertFalse(line.contains(".roundtable"), "\"$line\" names .roundtable")
        }
    }

    @Test fun openWalletWaitsForThePhraseNotTheFile() {
        val kit = RoundtableRecoveryKit(
            tableName = "Family fund",
            fileName = "family-fund.table",
            threshold = 2,
            participantCount = 3,
        )
        assertFalse(kit.canOpenWallet)
        assertFalse(kit.copy(fileSaved = true).canOpenWallet)
        assertTrue(kit.copy(wordsConfirmed = true).canOpenWallet)
        assertTrue(kit.copy(fileSaved = true, wordsConfirmed = true).canOpenWallet)
        assertFalse(kit.copy(wordsConfirmed = true, saving = true).canOpenWallet)
    }

    @Test fun theArchiveNameIsTheTableSlug() {
        assertEquals("family-fund.table", recoveryArchiveFileName("Family Fund"))
        assertEquals("table.table", recoveryArchiveFileName("***"))
        assertEquals("table.table", recoveryArchiveFileName("旅行基金"))
        assertEquals("family-fund-seat-2.table", recoveryArchiveFileName("Family Fund", 2))
        for (seat in 1..2) assertEquals("family-fund.table",
            recoveryArchiveFileName("Family Fund", seat, org.roundtable.RoundtableWalletType.FROST))
    }
}
