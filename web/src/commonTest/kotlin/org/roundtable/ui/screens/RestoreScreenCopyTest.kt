/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable.ui.screens

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RestoreScreenCopyTest {
    @Test fun theScreenSaysExactlyWhatWasAgreed() {
        assertEquals("Restore a table", RestoreCopy.Kicker)
        assertEquals("Bring a table back.", RestoreCopy.Headline)
        assertEquals(
            "Use your recovery phrase and the RoundTable recovery file. For FROST, any member’s valid copy works; your phrase alone cannot restore the table.",
            RestoreCopy.Body,
        )
        assertEquals("The RoundTable file", RestoreCopy.FileTitle)
        assertEquals("A .table file you saved when the table formed.", RestoreCopy.FileEmpty)
        assertEquals("Choose", RestoreCopy.Choose)
        assertEquals("Your key", RestoreCopy.KeyTitle)
        assertEquals(
            "The twelve recovery words for your seat. They never leave this device.",
            RestoreCopy.KeyBody,
        )
        assertEquals("ridge gasp velvet …", RestoreCopy.WordsPlaceholder)
        assertEquals("Restore table", RestoreCopy.Submit)
        assertEquals(
            "Restoring recovers your table identity and wallet key, then checks wallet activity. Other members do not need to be online to recover from a valid FROST file. ${RecoveryKitCopy.FrostMissingFileNote}",
            RestoreCopy.Footer,
        )
    }

    @Test fun theFileTypeThisScreenNamesIsTheOneTheHostReads() {
        assertTrue(RestoreCopy.FileEmpty.contains(".table"))
        for (line in RestoreCopy.All) {
            assertFalse(line.contains(".roundtable"), "\"$line\" names .roundtable")
            assertFalse(line.contains(".seat"), "\"$line\" names .seat")
        }
    }

    @Test fun restoreDoesNotClaimTheWordsLeaveTheDevice() {
        assertTrue(RestoreCopy.KeyBody.contains("never leave this device"))
        assertTrue(RestoreCopy.Footer.contains("Other members do not need to be online"))
        assertTrue(RestoreCopy.Footer.contains("no valid recovery file remains"))
        for (line in RestoreCopy.All) {
            assertFalse(line.contains("skip", ignoreCase = true), "\"$line\" offers a skip")
        }
    }
}
