/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RestoreScreenCopyTest {
    @Test fun theFileStepExplainsBothOutcomes() {
        assertEquals("Open or restore a table", RestoreCopy.Headline)
        assertTrue(RestoreCopy.Body.contains("seat is saved on this device"))
        assertTrue(RestoreCopy.Body.contains("need your recovery phrase"))
        assertEquals("Choose file", RestoreCopy.Choose)
        assertEquals("Change file", RestoreCopy.Change)
    }

    @Test fun restoreUsesTheSameNamesAsTheRecoveryKit() {
        assertEquals("Table file (.table)", RestoreCopy.FileTitle)
        assertEquals(RecoveryKitCopy.FileTitle, RestoreCopy.FileTitle)
        assertEquals("Recovery phrase", RestoreCopy.KeyTitle)
        assertEquals(RecoveryKitCopy.KeyTitle, RestoreCopy.KeyTitle)
        assertEquals("The words stay on this device.", RestoreCopy.KeyBody)
        assertTrue(RestoreCopy.FrostNote.contains("with your own recovery phrase"))
    }
}
