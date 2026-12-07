package org.roundtable.ui.shell

import kotlin.test.Test
import kotlin.test.assertEquals

class AppleLayoutTest {
    @Test fun phoneNeverUsesTheTabletShell() {
        for ((width, height) in listOf(393f to 852f, 932f to 430f, 1180f to 788f))
            assertEquals(RoundtableLayout.PHONE, appleRoundtableLayoutFor(false, width, height))
    }
    @Test fun largePortraitTabletStillUsesMobile() {
        assertEquals(RoundtableLayout.PHONE, appleRoundtableLayoutFor(true, 1024f, 1366f))
        assertEquals(RoundtableLayout.WIDE, appleRoundtableLayoutFor(true, 1366f, 1024f))
        assertEquals(RoundtableLayout.WIDE, appleRoundtableLayoutFor(true, 1024f, 768f))
    }
    @Test fun narrowOrSquareWindowsStayMobile() {
        assertEquals(RoundtableLayout.PHONE, appleRoundtableLayoutFor(true, 899f, 600f))
        assertEquals(RoundtableLayout.WIDE, appleRoundtableLayoutFor(true, 900f, 600f))
        assertEquals(RoundtableLayout.PHONE, appleRoundtableLayoutFor(true, 1000f, 1000f))
    }
    @Test fun invalidGeometryCannotSelectWide() {
        for ((width, height) in listOf(Float.NaN to 600f, Float.POSITIVE_INFINITY to 600f, 1000f to 0f, 1000f to Float.NaN))
            assertEquals(RoundtableLayout.PHONE, appleRoundtableLayoutFor(true, width, height))
    }
}
