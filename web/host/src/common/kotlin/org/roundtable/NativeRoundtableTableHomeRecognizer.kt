/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable

import java.io.File
import org.roundtable.engine.BrowserTableTableHome
import org.roundtable.engine.browserTableRecognizeTableHome

/** The one native definition of a saved table's folder (S16). */
internal object NativeRoundtableTableHomeRecognizer : RoundtableTableHomeRecognizer {
    override fun recognize(v3: File): RoundtableTableHome =
        when (browserTableRecognizeTableHome(v3.absolutePath)) {
            BrowserTableTableHome.EMPTY -> RoundtableTableHome.EMPTY
            BrowserTableTableHome.UNCOMMITTED -> RoundtableTableHome.UNCOMMITTED
            BrowserTableTableHome.TABLE -> RoundtableTableHome.TABLE
        }
}
