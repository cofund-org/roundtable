/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable

import org.roundtable.engine.BrowserTableWalletKind


internal fun BrowserTableWalletKind.toSessionValue(): RoundtableSessionWalletKind = when (this) {
    BrowserTableWalletKind.SCRIPT_MULTISIG -> RoundtableSessionWalletKind.SCRIPT_MULTISIG
    BrowserTableWalletKind.MUSIG2 -> RoundtableSessionWalletKind.MUSIG2
    BrowserTableWalletKind.FROST -> RoundtableSessionWalletKind.FROST
}
