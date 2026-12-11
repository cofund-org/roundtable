/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import org.roundtable.engine.BrowserTableWalletKind


internal fun BrowserTableWalletKind.toSessionValue(): RoundtableSessionWalletKind = when (this) {
    BrowserTableWalletKind.SCRIPT_MULTISIG -> RoundtableSessionWalletKind.SCRIPT_MULTISIG
    BrowserTableWalletKind.MUSIG2 -> RoundtableSessionWalletKind.MUSIG2
    BrowserTableWalletKind.FROST -> RoundtableSessionWalletKind.FROST
    BrowserTableWalletKind.POST_QUANTUM -> RoundtableSessionWalletKind.POST_QUANTUM
}
