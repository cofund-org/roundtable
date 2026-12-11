package org.roundtable.ui.format

import org.roundtable.formatSats
import org.roundtable.MINUS_SIGN
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import org.roundtable.ui.theme.RoundtableType


/**
 * The wallet balance as one text node (`wallet_balance` must contain the contiguous
 * "12,345 sats"): the figure in the balance style (700 44 mono −.045em, [ink]) and, after a
 * space, the unit in monoUnit15 at [unitColor] (ink 45%). Render it with
 * `style = RoundtableType.balance` and `softWrap = false`; pass [btcFormat] output and `"BTC"`
 * for the toggled unit.
 */
fun balanceAnnotated(figure: String, unit: String, ink: Color, unitColor: Color): AnnotatedString =
    buildAnnotatedString {
        withStyle(RoundtableType.balance.toSpanStyle().copy(color = ink)) { append(figure) }
        append(' ')
        withStyle(RoundtableType.monoUnit15.toSpanStyle().copy(color = unitColor)) { append(unit) }
    }

/** `+12,345 sats` / `−5,500 sats` — an activity amount with its explicit sign and unit. */
fun formatSignedSats(sats: Long, unit: String = "sats"): String =
    (if (sats >= 0) "+" else "") + formatSats(sats) + " " + unit

/**
 * `btcFmt(sats)`: sats as BTC with trailing zeros trimmed and at least two decimals
 * (1250000 → `0.0125`, 0 → `0.00`, 100000000 → `1.00`). Render it with `softWrap = false`.
 */
fun btcFormat(sats: Long): String {
    val negative = sats < 0
    val abs = if (negative) -sats else sats
    val whole = abs / 100_000_000L
    val fraction = (abs % 100_000_000L).toString().padStart(8, '0').trimEnd('0')
    val decimals = when (fraction.length) {
        0 -> "00"
        1 -> fraction + "0"
        else -> fraction
    }
    val text = "$whole.$decimals"
    return if (negative) "$MINUS_SIGN$text" else text
}

/** The alpha the design gives the middle address groups. */
const val ADDRESS_MIDDLE_ALPHA: Float = 0.45f

/**
 * `chunkAddr(a)`: 4-character groups separated by spaces; the first and last group weight 600 in
 * ink, the middle groups weight 400 in ink 45%. One text node, so tests can read the whole
 * address from it.
 */
fun chunkAddress4(address: String, ink: Color): AnnotatedString {
    val groups = address.chunked(4)
    val edge = SpanStyle(fontWeight = FontWeight.W600, color = ink)
    val middle = SpanStyle(fontWeight = FontWeight.W400, color = ink.copy(alpha = ADDRESS_MIDDLE_ALPHA))
    return buildAnnotatedString {
        groups.forEachIndexed { index, group ->
            if (index > 0) append(' ')
            val isEdge = index == 0 || index == groups.lastIndex
            withStyle(if (isEdge) edge else middle) { append(group) }
        }
    }
}

/** The Receive panel's address text — exactly `address.chunked(12).joinToString(" ")` (a test pins it). */
fun receiveAddressText(address: String): String = address.chunked(12).joinToString(" ")

/**
 * The receive address styled like [chunkAddress4] over its 12-character groups: first and last
 * group 600 ink, the rest ink 45%. Its plain text equals [receiveAddressText].
 */
fun receiveAddressAnnotated(address: String, ink: Color, middleInk: Color = ink.copy(alpha = ADDRESS_MIDDLE_ALPHA)): AnnotatedString {
    val groups = address.chunked(12)
    val edge = SpanStyle(fontWeight = FontWeight.W600, color = ink)
    val middle = SpanStyle(fontWeight = FontWeight.W400, color = middleInk)
    return buildAnnotatedString {
        groups.forEachIndexed { index, group ->
            if (index > 0) append(' ')
            val isEdge = index == 0 || index == groups.lastIndex
            withStyle(if (isEdge) edge else middle) { append(group) }
        }
    }
}

/** `{first 8}…{last 8}` with U+2026; short ids are returned untouched. */
fun abbreviateTxid(txid: String): String =
    if (txid.length <= 16) txid else txid.take(8) + "…" + txid.takeLast(8)

/**
 * Public-network explorer for an exact transaction. Regtest has no public explorer.
 * Mutinynet and Shrincsnet use their own sites; the other public networks use mempool.space.
 */
fun explorerTransactionUrl(network: String, txid: String): String? {
    if (txid.isBlank()) return null
    return when (network.trim().lowercase()) {
        "mutinynet" -> "https://mutinynet.com/tx/$txid"
        "shrincsnet" -> "https://mempool.shrincsnet.com/tx/$txid"
        "signet" -> "https://mempool.space/signet/tx/$txid"
        "testnet", "testnet3", "testnet4" -> "https://mempool.space/testnet/tx/$txid"
        "mainnet", "bitcoin" -> "https://mempool.space/tx/$txid"
        else -> null
    }
}

/** The page where Shrincsnet gives test coins; "Get test coins" copies the address and opens it. */
const val SHRINCSNET_FAUCET_URL = "https://faucet.shrincsnet.com"

/** Title on the explorer pill, or null when [explorerTransactionUrl] would hide it. */
fun explorerTransactionLabel(network: String): String? = when (network.trim().lowercase()) {
    "mutinynet" -> "Open in Mutinynet"
    "shrincsnet" -> "Open in Shrincsnet"
    "signet", "testnet", "testnet3", "testnet4", "mainnet", "bitcoin" -> "Open in explorer"
    else -> null
}
