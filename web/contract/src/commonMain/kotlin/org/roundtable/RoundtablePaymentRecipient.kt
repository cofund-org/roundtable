package org.roundtable

/**
 * What a person typed or pasted into the address field, reduced to the address in it.
 *
 * Copying an address off a web page often brings more than the address: a line break and the
 * amount beside it, a mark that sets the reading direction, a `bitcoin:` link around it. None of
 * that can be part of an address, so none of it is kept:
 *
 * - characters that are never drawn (zero-width spaces and joiners, direction marks, a byte-order
 *   mark) are removed;
 * - a `bitcoin:` link is reduced to the address it names;
 * - an address broken across lines or typed in groups is joined;
 * - where the text holds one address among other words, the address alone is kept;
 * - an address pasted twice over is kept once.
 *
 * Text with no address in it is returned with its spacing tidied and nothing else changed, so a
 * person still sees what they entered. Whether an address is valid, and for which network, is
 * decided when the payment is prepared and never here.
 */
fun paymentRecipientText(text: String): String {
    val pieces = mutableListOf<String>()
    val piece = StringBuilder()
    fun close() {
        if (piece.isNotEmpty()) pieces += piece.toString().withoutLink()
        piece.clear()
    }
    for (character in text) when {
        character.isWhitespace() -> close()
        character.category == CharCategory.FORMAT || character.category == CharCategory.CONTROL -> Unit
        else -> piece.append(character)
    }
    close()
    val words = pieces.filter { it.isNotEmpty() }
    val joined = words.joinToString("")
    if (joined.looksLikeAnAddress()) return joined
    val addresses = words.filter { it.looksLikeAnAddress() }.distinct()
    if (addresses.size == 1) return addresses.single()
    if (joined.length % 2 == 0) {
        val half = joined.substring(0, joined.length / 2)
        if (joined.endsWith(half) && half.looksLikeAnAddress()) return half
    }
    return words.joinToString(" ")
}

/**
 * A typed or pasted amount or fee rate as the whole number it writes: without the spaces, marks
 * and line breaks that come along with copied text, without a trailing "sats" or "sat/vB", and
 * without the commas, apostrophes or underscores that group a number's digits in threes. Anything
 * else is kept as it was entered, for the form to say what is wrong with it. A decimal point is
 * never read as a grouping mark: "0.001" pasted from an amount in bitcoin must not become 1 sat.
 */
fun paymentNumberText(text: String): String {
    val visible = text.filterNot { it.isWhitespace() || it.category == CharCategory.FORMAT || it.category == CharCategory.CONTROL }
    val unit = UNITS.firstOrNull { visible.endsWith(it, ignoreCase = true) && visible.length > it.length && visible[visible.length - it.length - 1].isAsciiDigit() }
    val number = if (unit == null) visible else visible.dropLast(unit.length)
    val groups = number.split(',', '\'', '_', '’')
    val grouped = groups.size > 1 && groups.first().length in 1..3 && groups.drop(1).all { it.length == 3 } &&
        groups.all { group -> group.all { it.isAsciiDigit() } }
    return when {
        grouped -> groups.joinToString("")
        number.isNotEmpty() && number.all { it.isAsciiDigit() } -> number
        else -> visible
    }
}

private val UNITS = listOf("sat/vB", "sats", "sat")
private fun Char.isAsciiDigit() = this in '0'..'9'

/** The Send form with each field reduced to what it can hold: an address, and two whole numbers. */
fun RoundtableSendDraft.tidied(): RoundtableSendDraft =
    copy(recipient = paymentRecipientText(recipient), amount = paymentNumberText(amount), feeRate = paymentNumberText(feeRate))

/**
 * Why text that could not be read as an address could not be, where its shape says so, in words a
 * person can act on. Null when there is nothing more to say than that it is not an address.
 */
fun paymentRecipientProblem(recipient: String): String? {
    if (recipient.any { it.isWhitespace() }) {
        // Words around an address, or two addresses. Words with no address among them are just not one.
        return if (recipient.split(' ').any { it.looksLikeAnAddress() }) "That is more than an address. Enter the address on its own." else null
    }
    otherKindOfText(recipient)?.let { return it }
    val prefix = SEGWIT_PREFIXES.firstOrNull { recipient.startsWith(it, ignoreCase = true) }
    if (prefix == null) {
        // The shape of an older address, so what is wrong is a character in it.
        return if (recipient.looksLikeAnAddress()) WRONG_CHARACTER else null
    }
    if (recipient != recipient.lowercase() && recipient != recipient.uppercase())
        return "An address is all lower case or all upper case, never a mix. Check it against the original."
    val data = recipient.lowercase().removePrefix(prefix)
    val stray = data.indices.firstOrNull { data[it] !in BECH32_ALPHABET }
    if (stray != null) {
        // A character outside the basic plane is two halves here. Name it whole or not at all.
        val character = data[stray]
        val named = if (character.isSurrogate()) "A character in this" else "“$character”"
        return if (character.isSurrogate()) "$named is not one an address uses. Check it against the original."
        else "$named is not a character this kind of address uses. Check it against the original."
    }
    if (data.length !in SEGWIT_DATA_LENGTHS) {
        val lengths = SEGWIT_DATA_LENGTHS.map { prefix.length + it }
        return "This has ${recipient.length} characters. An address that starts “$prefix” has ${lengths.first()} or " +
            "${lengths.last()}, so part of it may be missing or repeated."
    }
    return WRONG_CHARACTER
}

private const val WRONG_CHARACTER =
    "This address does not add up: at least one of its characters is wrong. Copy it again from where it came from."

/** Things people paste into an address field that are something else, said by name. */
private fun otherKindOfText(text: String): String? {
    val lower = text.lowercase()
    return when {
        lower.startsWith("lightning:") || lower.startsWith("lnurl") ||
            LIGHTNING_INVOICES.any { lower.startsWith(it) } && lower.length > 40 ->
            "That is a Lightning payment request. This wallet pays Bitcoin addresses."
        '@' in text && '.' in text.substringAfter('@') ->
            "That is a Lightning or email address. This wallet pays Bitcoin addresses."
        EXTENDED_KEYS.any { lower.startsWith(it) } && text.length > 100 ->
            "That is an extended public key, which makes many addresses. Enter one address."
        lower.startsWith("npub1") || lower.startsWith("nsec1") || lower.startsWith("nprofile1") ->
            "That is a Nostr key, not a Bitcoin address."
        (lower.startsWith("sp1") || lower.startsWith("tsp1")) && text.length > 100 ->
            "That is a silent payment address, which this wallet cannot pay yet. Enter an ordinary address."
        text.length == 64 && lower.all { it in '0'..'9' || it in 'a'..'f' } ->
            "That is a transaction ID or a key, not an address."
        else -> null
    }
}

private val LIGHTNING_INVOICES = listOf("lnbcrt", "lntbs", "lnbc", "lntb", "lno1", "lni1")
private val EXTENDED_KEYS = listOf("xpub", "ypub", "zpub", "tpub", "upub", "vpub")

/**
 * Which network an address is written for, where it is not this wallet's: said before asking for
 * one that is. Signet and the test networks write their addresses alike, so they are one answer.
 */
fun paymentRecipientNetwork(recipient: String): String? {
    val lower = recipient.lowercase()
    return when {
        lower.startsWith("bcrt1") -> "That is a regtest address."
        lower.startsWith("bc1") -> "That is a mainnet address."
        lower.startsWith("tb1") -> "That is a test network address."
        !recipient.looksLikeAnAddress() -> null
        recipient[0] == '1' || recipient[0] == '3' -> "That is a mainnet address."
        else -> "That is a test network address."
    }
}

/**
 * What to say under an amount that is not a whole number of sats when it reads as an amount in
 * bitcoin, the other way an amount is commonly written: the same amount in sats.
 */
fun paymentAmountInBitcoin(text: String): String? {
    val whole = text.substringBefore('.')
    val fraction = text.substringAfter('.', "")
    if ('.' !in text || whole.length > 8 || fraction.isEmpty() || fraction.length > 8) return null
    if (!(whole + fraction).all { it in '0'..'9' }) return null
    val sats = (whole.ifEmpty { "0" } + fraction.padEnd(8, '0')).trimStart('0')
    if (sats.isEmpty()) return null
    return "Amounts here are in sats. $text BTC is ${sats.reversed().chunked(3).joinToString(",").reversed()} sats."
}

private val SEGWIT_PREFIXES = listOf("bcrt1", "bc1", "tb1")
private const val BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
// After the prefix: a version character, a 20- or 32-byte program, and a six-character checksum.
private val SEGWIT_DATA_LENGTHS = listOf(39, 59)
private const val BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

/** `bitcoin:<address>?amount=…` names an address. The amount stays the person's to enter. */
private fun String.withoutLink(): String {
    if (!startsWith("bitcoin:", ignoreCase = true) || length == "bitcoin:".length) return this
    return substring("bitcoin:".length).substringBefore('?')
}

/** The shape of an address, and nothing about whether its checksum holds. */
private fun String.looksLikeAnAddress(): Boolean {
    val prefix = SEGWIT_PREFIXES.firstOrNull { startsWith(it, ignoreCase = true) }
    if (prefix != null) {
        if (this != lowercase() && this != uppercase()) return false
        val data = lowercase().removePrefix(prefix)
        return data.length in SEGWIT_DATA_LENGTHS && data.all { it in BECH32_ALPHABET }
    }
    return length in 26..35 && this[0] in "123mn" && all { it in BASE58_ALPHABET }
}
