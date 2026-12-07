package org.roundtable

private val SCHEME = Regex("[A-Za-z][A-Za-z0-9+.-]*")
private val LABEL = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?")
private val IPV4 = Regex("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})")
private const val ILLEGAL = " \"<>\\^`{|}"

/**
 * A relay URL split into the parts `java.net.URI` reports, for platforms that
 * have no such parser (the browser). It refuses what `java.net.URI` refuses:
 * characters outside printable ASCII or illegal anywhere in a URI, malformed
 * percent escapes, brackets outside an IPv6 host. Where `java.net.URI` falls
 * back to a registry authority (a host that is not a valid host name or IPv4
 * address, a port that is not a number or too large for one) the host is null
 * and the port -1, as
 * there. Only [RoundtableRelayInput] reads it, and
 * it accepts nothing with a null host.
 */
internal fun parsePortableRelayUrl(value: String): ParsedRelayUrl {
    require(value.all { it.code in 33..126 && it !in ILLEGAL }) { "illegal character" }
    value.indices.filter { value[it] == '%' }.forEach { index ->
        require(index + 2 < value.length && value.substring(index + 1, index + 3).all { it in "0123456789abcdefABCDEF" }) { "malformed escape" }
    }
    val separator = value.indexOf("://")
    require(separator > 0 && SCHEME.matches(value.substring(0, separator))) { "not a hierarchical URL" }
    val scheme = value.substring(0, separator)
    val rest = value.substring(separator + 3)
    val authorityEnd = rest.indexOfFirst { it in "/?#" }.let { if (it < 0) rest.length else it }
    val authority = rest.substring(0, authorityEnd)
    val after = rest.substring(authorityEnd)
    val hash = after.indexOf('#')
    val target = if (hash < 0) after else after.substring(0, hash)
    val fragment = if (hash < 0) null else after.substring(hash + 1)
    require(target.none { it == '[' || it == ']' } && fragment.orEmpty().none { it == '[' || it == ']' || it == '#' }) { "misplaced bracket" }
    if (authority.isEmpty()) return ParsedRelayUrl(scheme, null, -1, null, fragment, null, target)
    val at = authority.lastIndexOf('@')
    val userInfo = if (at < 0) null else authority.substring(0, at)
    val hostPort = authority.substring(at + 1)
    val registry = ParsedRelayUrl(scheme, null, -1, null, fragment, authority, target)
    val host: String
    val portText: String?
    if (hostPort.startsWith('[')) {
        val close = hostPort.indexOf(']')
        require(close > 0) { "unclosed IPv6 host" }
        host = hostPort.substring(0, close + 1)
        val tail = hostPort.substring(close + 1)
        require(tail.isEmpty() || tail.startsWith(':')) { "text after IPv6 host" }
        require(host.substring(1, host.length - 1).let { it.isNotEmpty() && it.all { c -> c.isDigit() || c in "abcdefABCDEF:." } }) { "invalid IPv6 host" }
        portText = tail.removePrefix(":").takeIf { tail.isNotEmpty() }
    } else {
        require('[' !in hostPort && ']' !in hostPort) { "misplaced bracket" }
        val colon = hostPort.indexOf(':')
        host = if (colon < 0) hostPort else hostPort.substring(0, colon)
        portText = if (colon < 0) null else hostPort.substring(colon + 1)
        if (portText != null && ':' in portText) return registry
        if (!validHost(host)) return registry
    }
    if (portText != null && portText.any { !it.isDigit() }) return registry
    val port = when {
        portText == null || portText.isEmpty() -> -1
        else -> portText.toIntOrNull() ?: return registry
    }
    return ParsedRelayUrl(scheme, host, port, userInfo, fragment, authority, target)
}

/** `java.net.URI`'s server-authority host: an IPv4 address, or labels whose last one starts with a letter. */
private fun validHost(host: String): Boolean {
    IPV4.matchEntire(host)?.let { match -> return match.groupValues.drop(1).all { it.toInt() <= 255 } }
    val labels = host.removeSuffix(".").split('.')
    return host.isNotEmpty() && labels.all { LABEL.matches(it) } && labels.last().first().isLetter()
}
