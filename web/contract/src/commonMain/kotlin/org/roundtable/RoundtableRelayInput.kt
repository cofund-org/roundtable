package org.roundtable


object RoundtableRelayInput {
    private const val MAX_RELAY_COUNT = 4
        /** Bounded editor input. Native validation remains authoritative before custody creation. */
        fun parseWalletRelays(input: String): List<String> {
            require(input.length <= 4 * 512 + 16) { "Wallet relay settings are too long" }
            return validateWalletRelays(input.split('\n').map(String::trim).filter(String::isNotEmpty))
        }

        fun validateWalletRelays(relays: List<String>): List<String> = validateWalletRelays(relays, ::parseRelayUrl)

        /** [parse] is the platform's URL parser; tests compare the portable one with the JVM's. */
        internal fun validateWalletRelays(relays: List<String>, parse: (String) -> ParsedRelayUrl): List<String> {
            require(relays.size in 1..MAX_RELAY_COUNT) { "Enter one through four wallet relay URLs" }
            require(relays.distinct().size == relays.size) { "Wallet relay URLs must be unique" }
            for (relay in relays) {
                require(relay.length in 1..512 && relay.all { it.code in 33..126 }) { "Enter a valid wallet relay URL" }
                val uri = try { parse(relay) } catch (_: Exception) {
                    throw IllegalArgumentException("Enter a valid wallet relay URL")
                }
                val host = uri.host
                val tlsHost = host != null && host.length <= 253 &&
                    !Regex("[0-9]+(?:\\.[0-9]+){3}").matches(host) &&
                    host.split('.').all { label ->
                        label.length in 1..63 && !label.startsWith('-') && !label.endsWith('-') &&
                            label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
                    }
                val target = (uri.target)
                require(host != null && uri.rawUserInfo == null && uri.rawFragment == null &&
                    !uri.rawAuthority.orEmpty().endsWith(':') &&
                    target.all { it.isLetterOrDigit() || it in "-._~!$&'()*+,;=:@/?%" } &&
                    (uri.port == -1 || uri.port in 1..65535) &&
                    ((uri.scheme == "wss" && tlsHost) || (uri.scheme == "ws" && uri.port > 0 &&
                        host in setOf("127.0.0.1", "[::1]")))) {
                    "Use wss:// relays; ws:// is available only for an explicit loopback port"
                }
            }
            return relays.toList()
        }

}
