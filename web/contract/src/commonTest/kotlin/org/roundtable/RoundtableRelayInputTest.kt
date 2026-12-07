package org.roundtable

import kotlin.test.*

/** This exact corpus runs through java.net.URI and NSURLComponents. */
class RoundtableRelayInputTest {
    @Test fun canonicalOrderedRelaysRemainExact() {
        val expected = listOf("wss://one.invalid/", "wss://two.invalid:444/path?value=a,b", "ws://[::1]:18080")
        assertEquals(expected, RoundtableRelayInput.parseWalletRelays("  ${expected[0]}\n\n${expected[1]}\n${expected[2]}  "))
        val input = expected.toMutableList()
        val output = RoundtableRelayInput.validateWalletRelays(input)
        input.clear(); assertEquals(expected, output)
    }
    @Test fun unsupportedAndAmbiguousInputsAreRejectedOnEveryPlatform() {
        val invalid = listOf("", "https://relay.invalid/", "ws://relay.invalid:80/", "ws://localhost:18080/",
            "ws://127.0.0.1/", "wss://127.0.0.1/", "wss://[::1]/", "wss://RELAY.invalid/",
            "wss://user:password@relay.invalid/", "wss://relay.invalid/#fragment", "wss://relay.invalid:/",
            "wss://relay.invalid:0/", "wss://relay.invalid:65536/", "wss://relay.invalid:4294967295/",
            "wss://relay.invalid/a b", "wss://relay.invalid/%xy", "wss://relay.invalid/[path]", "wss://rélay.invalid/",
            "wss://relay.invalid/" + "x".repeat(512))
        for (value in invalid) assertFailsWith<IllegalArgumentException>(value) { RoundtableRelayInput.parseWalletRelays(value) }
        assertFailsWith<IllegalArgumentException> { RoundtableRelayInput.validateWalletRelays(List(2) { "wss://same.invalid/" }) }
        assertFailsWith<IllegalArgumentException> { RoundtableRelayInput.validateWalletRelays(List(5) { "wss://relay$it.invalid/" }) }
    }
}
