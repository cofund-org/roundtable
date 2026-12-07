/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** A relay URL in the parts `java.net.URI` reports; [RoundtableRelayInput] checks them. */
internal data class ParsedRelayUrl(val scheme: String?, val host: String?, val port: Int,
    val rawUserInfo: String?, val rawFragment: String?, val rawAuthority: String?, val target: String)

/** Each platform's URL parser: `java.net.URI` on the JVM, Foundation on Apple, [parsePortableRelayUrl] in the browser. */
internal expect fun parseRelayUrl(value: String): ParsedRelayUrl
