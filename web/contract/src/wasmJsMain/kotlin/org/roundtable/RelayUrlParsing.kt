/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** The browser has no URI parser of its own. */
internal actual fun parseRelayUrl(value: String): ParsedRelayUrl = parsePortableRelayUrl(value)
