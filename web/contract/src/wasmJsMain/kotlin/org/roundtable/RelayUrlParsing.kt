/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable

/** The browser has no URI parser of its own. */
internal actual fun parseRelayUrl(value: String): ParsedRelayUrl = parsePortableRelayUrl(value)
