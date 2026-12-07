/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.nio.charset

// See java/io/JavaIo.kt.

class Charset internal constructor(private val charsetName: String) {
    fun name(): String = charsetName
    override fun toString(): String = charsetName
}

object StandardCharsets {
    val UTF_8 = Charset("UTF-8")
    val US_ASCII = Charset("US-ASCII")
    val ISO_8859_1 = Charset("ISO-8859-1")
}
