package org.roundtable.ui.mark

import kotlin.test.Test

/**
 * Pins the Kotlin port of `asciiLogo` to golden frames produced by the JavaScript reference
 * (design/mark-generator.reference.js). The fixtures under src/test/resources/roundtable-mark/ are
 * written by the scratch generator `mark-golden/gen.js`; every row, status and flash must match
 * character for character.
 *
 * The app has no JSON dependency in unit tests (only JUnit 4, and android.jar's org.json is a
 * stub), so the fixtures are read with the minimal reader at the bottom of this file.
 */
class RoundtableMarkGeneratorTest {
    @Test fun welcomeDefault() = verifyFixture("welcome-default")
    @Test fun welcomeSeat6Explicit() = verifyFixture("welcome-seat6")
    @Test fun mini3() = verifyFixture("mini-3")
    @Test fun mini5() = verifyFixture("mini-5")
    @Test fun seating3() = verifyFixture("seating-3")
    @Test fun seating3Two() = verifyFixture("seating-3-two")
    @Test fun seating5All() = verifyFixture("seating-5-all")
    @Test fun signed3() = verifyFixture("signed-3")
    @Test fun signed3Two() = verifyFixture("signed-3-two")
    @Test fun signed3Done() = verifyFixture("signed-3-done")
    @Test fun calm6() = verifyFixture("calm-6")
    @Test fun streamDiv() = verifyFixture("stream-div")

    // Out-of-domain inputs: the JS returns something (a clean frame, a relay-only mark, empty rows,
    // or rows containing the literal text "undefined"); the port must return the same thing rather
    // than throw. See gen.js and the generator header for what each case exercises.
    @Test fun welcomeNegativeFrame() = verifyFixture("welcome-negative-frame")
    @Test fun welcomeNegativeFrameGarbage() = verifyFixture("welcome-negative-frame-garbage")
    @Test fun seating3NegativeFrame() = verifyFixture("seating-3-negative-frame")
    @Test fun signed3NegativeFrame() = verifyFixture("signed-3-negative-frame")
    @Test fun signed3DoneNegativeFrame() = verifyFixture("signed-3-done-negative-frame")
    @Test fun streamNegative() = verifyFixture("stream-negative")
    @Test fun streamNegativeSeating() = verifyFixture("stream-negative-seating")
    @Test fun streamDivNegative() = verifyFixture("stream-div-negative")
    @Test fun streamDivNegativeSeating() = verifyFixture("stream-div-negative-seating")
    @Test fun colsNegative() = verifyFixture("cols-negative")
    @Test fun rowsNegative() = verifyFixture("rows-negative")
    @Test fun seatNegative1() = verifyFixture("seat-negative-1")
    @Test fun seatNegative2() = verifyFixture("seat-negative-2")
    @Test fun seatNegative1Seating() = verifyFixture("seat-negative-1-seating")
    @Test fun seatNegative1Signed() = verifyFixture("seat-negative-1-signed")

    @Test
    fun negativeFrameGarbageContainsLiteralUndefinedLikeJs() {
        // JS: `src[-2]` is undefined and `row += undefined` appends "undefined". The fixture pins the
        // exact rows; this makes the mechanism explicit so a future tidy-up does not silently drop it.
        val frame = roundtableMark(-156)
        assertTrue(frame.dotRows.any { it.contains("undefined") })
        assertTrue(frame.dotRows.any { it.length > 70 })
        assertEquals(52, frame.dotRows.size)
    }

    @Test
    fun signedTwoLiveNegativeFrameThrowsLikeJs() {
        // JS: `live[Math.floor(-36 / 36) % 2]` is `live[-1]` (undefined) and `trail(undefined, ...)`
        // throws a TypeError. Both implementations throw here; only the exception type differs.
        try {
            roundtableMark(-36, RoundtableMarkOptions(seatN = 3, cols = 33, rows = 23, scale = 11.0, stream = 1.25, signed = listOf(true, true, false)))
            fail("expected an exception for live[-1]")
        } catch (e: IndexOutOfBoundsException) {
            // expected
        }
    }

    @Test
    fun negativeSeatCountProposalWindowThrowsLikeJs() {
        // JS: with seatN = -1 there is no seat 1, so PROPOSAL's `trail(pos[1], pos[0], u)` reads
        // `undefined[0]` and throws a TypeError. Every other window renders (pinned by the
        // seat-negative-* fixtures); this one throws in both implementations.
        try {
            roundtableMark(20, RoundtableMarkOptions(seatN = -1))
            fail("expected an exception for pos[1]")
        } catch (e: IndexOutOfBoundsException) {
            // expected
        }
    }

    @Test
    fun constantsMatchReference() {
        assertEquals(156, RoundtableMarkGenerator.LOOP)
        assertEquals(131, RoundtableMarkGenerator.EV_SRC.length)
        assertEquals(RoundtableMarkGenerator.TX_HEX.length, RoundtableMarkGenerator.TX_DENSE.length)
        assertEquals(-1, RoundtableMarkGenerator.TX_DENSE.indexOfAny(charArrayOf('0', '1')))
        // The "undefined" sentinel must be a character neither source string can produce.
        assertEquals('\u0000', RoundtableMarkGenerator.UNDEFINED)
        assertEquals(-1, RoundtableMarkGenerator.EV_SRC.indexOf(RoundtableMarkGenerator.UNDEFINED))
        assertEquals(-1, RoundtableMarkGenerator.TX_DENSE.indexOf(RoundtableMarkGenerator.UNDEFINED))
    }

    @Test
    fun explicitStreamZeroFallsBackToDefaultLikeJs() {
        // JS: `o.stream || 1.7` — 0 is falsy, so stream = 0.0 must render exactly like stream absent.
        val absent = roundtableMark(37)
        val zero = roundtableMark(37, RoundtableMarkOptions(stream = 0.0))
        assertEquals(absent, zero)
    }

    @Test
    fun nanScaleAndStreamFallBackToDefaultsLikeJs() {
        // JS: NaN is falsy, so `NaN || 22` is 22 and `NaN || 1.7` is 1.7 (verified against node:
        // asciiLogo(37, {S: NaN}) and asciiLogo(37, {stream: NaN}) both equal asciiLogo(37, {})).
        // JSON cannot carry NaN, so this is pinned here rather than in a fixture.
        val absent = roundtableMark(37)
        assertEquals(absent, roundtableMark(37, RoundtableMarkOptions(scale = Double.NaN)))
        assertEquals(absent, roundtableMark(37, RoundtableMarkOptions(stream = Double.NaN)))
        val seating = RoundtableMarkOptions(seatN = 3, cols = 33, rows = 23, scale = 11.0, seating = listOf(true, true, false))
        assertEquals(roundtableMark(9, seating), roundtableMark(9, seating.copy(stream = Double.NaN)))
    }

    private fun verifyFixture(name: String) {
        val fixture = loadFixture(name)
        val options = optionsFrom(fixture["options"] as Map<*, *>)
        val frames = fixture["frames"] as List<*>
        assertTrue("$name: fixture has no frames", frames.isNotEmpty())
        for (entry in frames) {
            val expected = entry as Map<*, *>
            val frame = (expected["frame"] as Double).toInt()
            val actual = roundtableMark(frame, options)
            val where = "$name frame=$frame options=$options"
            assertEquals("$where: status", expected["status"] as String, actual.status)
            assertEquals("$where: flash", (expected["flash"] as Double).toInt(), actual.flash)
            assertRowsEqual(where, "dotRows", expected["dotRows"] as List<*>, actual.dotRows)
            assertRowsEqual(where, "ringRows", expected["ringRows"] as List<*>, actual.ringRows)
            assertRowsEqual(where, "hotRows", expected["hotRows"] as List<*>, actual.hotRows)
        }
    }

    private fun assertRowsEqual(where: String, layer: String, expected: List<*>, actual: List<String>) {
        if (expected.size != actual.size) {
            fail("$where $layer: expected ${expected.size} rows, got ${actual.size}")
        }
        for (r in expected.indices) {
            val e = expected[r] as String
            val a = actual[r]
            if (e == a) continue
            val col = e.indices.firstOrNull { it >= a.length || e[it] != a[it] } ?: minOf(e.length, a.length)
            val eCh = if (col < e.length) "'${e[col]}'" else "<end>"
            val aCh = if (col < a.length) "'${a[col]}'" else "<end>"
            fail(
                "$where $layer differs first at row=$r col=$col (expected $eCh, got $aCh)\n" +
                    "expected: |$e|\n" +
                    "actual:   |$a|",
            )
        }
    }

    private fun optionsFrom(json: Map<*, *>): RoundtableMarkOptions {
        val known = setOf("seatN", "cols", "rows", "S", "stream", "streamDiv", "seating", "signed", "sigDone", "calm")
        val unknown = json.keys.map { it.toString() } - known
        assertTrue("fixture has unmapped options: $unknown", unknown.isEmpty())
        fun int(key: String): Int? = (json[key] as Double?)?.toInt()
        fun bools(key: String): List<Boolean>? = (json[key] as List<*>?)?.map { it as Boolean }
        return RoundtableMarkOptions(
            seatN = int("seatN"),
            cols = int("cols") ?: 70,
            rows = int("rows") ?: 52,
            scale = (json["S"] as Double?) ?: 22.0,
            stream = json["stream"] as Double?,
            streamDiv = int("streamDiv"),
            seating = bools("seating"),
            signed = bools("signed"),
            sigDone = (json["sigDone"] as Boolean?) ?: false,
            calm = (json["calm"] as Boolean?) ?: false,
        )
    }

    private fun loadFixture(name: String): Map<*, *> {
        val text = MarkGoldenData.read(name)
        return MiniJson(text).parseDocument() as Map<*, *>
    }
}

/**
 * Minimal JSON reader: objects → LinkedHashMap<String, Any?>, arrays → List<Any?>, strings → String,
 * numbers → Double, true/false → Boolean, null → null. Only what the fixtures need.
 */
private class MiniJson(private val s: String) {
    private var i = 0

    fun parseDocument(): Any? {
        val v = value()
        ws()
        check(i == s.length) { "trailing content at $i" }
        return v
    }

    private fun ws() {
        while (i < s.length && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++
    }

    private fun value(): Any? {
        ws()
        check(i < s.length) { "unexpected end of JSON" }
        return when (val ch = s[i]) {
            '{' -> obj()
            '[' -> arr()
            '"' -> str()
            't' -> literal("true", true)
            'f' -> literal("false", false)
            'n' -> literal("null", null)
            else -> if (ch == '-' || ch in '0'..'9') num() else error("unexpected '$ch' at $i")
        }
    }

    private fun literal(word: String, v: Any?): Any? {
        check(s.startsWith(word, i)) { "bad literal at $i" }
        i += word.length
        return v
    }

    private fun num(): Double {
        val start = i
        if (s[i] == '-') i++
        while (i < s.length && (s[i] in '0'..'9' || s[i] == '.' || s[i] == 'e' || s[i] == 'E' || s[i] == '+' || s[i] == '-')) i++
        return s.substring(start, i).toDouble()
    }

    private fun str(): String {
        check(s[i] == '"')
        i++
        val out = StringBuilder()
        while (true) {
            check(i < s.length) { "unterminated string" }
            val ch = s[i++]
            when (ch) {
                '"' -> return out.toString()
                '\\' -> {
                    val esc = s[i++]
                    when (esc) {
                        '"' -> out.append('"')
                        '\\' -> out.append('\\')
                        '/' -> out.append('/')
                        'b' -> out.append('\b')
                        'f' -> out.append('\u000C')
                        'n' -> out.append('\n')
                        'r' -> out.append('\r')
                        't' -> out.append('\t')
                        'u' -> {
                            out.append(s.substring(i, i + 4).toInt(16).toChar())
                            i += 4
                        }
                        else -> error("bad escape \\$esc at $i")
                    }
                }
                else -> out.append(ch)
            }
        }
    }

    private fun arr(): List<Any?> {
        check(s[i] == '[')
        i++
        val out = ArrayList<Any?>()
        ws()
        if (s[i] == ']') { i++; return out }
        while (true) {
            out.add(value())
            ws()
            when (s[i++]) {
                ',' -> continue
                ']' -> return out
                else -> error("expected , or ] at ${i - 1}")
            }
        }
    }

    private fun obj(): Map<String, Any?> {
        check(s[i] == '{')
        i++
        val out = LinkedHashMap<String, Any?>()
        ws()
        if (s[i] == '}') { i++; return out }
        while (true) {
            ws()
            val key = str()
            ws()
            check(s[i++] == ':') { "expected : at ${i - 1}" }
            out[key] = value()
            ws()
            when (s[i++]) {
                ',' -> continue
                '}' -> return out
                else -> error("expected , or } at ${i - 1}")
            }
        }
    }
}

// Preserve the existing vector assertions while running them on every Kotlin target.
private fun assertEquals(expected: Any?, actual: Any?) = kotlin.test.assertEquals(expected, actual)
private fun assertEquals(message: String, expected: Any?, actual: Any?) = kotlin.test.assertEquals(expected, actual, message)
private fun assertTrue(value: Boolean) = kotlin.test.assertTrue(value)
private fun assertTrue(message: String, value: Boolean) = kotlin.test.assertTrue(value, message)
private fun assertFalse(value: Boolean) = kotlin.test.assertFalse(value)
private fun assertNotNull(message: String, value: Any?) = kotlin.test.assertNotNull(value, message)
private fun fail(message: String): Nothing = kotlin.test.fail(message)
