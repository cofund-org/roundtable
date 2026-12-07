/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.*

class RoundtableDiagnosticNumbersTest {
    private fun entry(sequence: ULong) = RoundtableDeveloperLogEntry(sequence, sequence,
        RoundtableDeveloperLogChannel.BITCOIN, null, null, "local", "event", "observed", "Diagnostic", "{}",
        schemaVersion = UInt.MAX_VALUE, runId = "same-run", revision = sequence)
    @Test fun sortingCursorsAndCopyRemainExactAcrossTheSignedBoundary() {
        val values = listOf(0uL, Long.MAX_VALUE.toULong(), Long.MAX_VALUE.toULong() + 1u, ULong.MAX_VALUE)
        val initial = RoundtableDeveloperLogUiState().reset()
        val page = RoundtableDeveloperLogPage(values.map(::entry), 0u, ULong.MAX_VALUE, Long.MAX_VALUE.toULong() + 1u, false,
            totalMatching = ULong.MAX_VALUE, queueDrops = ULong.MAX_VALUE, suppressedRecords = ULong.MAX_VALUE,
            writeFailures = ULong.MAX_VALUE, invalidRecords = ULong.MAX_VALUE)
        val state = initial.receive(initial.request()!!, page)
        assertEquals(values.reversed(), state.entries.map { it.sequence })
        assertEquals(ULong.MAX_VALUE, state.request()!!.query.after)
        assertEquals(Long.MAX_VALUE.toULong() + 1u, state.request(true)!!.query.before)
        assertEquals(ULong.MAX_VALUE, state.totalMatching)
        assertEquals(ULong.MAX_VALUE, state.queueDrops)
        assertFalse(state.persistenceHealthy)
        val text = developerLogCopyText(state.entries)
        assertContains(text, "18446744073709551615")
        assertContains(text, "seq=9223372036854775808")
        assertEquals("4294967295:same-run:18446744073709551615", state.entries.first().key)
    }
    @Test fun outlyingDatesNeverEnterSignedOrFloatingPointFormatters() {
        var formatted = 0
        val formatter: (Long) -> String = { formatted++; "utc:$it" }
        assertEquals("utc:0", formatDeveloperLogMillis(0u, formatter))
        assertEquals("utc:253402300799999", formatDeveloperLogMillis(253402300799999uL, formatter))
        assertEquals("253402300800000", formatDeveloperLogMillis(253402300800000uL, formatter))
        assertEquals("18446744073709551615", formatDeveloperLogMillis(ULong.MAX_VALUE, formatter))
        assertEquals(2, formatted)
    }
    @Test fun displayedDecimalDatesRoundTripAndOverflowCannotReachTheIsoParser() {
        for (value in listOf(0uL, 9007199254740993uL, Long.MAX_VALUE.toULong() + 1u, ULong.MAX_VALUE)) {
            assertEquals(value, parseDeveloperLogTime(value.toString()) { error("Decimal was sent to ISO parser") })
        }
        assertFailsWith<IllegalArgumentException> { parseDeveloperLogTime("18446744073709551616") { error("Overflow was sent to ISO parser") } }
        assertFailsWith<IllegalArgumentException> { parseDeveloperLogTime("0".repeat(65)) { error("Oversized input reached ISO parser") } }
        assertEquals(42uL, parseDeveloperLogTime(" 2026-09-18T00:00:00Z ") { assertEquals("2026-09-18T00:00:00Z", it); 42u })
    }
    @Test fun unixSecondsConvertWithoutOverflowOrFractionalRounding() {
        assertEquals(0uL, developerLogEpochMillis(0u, 999999u))
        assertEquals(1234uL, developerLogEpochMillis(1u, 234999999u))
        assertEquals(ULong.MAX_VALUE, developerLogEpochMillis(18446744073709551uL, 615999999u))
        assertFailsWith<IllegalArgumentException> { developerLogEpochMillis(18446744073709551uL, 616000000u) }
        assertFailsWith<IllegalArgumentException> { developerLogEpochMillis(18446744073709552uL, 0u) }
        assertFailsWith<IllegalArgumentException> { developerLogEpochMillis(0u, 1_000_000_000u) }
    }
}
