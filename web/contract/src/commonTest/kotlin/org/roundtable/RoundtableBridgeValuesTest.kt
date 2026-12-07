/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class RoundtableBridgeValuesTest {
    @Test fun signedDeltasPreserveBothEndpointsAndValuesBeyondFloatingPointPrecision() {
        val fixtures = listOf(
            "0" to 0L, "1" to 1L, "-1" to -1L,
            "9007199254740991" to 9_007_199_254_740_991L,
            "9007199254740992" to 9_007_199_254_740_992L,
            "9007199254740993" to 9_007_199_254_740_993L,
            "-9007199254740991" to -9_007_199_254_740_991L,
            "-9007199254740992" to -9_007_199_254_740_992L,
            "-9007199254740993" to -9_007_199_254_740_993L,
            "9223372036854775806" to Long.MAX_VALUE - 1,
            "9223372036854775807" to Long.MAX_VALUE,
            "-9223372036854775807" to Long.MIN_VALUE + 1,
            "-9223372036854775808" to Long.MIN_VALUE,
        )
        fixtures.forEach { (wire, value) ->
            assertEquals(value, RoundtableBridgeValues.signed64(wire))
            assertEquals(wire, RoundtableBridgeValues.decimal(value))
        }
    }

    @Test fun signedDeltasRefuseNegativeZeroOverflowAlternateSpellingsAndNumericValues() {
        val invalid = listOf<Any?>(null, 0, 1, -1, 1L, 1uL, true, false, emptyList<Any>(),
            emptyMap<String, Any>(), 9_007_199_254_740_992.0, -9_007_199_254_740_992.0,
            Double.NaN, Double.POSITIVE_INFINITY, "", "-", "00", "01", "-0", "-00", "-01",
            "+0", "+1", "+-1", "--1", " 1", "1 ", "1\n", "-1\r\n", "1.0", "-1e3", "0x10",
            "\u0661", "-\uff11", "\u22121", "9223372036854775808", "-9223372036854775809",
            "18446744073709551615", "-18446744073709551615", "9".repeat(1000))
        invalid.forEach { assertNull(RoundtableBridgeValues.signed64(it), "accepted $it") }
    }

    @Test fun unsigned64FixturesRemainExactBeyondFloatingPointAndSignedRanges() {
        val fixtures = listOf(
            "0" to 0uL, "1" to 1uL, "9007199254740991" to 9_007_199_254_740_991uL,
            "9007199254740992" to 9_007_199_254_740_992uL,
            "9007199254740993" to 9_007_199_254_740_993uL,
            "9223372036854775808" to 9_223_372_036_854_775_808uL,
            "18446744073709551615" to ULong.MAX_VALUE,
        )
        fixtures.forEach { (wire, value) ->
            assertEquals(value, RoundtableBridgeValues.unsigned64(wire))
            assertEquals(wire, RoundtableBridgeValues.decimal(value))
        }
    }

    @Test fun alternateSpellingsOverflowAndNumericValuesAreRefused() {
        val invalid = listOf<Any?>(null, 0, 1L, 1uL, 9_007_199_254_740_992.0, Double.NaN, true,
            "", "00", "01", "+1", "-1", " 1", "1 ", "1\n", "1.0", "1e3", "0x10", "\u0661", "\uff11",
            "18446744073709551616", "100000000000000000000", "9".repeat(1000))
        invalid.forEach { assertNull(RoundtableBridgeValues.unsigned64(it), "accepted $it") }
    }

    @Test fun identifiersRetainTheirExactSpellingAndBounds() {
        val txid = "0123456789abcdef".repeat(4)
        assertEquals(txid, RoundtableBridgeValues.transactionId(txid))
        for (bad in listOf(null, 123, txid.uppercase(), txid.drop(1), txid + "0", "g".repeat(64))) {
            assertNull(RoundtableBridgeValues.transactionId(bad))
        }
        for (id in listOf("exact-case-ID", "a".repeat(128), "legacy opaque id")) {
            assertEquals(id, RoundtableBridgeValues.operationId(id))
        }
        for (bad in listOf(null, 123, "", "a".repeat(129), "\u03b1", "\u0080")) {
            assertNull(RoundtableBridgeValues.operationId(bad))
        }
    }
}
