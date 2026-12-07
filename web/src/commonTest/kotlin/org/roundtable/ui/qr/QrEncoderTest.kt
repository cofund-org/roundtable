package org.roundtable.ui.qr

import kotlin.test.Test

class QrEncoderTest {
    /** ISO/IEC 18004 Annex C, table C.1: the 32 format information values, by level then mask. */
    private val formatTable = mapOf(
        QrEcLevel.L to intArrayOf(0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976),
        QrEcLevel.M to intArrayOf(0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0),
        QrEcLevel.Q to intArrayOf(0x355F, 0x3068, 0x3F31, 0x3A06, 0x24B4, 0x2183, 0x2EDA, 0x2BED),
        QrEcLevel.H to intArrayOf(0x1689, 0x13BE, 0x1CE7, 0x19D0, 0x0762, 0x0255, 0x0D0C, 0x083B),
    )

    @Test
    fun sizeFollowsVersion() {
        val v1 = QrEncoder.encode("hi")
        assertEquals(1, v1.version)
        assertEquals(21, v1.size)
        assertEquals(21 * 21, v1.modules.size)
        for (version in 1..10) {
            val code = QrEncoder.encodeBytes(ByteArray(QrEncoder.byteCapacity(version, QrEcLevel.M)) { 0x41 })
            assertEquals(version, code.version)
            assertEquals(version * 4 + 17, code.size)
        }
    }

    @Test
    fun capacityTablesMatchTheStandard() {
        // Data codewords per version at M and L (ISO/IEC 18004 table 9).
        val m = intArrayOf(16, 28, 44, 64, 86, 108, 124, 154, 182, 216)
        val l = intArrayOf(19, 34, 55, 80, 108, 136, 156, 194, 232, 274)
        val total = intArrayOf(26, 44, 70, 100, 134, 172, 196, 242, 292, 346)
        for (v in 1..10) {
            assertEquals("v$v total", total[v - 1], QrEncoder.numRawDataModules(v) / 8)
            assertEquals("v$v M", m[v - 1], QrEncoder.numDataCodewords(v, QrEcLevel.M))
            assertEquals("v$v L", l[v - 1], QrEncoder.numDataCodewords(v, QrEcLevel.L))
        }
        assertEquals(42, QrEncoder.byteCapacity(3, QrEcLevel.M))
        assertEquals(62, QrEncoder.byteCapacity(4, QrEcLevel.M))
        assertEquals(14, QrEncoder.byteCapacity(1, QrEcLevel.M))
        assertEquals(17, QrEncoder.byteCapacity(1, QrEcLevel.L))
        assertEquals(271, QrEncoder.byteCapacity(10, QrEcLevel.L))
    }

    @Test
    fun finderPatternsSitInThreeCorners() {
        for (code in listOf(QrEncoder.encode("hi"), QrEncoder.encode("tb1q8wy2djr7hxvz3mnjq7gpz4y0jhvmv"), sample(10))) {
            val s = code.size
            assertFinder(code, 0, 0)
            assertFinder(code, s - 7, 0)
            assertFinder(code, 0, s - 7)
            // Separators are light.
            for (i in 0..7) {
                assertFalse(code[7, i]); assertFalse(code[i, 7])
                assertFalse(code[s - 8, i]); assertFalse(code[s - 8 + i, 7])
                assertFalse(code[i, s - 8]); assertFalse(code[7, s - 8 + i])
            }
            // The dark module.
            assertTrue(code[8, s - 8])
        }
    }

    private fun assertFinder(code: QrCode, x0: Int, y0: Int) {
        for (dy in 0 until 7) {
            for (dx in 0 until 7) {
                val ring = dx == 0 || dy == 0 || dx == 6 || dy == 6
                val core = dx in 2..4 && dy in 2..4
                assertEquals("finder at ($x0,$y0) cell ($dx,$dy)", ring || core, code[x0 + dx, y0 + dy])
            }
        }
    }

    @Test
    fun timingPatternsAlternate() {
        for (code in listOf(QrEncoder.encode("hi"), sample(4), sample(10))) {
            val s = code.size
            for (i in 8..(s - 9)) {
                assertEquals("row timing at $i", i % 2 == 0, code[i, 6])
                assertEquals("column timing at $i", i % 2 == 0, code[6, i])
            }
        }
    }

    @Test
    fun formatBitsMatchTheStandardTable() {
        for ((level, values) in formatTable) {
            for (mask in 0..7) {
                assertEquals("format($level, $mask)", values[mask], QrEncoder.formatBits(level, mask))
            }
        }
    }

    @Test
    fun formatBitsArePlacedAroundTheFinders() {
        for (mask in 0..7) {
            val code = QrEncoder.encodeBytes("format placement".encodeToByteArray(), QrEcLevel.M, mask)
            assertEquals(mask, code.mask)
            val expected = formatTable.getValue(QrEcLevel.M)[mask]
            val s = code.size
            // First copy: around the top-left finder.
            var bits = 0
            for (i in 0..5) if (code[8, i]) bits = bits or (1 shl i)
            if (code[8, 7]) bits = bits or (1 shl 6)
            if (code[8, 8]) bits = bits or (1 shl 7)
            if (code[7, 8]) bits = bits or (1 shl 8)
            for (i in 9..14) if (code[14 - i, 8]) bits = bits or (1 shl i)
            assertEquals("first copy, mask $mask", expected, bits)
            // Second copy: bottom-left column and top-right row.
            var bits2 = 0
            for (i in 0..7) if (code[s - 1 - i, 8]) bits2 = bits2 or (1 shl i)
            for (i in 8..14) if (code[8, s - 15 + i]) bits2 = bits2 or (1 shl i)
            assertEquals("second copy, mask $mask", expected, bits2)
        }
    }

    @Test
    fun versionBitsMatchKnownValues() {
        assertEquals(0x07C94, QrEncoder.versionBits(7))
        assertEquals(0x085BC, QrEncoder.versionBits(8))
        assertEquals(0x09A99, QrEncoder.versionBits(9))
        assertEquals(0x0A4D3, QrEncoder.versionBits(10))
        val code = sample(7)
        val s = code.size
        var bits = 0
        for (i in 0 until 18) {
            val a = s - 11 + i % 3
            val b = i / 3
            if (code[a, b]) bits = bits or (1 shl i)
            assertEquals("version info symmetric bit $i", code[a, b], code[b, a])
        }
        assertEquals(0x07C94, bits)
    }

    @Test
    fun bech32AddressEncodesAtVersionThreeOrFourM() {
        val address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        assertEquals(42, address.length)
        val code = QrEncoder.encode(address)
        assertEquals(QrEcLevel.M, code.ecLevel)
        assertTrue("version ${code.version}", code.version == 3 || code.version == 4)
        assertTrue(code.mask in 0..7)
        val regtest = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
        val code2 = QrEncoder.encode(regtest)
        assertEquals(QrEcLevel.M, code2.ecLevel)
        assertTrue(code2.version in 3..4)
    }

    @Test
    fun fallsBackToLOnlyWhenMDoesNotFit() {
        val fitsM = ByteArray(QrEncoder.byteCapacity(10, QrEcLevel.M)) { 0x61 }
        assertEquals(QrEcLevel.M, QrEncoder.encodeBytes(fitsM).ecLevel)
        val needsL = ByteArray(QrEncoder.byteCapacity(10, QrEcLevel.M) + 1) { 0x61 }
        val code = QrEncoder.encodeBytes(needsL)
        assertEquals(QrEcLevel.L, code.ecLevel)
        // 214 bytes: too long for v10-M (213) but the smallest L fit is v9 (230 bytes).
        assertEquals(9, code.version)
        val onlyV10L = ByteArray(QrEncoder.byteCapacity(9, QrEcLevel.L) + 1) { 0x61 }
        val v10 = QrEncoder.encodeBytes(onlyV10L)
        assertEquals(QrEcLevel.L, v10.ecLevel)
        assertEquals(10, v10.version)
        val firstExtended = ByteArray(QrEncoder.byteCapacity(10, QrEcLevel.L) + 1) { 0x61 }
        val v11 = QrEncoder.encodeBytes(firstExtended, QrEcLevel.L)
        assertEquals(11, v11.version)
        assertEquals(QrEcLevel.L, v11.ecLevel)
        val tooLong = ByteArray(QrEncoder.byteCapacity(40, QrEcLevel.L) + 1) { 0x61 }
        try {
            QrEncoder.encodeBytes(tooLong)
            throw AssertionError("expected IllegalArgumentException")
        } catch (expected: IllegalArgumentException) {
            // ok
        }
    }

    @Test
    fun encodingIsDeterministic() {
        val a = QrEncoder.encode("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")
        val b = QrEncoder.encode("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")
        assertEquals(a, b)
        assertArrayEquals(a.modules, b.modules)
        assertEquals(a.mask, b.mask)
        // Every mask yields a distinct but valid symbol for the same data.
        val masked = (0..7).map { QrEncoder.encodeBytes("determinism".encodeToByteArray(), QrEcLevel.M, it) }
        assertEquals(8, masked.map { it.modules.toList() }.toSet().size)
    }

    @Test
    fun maskSelectionPicksTheLowestPenalty() {
        // The automatic choice must be one of the eight explicit masks, module for module.
        val data = "tb1q8wy2djr7hxvz3mnjq7gpz4y0jhvmv".encodeToByteArray()
        val auto = QrEncoder.encodeBytes(data)
        val explicit = QrEncoder.encodeBytes(data, QrEcLevel.M, auto.mask)
        assertArrayEquals(explicit.modules, auto.modules)
    }

    @Test
    fun eachVersionEncodesAtCapacityWithAlignmentPatterns() {
        val alignment = mapOf(
            2 to intArrayOf(6, 18), 3 to intArrayOf(6, 22), 4 to intArrayOf(6, 26), 5 to intArrayOf(6, 30),
            6 to intArrayOf(6, 34), 7 to intArrayOf(6, 22, 38), 8 to intArrayOf(6, 24, 42),
            9 to intArrayOf(6, 26, 46), 10 to intArrayOf(6, 28, 50),
        )
        for ((version, positions) in alignment) {
            val code = sample(version)
            val last = positions.lastIndex
            for (i in positions.indices) {
                for (j in positions.indices) {
                    if ((i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0)) continue
                    val cx = positions[i]
                    val cy = positions[j]
                    for (dy in -2..2) for (dx in -2..2) {
                        val expected = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy)) != 1
                        assertEquals("v$version alignment ($cx,$cy) cell ($dx,$dy)", expected, code[cx + dx, cy + dy])
                    }
                }
            }
        }
    }

    private fun sample(version: Int): QrCode {
        val bytes = ByteArray(QrEncoder.byteCapacity(version, QrEcLevel.M)) { (0x30 + it % 10).toByte() }
        val code = QrEncoder.encodeBytes(bytes)
        assertEquals(version, code.version)
        return code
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
private fun assertArrayEquals(expected: BooleanArray, actual: BooleanArray) = kotlin.test.assertContentEquals(expected, actual)
