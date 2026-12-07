package org.roundtable.ui.qr

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class QrEncoderExtendedTest {
    private val dataCodewords = mapOf(
        QrEcLevel.L to intArrayOf(
            19, 34, 55, 80, 108, 136, 156, 194, 232, 274, 324, 370, 428, 461, 523, 589, 647,
            721, 795, 861, 932, 1006, 1094, 1174, 1276, 1370, 1468, 1531, 1631, 1735, 1843,
            1955, 2071, 2191, 2306, 2434, 2566, 2702, 2812, 2956,
        ),
        QrEcLevel.M to intArrayOf(
            16, 28, 44, 64, 86, 108, 124, 154, 182, 216, 254, 290, 334, 365, 415, 453, 507,
            563, 627, 669, 714, 782, 860, 914, 1000, 1062, 1128, 1193, 1267, 1373, 1455,
            1541, 1631, 1725, 1812, 1914, 1992, 2102, 2216, 2334,
        ),
        QrEcLevel.Q to intArrayOf(
            13, 22, 34, 48, 62, 76, 88, 110, 132, 154, 180, 206, 244, 261, 295, 325, 367,
            397, 445, 485, 512, 568, 614, 664, 718, 754, 808, 871, 911, 985, 1033, 1115,
            1171, 1231, 1286, 1354, 1426, 1502, 1582, 1666,
        ),
        QrEcLevel.H to intArrayOf(
            9, 16, 26, 36, 46, 60, 66, 86, 100, 122, 140, 158, 180, 197, 223, 253, 283,
            313, 341, 385, 406, 442, 464, 514, 538, 596, 628, 661, 701, 745, 793, 845,
            901, 961, 986, 1054, 1096, 1142, 1222, 1276,
        ),
    )

    @Test
    fun allIsoDataCodewordCountsThroughVersionForty() {
        assertEquals(40, QrEncoder.MAX_VERSION)
        for ((level, expected) in dataCodewords) {
            for (version in 1..40) {
                assertEquals(
                    expected[version - 1],
                    QrEncoder.numDataCodewords(version, level),
                    "v$version-$level data codewords",
                )
            }
        }
        assertEquals(1_091, QrEncoder.byteCapacity(23, QrEcLevel.L))
        assertEquals(2_953, QrEncoder.byteCapacity(40, QrEcLevel.L))
        assertEquals(2_331, QrEncoder.byteCapacity(40, QrEcLevel.M))
        assertEquals(1_663, QrEncoder.byteCapacity(40, QrEcLevel.Q))
        assertEquals(1_273, QrEncoder.byteCapacity(40, QrEcLevel.H))
    }

    @Test
    fun allIsoAlignmentPositionsThroughVersionForty() {
        val expected = listOf(
            intArrayOf(),
            intArrayOf(6, 18),
            intArrayOf(6, 22),
            intArrayOf(6, 26),
            intArrayOf(6, 30),
            intArrayOf(6, 34),
            intArrayOf(6, 22, 38),
            intArrayOf(6, 24, 42),
            intArrayOf(6, 26, 46),
            intArrayOf(6, 28, 50),
            intArrayOf(6, 30, 54),
            intArrayOf(6, 32, 58),
            intArrayOf(6, 34, 62),
            intArrayOf(6, 26, 46, 66),
            intArrayOf(6, 26, 48, 70),
            intArrayOf(6, 26, 50, 74),
            intArrayOf(6, 30, 54, 78),
            intArrayOf(6, 30, 56, 82),
            intArrayOf(6, 30, 58, 86),
            intArrayOf(6, 34, 62, 90),
            intArrayOf(6, 28, 50, 72, 94),
            intArrayOf(6, 26, 50, 74, 98),
            intArrayOf(6, 30, 54, 78, 102),
            intArrayOf(6, 28, 54, 80, 106),
            intArrayOf(6, 32, 58, 84, 110),
            intArrayOf(6, 30, 58, 86, 114),
            intArrayOf(6, 34, 62, 90, 118),
            intArrayOf(6, 26, 50, 74, 98, 122),
            intArrayOf(6, 30, 54, 78, 102, 126),
            intArrayOf(6, 26, 52, 78, 104, 130),
            intArrayOf(6, 30, 56, 82, 108, 134),
            intArrayOf(6, 34, 60, 86, 112, 138),
            intArrayOf(6, 30, 58, 86, 114, 142),
            intArrayOf(6, 34, 62, 90, 118, 146),
            intArrayOf(6, 30, 54, 78, 102, 126, 150),
            intArrayOf(6, 24, 50, 76, 102, 128, 154),
            intArrayOf(6, 28, 54, 80, 106, 132, 158),
            intArrayOf(6, 32, 58, 84, 110, 136, 162),
            intArrayOf(6, 26, 54, 82, 110, 138, 166),
            intArrayOf(6, 30, 58, 86, 114, 142, 170),
        )
        for (version in 1..40) {
            assertContentEquals(
                expected[version - 1],
                QrEncoder.alignmentPatternPositions(version),
                "v$version alignment positions",
            )
        }
    }

    @Test
    fun everyExtendedVersionEncodesAtItsLowCapacity() {
        for (version in 11..40) {
            val data = ByteArray(QrEncoder.byteCapacity(version, QrEcLevel.L)) {
                ((it * 149 + version) and 0xFF).toByte()
            }
            val code = QrEncoder.encodeBytes(data, QrEcLevel.L, version and 7)
            assertEquals(version, code.version)
            assertEquals(version * 4 + 17, code.size)
            assertEquals(QrEcLevel.L, code.ecLevel)
        }
    }

    @Test
    fun highVersionInformationMatchesBchVectors() {
        assertEquals(0x0BBF6, QrEncoder.versionBits(11))
        assertEquals(0x177EC, QrEncoder.versionBits(23))
        assertEquals(0x209D5, QrEncoder.versionBits(32))
        assertEquals(0x28C69, QrEncoder.versionBits(40))
    }

    @Test
    fun highVersionMatricesMatchIndependentGoldens() {
        assertMatrixGolden(
            version = 23,
            byteCount = 1_004,
            mask = 5,
            expectedDarkModules = 6_035,
            expectedSha256 = "e9cb4075a07f350f392028f4dae65ee3f29014702e2fe9a73568b074f9ccd30c",
        )
        assertMatrixGolden(
            version = 40,
            byteCount = 2_953,
            mask = 7,
            expectedDarkModules = 15_928,
            expectedSha256 = "012b4a85676a7e27b007835ab23b597c31f3f78e0c36f98d331949bab1c14da4",
        )
    }

    private fun assertMatrixGolden(
        version: Int,
        byteCount: Int,
        mask: Int,
        expectedDarkModules: Int,
        expectedSha256: String,
    ) {
        val data = ByteArray(byteCount) { ((it * 149 + 37) and 0xFF).toByte() }
        val code = QrEncoder.encodeBytes(data, QrEcLevel.L, mask)
        assertEquals(version, code.version)
        assertEquals(expectedDarkModules, code.modules.count { it })
        val packed = ByteArray((code.modules.size + 7) / 8)
        for (index in code.modules.indices) {
            if (code.modules[index]) {
                packed[index ushr 3] =
                    (packed[index ushr 3].toInt() or (0x80 ushr (index and 7))).toByte()
            }
        }
        assertEquals(expectedSha256, QrSha256.digest(packed).toHex())
    }

    private fun ByteArray.toHex(): String =
        joinToString(separator = "") { byte -> (byte.toInt() and 0xFF).toString(16).padStart(2, '0') }
}
