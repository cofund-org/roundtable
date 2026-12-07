package org.roundtable.ui.qr

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.abs
import kotlin.math.floor

/** Error-correction level; [formatBits] are the two bits that enter the format information. */
enum class QrEcLevel(val formatBits: Int) {
    L(1),
    M(0),
    Q(3),
    H(2),
}

/** One symbol: [modules] is row-major, `true` = dark. */
class QrCode internal constructor(
    val version: Int,
    val ecLevel: QrEcLevel,
    val mask: Int,
    internal val modules: BooleanArray,
) {
    val size: Int = version * 4 + 17

    /** Module at column [x], row [y]; outside the symbol is light. */
    operator fun get(x: Int, y: Int): Boolean =
        x in 0 until size && y in 0 until size && modules[y * size + x]

    /** Best-effort clearing for secret-bearing invitation matrices. */
    fun clear() {
        modules.fill(false)
    }

    override fun equals(other: Any?): Boolean =
        other is QrCode && other.version == version && other.ecLevel == ecLevel &&
            other.mask == mask && other.modules.contentEquals(modules)

    override fun hashCode(): Int = ((version * 31 + ecLevel.ordinal) * 31 + mask) * 31 + modules.contentHashCode()
}

/**
 * A dependency-free QR Code encoder (ISO/IEC 18004): byte mode, versions 1–40 chosen
 * automatically, error correction M with a fall-back to L when the payload would not fit, all
 * eight masks scored with the standard penalty rules, BCH-coded format and version information.
 */
object QrEncoder {
    const val MIN_VERSION: Int = 1
    const val MAX_VERSION: Int = 40

    // Keep the old v1-v10 level-selection behavior for every input the original encoder accepted.
    private const val LEGACY_MAX_VERSION = 10

    private const val PENALTY_N1 = 3
    private const val PENALTY_N2 = 3
    private const val PENALTY_N3 = 40
    private const val PENALTY_N4 = 10

    // ISO/IEC 18004 Tables 9 and 12-22, indexed [level.ordinal][version - 1].
    private val ECC_CODEWORDS_PER_BLOCK = arrayOf(
        intArrayOf(
            7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
            28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
        ), // L
        intArrayOf(
            10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
            26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
        ), // M
        intArrayOf(
            13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30,
            28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
        ), // Q
        intArrayOf(
            17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28,
            30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
        ), // H
    )
    private val NUM_ERROR_CORRECTION_BLOCKS = arrayOf(
        intArrayOf(
            1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
            8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
        ), // L
        intArrayOf(
            1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
            17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
        ), // M
        intArrayOf(
            1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20,
            23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68,
        ), // Q
        intArrayOf(
            1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25,
            25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81,
        ), // H
    )

    /** Encodes [text] as UTF-8 bytes. */
    fun encode(text: String, preferred: QrEcLevel = QrEcLevel.M): QrCode =
        encodeBytes(text.encodeToByteArray(), preferred)

    /**
     * Encodes [data] in byte mode at the smallest version that fits at [preferred], falling back to
     * L. Inputs accepted by the original v1-v10 encoder retain its exact level/version selection;
     * larger inputs use v11-v40. [mask] -1 chooses the best mask.
     */
    fun encodeBytes(data: ByteArray, preferred: QrEcLevel = QrEcLevel.M, mask: Int = -1): QrCode {
        require(mask in -1..7) { "mask must be -1 or 0..7" }
        val levels = if (preferred == QrEcLevel.L) listOf(QrEcLevel.L) else listOf(preferred, QrEcLevel.L)
        val legacyCapacity = byteCapacity(LEGACY_MAX_VERSION, QrEcLevel.L)
        val versions = if (data.size <= legacyCapacity) {
            MIN_VERSION..LEGACY_MAX_VERSION
        } else {
            (LEGACY_MAX_VERSION + 1)..MAX_VERSION
        }
        for (level in levels) {
            for (version in versions) {
                if (data.size <= byteCapacity(version, level)) {
                    return build(data, version, level, mask)
                }
            }
        }
        throw IllegalArgumentException("Data too long for a version ${MAX_VERSION} QR code: ${data.size} bytes")
    }

    /** Number of bytes a byte-mode symbol of [version] holds at [level]. */
    fun byteCapacity(version: Int, level: QrEcLevel): Int {
        val bits = numDataCodewords(version, level) * 8 - 4 - charCountBits(version)
        return bits / 8
    }

    /** Total codewords (data + ECC) at [version]. */
    fun numRawDataModules(version: Int): Int {
        require(version in MIN_VERSION..MAX_VERSION)
        var result = (16 * version + 128) * version + 64
        if (version >= 2) {
            val numAlign = version / 7 + 2
            result -= (25 * numAlign - 10) * numAlign - 55
            if (version >= 7) result -= 36
        }
        return result
    }

    fun numDataCodewords(version: Int, level: QrEcLevel): Int =
        numRawDataModules(version) / 8 -
            ECC_CODEWORDS_PER_BLOCK[level.ordinal][version - 1] *
            NUM_ERROR_CORRECTION_BLOCKS[level.ordinal][version - 1]

    private fun charCountBits(version: Int): Int = if (version <= 9) 8 else 16

    /** ISO alignment-pattern centre coordinates. Internal so the table can be exhaustively tested. */
    internal fun alignmentPatternPositions(version: Int): IntArray {
        require(version in MIN_VERSION..MAX_VERSION)
        if (version == 1) return IntArray(0)
        val size = version * 4 + 17
        val count = version / 7 + 2
        val step = if (version == 32) {
            26
        } else {
            ((version * 4 + count * 2 + 1) / (count * 2 - 2)) * 2
        }
        return IntArray(count).also { positions ->
            positions[0] = 6
            var position = size - 7
            for (index in count - 1 downTo 1) {
                positions[index] = position
                position -= step
            }
        }
    }

    /** The 15-bit format information for ([level], [mask]): BCH(15,5) with the 0x5412 mask. */
    fun formatBits(level: QrEcLevel, mask: Int): Int {
        val data = (level.formatBits shl 3) or mask
        var rem = data
        repeat(10) { rem = (rem shl 1) xor ((rem ushr 9) * 0x537) }
        return ((data shl 10) or rem) xor 0x5412
    }

    /** The 18-bit version information for [version] (only placed when version >= 7). */
    fun versionBits(version: Int): Int {
        var rem = version
        repeat(12) { rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25) }
        return (version shl 12) or rem
    }

    /** The standard mask predicate for [mask] at column [x], row [y]. */
    fun maskBit(mask: Int, x: Int, y: Int): Boolean = when (mask) {
        0 -> (x + y) % 2 == 0
        1 -> y % 2 == 0
        2 -> x % 3 == 0
        3 -> (x + y) % 3 == 0
        4 -> (x / 3 + y / 2) % 2 == 0
        5 -> x * y % 2 + x * y % 3 == 0
        6 -> (x * y % 2 + x * y % 3) % 2 == 0
        7 -> ((x + y) % 2 + x * y % 3) % 2 == 0
        else -> throw IllegalArgumentException("mask $mask")
    }

    // ---- bit stream -------------------------------------------------------------------------

    private class BitBuffer {
        private val bits = ArrayList<Boolean>()
        val size: Int get() = bits.size

        fun append(value: Int, length: Int) {
            for (i in length - 1 downTo 0) bits.add(((value ushr i) and 1) != 0)
        }

        fun toBytes(): ByteArray {
            val out = ByteArray((bits.size + 7) / 8)
            bits.forEachIndexed { i, bit -> if (bit) out[i ushr 3] = (out[i ushr 3].toInt() or (0x80 ushr (i and 7))).toByte() }
            return out
        }

        fun clear() {
            bits.indices.forEach { bits[it] = false }
            bits.clear()
        }
    }

    private fun build(data: ByteArray, version: Int, level: QrEcLevel, mask: Int): QrCode {
        val buffer = BitBuffer()
        var dataCodewords: ByteArray? = null
        var allCodewords: ByteArray? = null
        try {
            buffer.append(0b0100, 4)
            buffer.append(data.size, charCountBits(version))
            for (b in data) buffer.append(b.toInt() and 0xFF, 8)
            val capacityBits = numDataCodewords(version, level) * 8
            check(buffer.size <= capacityBits)
            buffer.append(0, minOf(4, capacityBits - buffer.size))
            buffer.append(0, (8 - buffer.size % 8) % 8)
            var pad = 0xEC
            while (buffer.size < capacityBits) {
                buffer.append(pad, 8)
                pad = pad xor (0xEC xor 0x11)
            }
            dataCodewords = buffer.toBytes()
            allCodewords = addEccAndInterleave(dataCodewords, version, level)
            return Symbol(version, level).apply {
                drawFunctionPatterns()
                drawCodewords(checkNotNull(allCodewords))
                selectMask(mask)
            }.toQrCode()
        } finally {
            buffer.clear()
            dataCodewords?.fill(0)
            allCodewords?.fill(0)
        }
    }

    // ---- Reed–Solomon over GF(2^8) with 0x11D -----------------------------------------------

    private fun addEccAndInterleave(data: ByteArray, version: Int, level: QrEcLevel): ByteArray {
        val numBlocks = NUM_ERROR_CORRECTION_BLOCKS[level.ordinal][version - 1]
        val blockEccLen = ECC_CODEWORDS_PER_BLOCK[level.ordinal][version - 1]
        val rawCodewords = numRawDataModules(version) / 8
        val numShortBlocks = numBlocks - rawCodewords % numBlocks
        val shortBlockLen = rawCodewords / numBlocks
        val blocks = ArrayList<ByteArray>(numBlocks)
        val divisor = reedSolomonDivisor(blockEccLen)
        try {
            var k = 0
            for (i in 0 until numBlocks) {
                val datLen = shortBlockLen - blockEccLen + (if (i < numShortBlocks) 0 else 1)
                val dat = data.copyOfRange(k, k + datLen)
                k += datLen
                val block = ByteArray(shortBlockLen + 1)
                try {
                    dat.copyInto(block)
                    val ecc = reedSolomonRemainder(dat, divisor)
                    try {
                        ecc.copyInto(block, block.size - blockEccLen)
                    } finally {
                        ecc.fill(0)
                    }
                    blocks.add(block)
                } catch (failure: Throwable) {
                    block.fill(0)
                    throw failure
                } finally {
                    dat.fill(0)
                }
            }
            val result = ByteArray(rawCodewords)
            var index = 0
            for (i in 0 until blocks[0].size) {
                for (j in blocks.indices) {
                    // Skip the padding byte in short blocks.
                    if (i != shortBlockLen - blockEccLen || j >= numShortBlocks) {
                        result[index++] = blocks[j][i]
                    }
                }
            }
            if (index != rawCodewords) {
                result.fill(0)
                error("QR codeword interleave length mismatch")
            }
            return result
        } finally {
            divisor.fill(0)
            blocks.forEach { it.fill(0) }
            blocks.clear()
        }
    }

    private fun reedSolomonDivisor(degree: Int): ByteArray {
        val result = ByteArray(degree)
        result[degree - 1] = 1
        var root = 1
        for (i in 0 until degree) {
            for (j in result.indices) {
                result[j] = gfMultiply(result[j].toInt() and 0xFF, root).toByte()
                if (j + 1 < result.size) result[j] = (result[j].toInt() xor result[j + 1].toInt()).toByte()
            }
            root = gfMultiply(root, 0x02)
        }
        return result
    }

    private fun reedSolomonRemainder(data: ByteArray, divisor: ByteArray): ByteArray {
        val result = ByteArray(divisor.size)
        for (b in data) {
            val factor = (b.toInt() xor result[0].toInt()) and 0xFF
            result.copyInto(result, destinationOffset = 0, startIndex = 1, endIndex = result.size)
            result[result.size - 1] = 0
            for (i in result.indices) {
                result[i] = (result[i].toInt() xor gfMultiply(divisor[i].toInt() and 0xFF, factor)).toByte()
            }
        }
        return result
    }

    private fun gfMultiply(x: Int, y: Int): Int {
        var z = 0
        for (i in 7 downTo 0) {
            z = (z shl 1) xor ((z ushr 7) * 0x11D)
            z = z xor (((y ushr i) and 1) * x)
        }
        return z and 0xFF
    }

    // ---- module placement -------------------------------------------------------------------

    private class Symbol(val version: Int, val level: QrEcLevel) {
        val size = version * 4 + 17
        val modules = BooleanArray(size * size)
        val isFunction = BooleanArray(size * size)
        var mask = -1

        fun get(x: Int, y: Int): Boolean = modules[y * size + x]

        fun setFunction(x: Int, y: Int, dark: Boolean) {
            modules[y * size + x] = dark
            isFunction[y * size + x] = true
        }

        fun drawFunctionPatterns() {
            for (i in 0 until size) {
                setFunction(6, i, i % 2 == 0)
                setFunction(i, 6, i % 2 == 0)
            }
            drawFinder(3, 3)
            drawFinder(size - 4, 3)
            drawFinder(3, size - 4)
            val align = alignmentPatternPositions(version)
            for (i in align.indices) {
                for (j in align.indices) {
                    val onFinder = (i == 0 && j == 0) || (i == 0 && j == align.lastIndex) || (i == align.lastIndex && j == 0)
                    if (!onFinder) drawAlignment(align[i], align[j])
                }
            }
            drawFormatBits(0) // reserves the format areas; rewritten once the mask is chosen
            drawVersion()
        }

        private fun drawFinder(x: Int, y: Int) {
            for (dy in -4..4) {
                for (dx in -4..4) {
                    val dist = maxOf(abs(dx), abs(dy))
                    val xx = x + dx
                    val yy = y + dy
                    if (xx in 0 until size && yy in 0 until size) {
                        setFunction(xx, yy, dist != 2 && dist != 4)
                    }
                }
            }
        }

        private fun drawAlignment(x: Int, y: Int) {
            for (dy in -2..2) {
                for (dx in -2..2) {
                    setFunction(x + dx, y + dy, maxOf(abs(dx), abs(dy)) != 1)
                }
            }
        }

        fun drawFormatBits(mask: Int) {
            val bits = formatBits(level, mask)
            fun bit(i: Int) = ((bits ushr i) and 1) != 0
            for (i in 0..5) setFunction(8, i, bit(i))
            setFunction(8, 7, bit(6))
            setFunction(8, 8, bit(7))
            setFunction(7, 8, bit(8))
            for (i in 9..14) setFunction(14 - i, 8, bit(i))
            for (i in 0..7) setFunction(size - 1 - i, 8, bit(i))
            for (i in 8..14) setFunction(8, size - 15 + i, bit(i))
            setFunction(8, size - 8, true) // the dark module
        }

        private fun drawVersion() {
            if (version < 7) return
            val bits = versionBits(version)
            for (i in 0 until 18) {
                val bit = ((bits ushr i) and 1) != 0
                val a = size - 11 + i % 3
                val b = i / 3
                setFunction(a, b, bit)
                setFunction(b, a, bit)
            }
        }

        fun drawCodewords(data: ByteArray) {
            check(data.size == numRawDataModules(version) / 8)
            var i = 0
            var right = size - 1
            while (right >= 1) {
                if (right == 6) right = 5
                for (vert in 0 until size) {
                    for (j in 0..1) {
                        val x = right - j
                        val upward = ((right + 1) and 2) == 0
                        val y = if (upward) size - 1 - vert else vert
                        if (!isFunction[y * size + x] && i < data.size * 8) {
                            modules[y * size + x] = ((data[i ushr 3].toInt() ushr (7 - (i and 7))) and 1) != 0
                            i++
                        }
                        // Remaining bits (if any) stay light.
                    }
                }
                right -= 2
            }
            check(i == data.size * 8)
        }

        fun applyMask(mask: Int) {
            for (y in 0 until size) {
                for (x in 0 until size) {
                    val idx = y * size + x
                    if (!isFunction[idx] && maskBit(mask, x, y)) modules[idx] = !modules[idx]
                }
            }
        }

        fun selectMask(requested: Int) {
            var chosen = requested
            if (chosen == -1) {
                var best = Int.MAX_VALUE
                for (m in 0..7) {
                    applyMask(m)
                    drawFormatBits(m)
                    val penalty = penaltyScore()
                    if (penalty < best) {
                        best = penalty
                        chosen = m
                    }
                    applyMask(m) // undo
                }
            }
            applyMask(chosen)
            drawFormatBits(chosen)
            mask = chosen
        }

        // ---- penalty --------------------------------------------------------------------------

        fun penaltyScore(): Int {
            var result = 0
            // Adjacent modules in a row with the same colour, and finder-like patterns.
            for (y in 0 until size) {
                var runColor = false
                var runX = 0
                val history = IntArray(7)
                for (x in 0 until size) {
                    if (get(x, y) == runColor) {
                        runX++
                        if (runX == 5) result += PENALTY_N1 else if (runX > 5) result++
                    } else {
                        finderPenaltyAddHistory(runX, history)
                        if (!runColor) result += finderPenaltyCountPatterns(history) * PENALTY_N3
                        runColor = get(x, y)
                        runX = 1
                    }
                }
                result += finderPenaltyTerminateAndCount(runColor, runX, history) * PENALTY_N3
            }
            // Same for columns.
            for (x in 0 until size) {
                var runColor = false
                var runY = 0
                val history = IntArray(7)
                for (y in 0 until size) {
                    if (get(x, y) == runColor) {
                        runY++
                        if (runY == 5) result += PENALTY_N1 else if (runY > 5) result++
                    } else {
                        finderPenaltyAddHistory(runY, history)
                        if (!runColor) result += finderPenaltyCountPatterns(history) * PENALTY_N3
                        runColor = get(x, y)
                        runY = 1
                    }
                }
                result += finderPenaltyTerminateAndCount(runColor, runY, history) * PENALTY_N3
            }
            // 2×2 blocks of the same colour.
            for (y in 0 until size - 1) {
                for (x in 0 until size - 1) {
                    val color = get(x, y)
                    if (color == get(x + 1, y) && color == get(x, y + 1) && color == get(x + 1, y + 1)) {
                        result += PENALTY_N2
                    }
                }
            }
            // Balance of dark and light modules.
            var dark = 0
            for (m in modules) if (m) dark++
            val total = size * size
            val k = (abs(dark * 20 - total * 10) + total - 1) / total - 1
            result += k * PENALTY_N4
            return result
        }

        private fun finderPenaltyCountPatterns(history: IntArray): Int {
            val n = history[1]
            val core = n > 0 && history[2] == n && history[3] == n * 3 && history[4] == n && history[5] == n
            return (if (core && history[0] >= n * 4 && history[6] >= n) 1 else 0) +
                (if (core && history[6] >= n * 4 && history[0] >= n) 1 else 0)
        }

        private fun finderPenaltyTerminateAndCount(currentRunColor: Boolean, currentRunLength: Int, history: IntArray): Int {
            var length = currentRunLength
            if (currentRunColor) {
                finderPenaltyAddHistory(length, history)
                length = 0
            }
            length += size // light border
            finderPenaltyAddHistory(length, history)
            return finderPenaltyCountPatterns(history)
        }

        private fun finderPenaltyAddHistory(currentRunLength: Int, history: IntArray) {
            var length = currentRunLength
            if (history[0] == 0) length += size // light border before the first run
            history.copyInto(history, destinationOffset = 1, startIndex = 0, endIndex = history.size - 1)
            history[0] = length
        }

        fun toQrCode(): QrCode {
            val retained = modules.copyOf()
            modules.fill(false)
            isFunction.fill(false)
            return QrCode(version, level, mask, retained)
        }
    }
}

/**
 * The Receive tile: a white rounded square (r 26, padding 18 as the quiet zone — three modules at
 * version 4) with the code in black, independent of the theme, as the design draws it
 * (`236×236; border-radius:26px; padding:18px`). [size] is the whole tile (236 dp on the phone).
 */
@Composable
fun QrTile(
    data: String,
    modifier: Modifier = Modifier,
    size: Dp = 236.dp,
    contentDescription: String? = "QR code",
    testTag: String? = null,
    preferred: QrEcLevel = QrEcLevel.M,
) {
    val code = remember(data, preferred) { runCatching { QrEncoder.encode(data, preferred) }.getOrNull() }
    QrTile(code, modifier, size, contentDescription, testTag)
}

/** Byte-mode tile with neutral accessibility semantics; [data] is never placed in semantics. */
@Composable
fun QrTile(
    data: ByteArray,
    modifier: Modifier = Modifier,
    size: Dp = 236.dp,
    preferred: QrEcLevel = QrEcLevel.M,
    contentDescription: String? = "QR code",
    testTag: String? = null,
) {
    val code = remember(data, preferred) { runCatching { QrEncoder.encodeBytes(data, preferred) }.getOrNull() }
    QrTile(code, modifier, size, contentDescription, testTag)
}

@Composable
private fun QrTile(
    code: QrCode?,
    modifier: Modifier,
    size: Dp,
    contentDescription: String?,
    testTag: String?,
) {
    DisposableEffect(code) {
        onDispose { code?.clear() }
    }
    Box(
        modifier = modifier
            .then(if (testTag != null) Modifier.testTag(testTag) else Modifier)
            .then(
                if (contentDescription != null) {
                    Modifier.semantics { this.contentDescription = contentDescription }
                } else {
                    Modifier
                },
            )
            .size(size)
            .background(Color.White, RoundedCornerShape(26.dp))
            .padding(18.dp),
    ) {
        if (code != null) {
            Canvas(Modifier.fillMaxSize()) {
                val n = code.size
                val cell = floor(minOf(this.size.width, this.size.height) / n)
                val originX = (this.size.width - cell * n) / 2f
                val originY = (this.size.height - cell * n) / 2f
                for (y in 0 until n) {
                    for (x in 0 until n) {
                        if (code[x, y]) {
                            drawRect(
                                color = Color.Black,
                                topLeft = Offset(originX + x * cell, originY + y * cell),
                                size = Size(cell, cell),
                            )
                        }
                    }
                }
            }
        }
    }
}
