package org.roundtable.ui.qr

/**
 * Version 1 of the scanner-safe QR transport for exact V3 `.seat` invitation bytes.
 *
 * The host supplies the random 16-byte transfer ID. Frames are canonical unpadded base64url text
 * and are sized to fit QR version 23-L; ordinary invitations remain a single static frame.
 */
object QrInvitationTransport {
    const val WIRE_VERSION: Int = 1
    const val INVITATION_VERSION: Int = 3
    const val TRANSFER_ID_BYTES: Int = 16
    const val MAX_INVITATION_BYTES: Int = 2_678
    const val MAX_FRAME_PAYLOAD_BYTES: Int = 754
    const val MAX_FRAME_COUNT: Int = 4
    const val QR_VERSION: Int = 23
    const val TEXT_PREFIX: String = "RTQR1:"
    const val MAX_FRAME_TEXT_LENGTH: Int = 1_090

    internal const val HEADER_BYTES: Int = 59
    private const val INVITATION_VERSION_OFFSET = 0
    private const val TRANSFER_ID_OFFSET = 1
    private const val TOTAL_LENGTH_OFFSET = 17
    private const val FRAME_INDEX_OFFSET = 21
    private const val FRAME_COUNT_OFFSET = 23
    private const val PAYLOAD_LENGTH_OFFSET = 25
    private const val DIGEST_OFFSET = 27
    private const val DIGEST_BYTES = 32

    /** Encodes exact V3 invitation [bytes]. No payload interpretation or transcoding occurs. */
    fun encodeV3(bytes: ByteArray, transferId: ByteArray): List<String> {
        require(bytes.isNotEmpty()) { "V3 invitation must not be empty" }
        require(bytes.size <= MAX_INVITATION_BYTES) {
            "V3 invitation exceeds $MAX_INVITATION_BYTES bytes: ${bytes.size}"
        }
        require(transferId.size == TRANSFER_ID_BYTES) {
            "transfer ID must be exactly $TRANSFER_ID_BYTES bytes"
        }

        val stableBytes = bytes.copyOf()
        val stableTransferId = transferId.copyOf()
        try {
            val digest = QrSha256.digest(stableBytes)
            try {
                val count = frameCount(stableBytes.size)
                return List(count) { index ->
                    val offset = index * MAX_FRAME_PAYLOAD_BYTES
                    val payloadLength = minOf(MAX_FRAME_PAYLOAD_BYTES, stableBytes.size - offset)
                    val binary = ByteArray(HEADER_BYTES + payloadLength)
                    try {
                        binary[INVITATION_VERSION_OFFSET] = INVITATION_VERSION.toByte()
                        stableTransferId.copyInto(binary, TRANSFER_ID_OFFSET)
                        writeU32(binary, TOTAL_LENGTH_OFFSET, stableBytes.size)
                        writeU16(binary, FRAME_INDEX_OFFSET, index)
                        writeU16(binary, FRAME_COUNT_OFFSET, count)
                        writeU16(binary, PAYLOAD_LENGTH_OFFSET, payloadLength)
                        digest.copyInto(binary, DIGEST_OFFSET)
                        stableBytes.copyInto(binary, HEADER_BYTES, offset, offset + payloadLength)
                        TEXT_PREFIX + QrBase64Url.encode(binary)
                    } finally {
                        binary.fill(0)
                    }
                }.also { frames ->
                    check(frames.all { it.length <= MAX_FRAME_TEXT_LENGTH })
                }
            } finally {
                digest.fill(0)
            }
        } finally {
            stableBytes.fill(0)
            stableTransferId.fill(0)
        }
    }

    /** Alias for [encodeV3]; this transport has no non-V3 payload type. */
    fun encode(bytes: ByteArray, transferId: ByteArray): List<String> = encodeV3(bytes, transferId)

    /** Parses and bounds-checks one frame without retaining caller-owned text. */
    fun decodeFrame(text: String): QrFrameDecodeResult {
        if (text.length > MAX_FRAME_TEXT_LENGTH) {
            return QrFrameDecodeResult.Rejected(QrTransportError.FRAME_TOO_LARGE)
        }
        if (!text.startsWith("RTQR")) {
            return QrFrameDecodeResult.Rejected(QrTransportError.NOT_TRANSPORT)
        }
        if (!text.startsWith(TEXT_PREFIX)) {
            return QrFrameDecodeResult.Rejected(QrTransportError.UNSUPPORTED_VERSION)
        }

        val encoded = text.substring(TEXT_PREFIX.length)
        val binary = QrBase64Url.decode(encoded)
            ?: return QrFrameDecodeResult.Rejected(QrTransportError.INVALID_ENCODING)
        try {
            if (binary.size < HEADER_BYTES + 1) {
                return QrFrameDecodeResult.Rejected(QrTransportError.INVALID_METADATA)
            }
            if ((binary[INVITATION_VERSION_OFFSET].toInt() and 0xFF) != INVITATION_VERSION) {
                return QrFrameDecodeResult.Rejected(QrTransportError.INVALID_PAYLOAD_TYPE)
            }

            val totalLengthLong = readU32(binary, TOTAL_LENGTH_OFFSET)
            val index = readU16(binary, FRAME_INDEX_OFFSET)
            val count = readU16(binary, FRAME_COUNT_OFFSET)
            val payloadLength = readU16(binary, PAYLOAD_LENGTH_OFFSET)
            if (totalLengthLong !in 1L..MAX_INVITATION_BYTES.toLong() ||
                count !in 1..MAX_FRAME_COUNT ||
                index !in 0 until count ||
                payloadLength !in 1..MAX_FRAME_PAYLOAD_BYTES
            ) {
                return QrFrameDecodeResult.Rejected(QrTransportError.INVALID_METADATA)
            }

            val totalLength = totalLengthLong.toInt()
            if (count != frameCount(totalLength) ||
                payloadLength != framePayloadLength(totalLength, index) ||
                binary.size != HEADER_BYTES + payloadLength
            ) {
                return QrFrameDecodeResult.Rejected(QrTransportError.INVALID_METADATA)
            }

            return QrFrameDecodeResult.Decoded(
                QrInvitationFrame(
                    transferIdBytes = binary.copyOfRange(
                        TRANSFER_ID_OFFSET,
                        TRANSFER_ID_OFFSET + TRANSFER_ID_BYTES,
                    ),
                    totalLength = totalLength,
                    index = index,
                    count = count,
                    digestBytes = binary.copyOfRange(DIGEST_OFFSET, DIGEST_OFFSET + DIGEST_BYTES),
                    payloadBytes = binary.copyOfRange(HEADER_BYTES, binary.size),
                ),
            )
        } finally {
            binary.fill(0)
        }
    }

    /** Encodes a validated transport frame at L, where every canonical frame fits by construction. */
    fun encodeQrFrame(text: String, mask: Int = -1): QrCode {
        val decoded = decodeFrame(text)
        require(decoded is QrFrameDecodeResult.Decoded) {
            "not a canonical QR invitation transport frame"
        }
        decoded.frame.clear()
        val bytes = text.encodeToByteArray()
        try {
            return QrEncoder.encodeBytes(bytes, QrEcLevel.L, mask).also {
                check(it.version <= QR_VERSION)
            }
        } finally {
            bytes.fill(0)
        }
    }

    internal fun frameCount(totalLength: Int): Int =
        (totalLength + MAX_FRAME_PAYLOAD_BYTES - 1) / MAX_FRAME_PAYLOAD_BYTES

    internal fun framePayloadLength(totalLength: Int, index: Int): Int =
        minOf(MAX_FRAME_PAYLOAD_BYTES, totalLength - index * MAX_FRAME_PAYLOAD_BYTES)

    private fun writeU16(target: ByteArray, offset: Int, value: Int) {
        target[offset] = (value ushr 8).toByte()
        target[offset + 1] = value.toByte()
    }

    private fun writeU32(target: ByteArray, offset: Int, value: Int) {
        target[offset] = (value ushr 24).toByte()
        target[offset + 1] = (value ushr 16).toByte()
        target[offset + 2] = (value ushr 8).toByte()
        target[offset + 3] = value.toByte()
    }

    private fun readU16(source: ByteArray, offset: Int): Int =
        ((source[offset].toInt() and 0xFF) shl 8) or
            (source[offset + 1].toInt() and 0xFF)

    private fun readU32(source: ByteArray, offset: Int): Long =
        ((source[offset].toLong() and 0xFF) shl 24) or
            ((source[offset + 1].toLong() and 0xFF) shl 16) or
            ((source[offset + 2].toLong() and 0xFF) shl 8) or
            (source[offset + 3].toLong() and 0xFF)
}

/** A decoded frame. Public byte-array getters return defensive copies. */
class QrInvitationFrame internal constructor(
    private val transferIdBytes: ByteArray,
    val totalLength: Int,
    val index: Int,
    val count: Int,
    private val digestBytes: ByteArray,
    private val payloadBytes: ByteArray,
) {
    /** Caller-owned defensive copy; clear it after use. */
    val transferId: ByteArray get() = transferIdBytes.copyOf()

    /** Caller-owned defensive copy; clear it after use. */
    val digest: ByteArray get() = digestBytes.copyOf()

    /** Caller-owned defensive copy; clear it after use. */
    val payload: ByteArray get() = payloadBytes.copyOf()

    internal fun transferIdMatches(other: ByteArray): Boolean =
        constantTimeEquals(transferIdBytes, other)

    internal fun digestMatches(other: ByteArray): Boolean =
        constantTimeEquals(digestBytes, other)

    internal fun payloadMatches(other: ByteArray): Boolean =
        constantTimeEquals(payloadBytes, other)

    internal fun payloadCopy(): ByteArray = payloadBytes.copyOf()

    /** Best-effort clearing of all mutable secret-bearing storage owned by this frame. */
    fun clear() {
        transferIdBytes.fill(0)
        digestBytes.fill(0)
        payloadBytes.fill(0)
    }
}

sealed interface QrFrameDecodeResult {
    class Decoded(val frame: QrInvitationFrame) : QrFrameDecodeResult
    data class Rejected(val error: QrTransportError) : QrFrameDecodeResult
}

enum class QrTransportError {
    NOT_TRANSPORT,
    UNSUPPORTED_VERSION,
    FRAME_TOO_LARGE,
    INVALID_ENCODING,
    INVALID_PAYLOAD_TYPE,
    INVALID_METADATA,
    DIFFERENT_TRANSFER,
    METADATA_CONFLICT,
    DIGEST_CONFLICT,
    DUPLICATE_CONFLICT,
    DIGEST_MISMATCH,
}

data class QrReassemblyProgress(
    val receivedFrames: Int,
    val totalFrames: Int,
)

enum class QrTimeoutKind {
    IDLE,
    ABSOLUTE,
}

sealed interface QrReassemblyResult {
    data class Progress(
        val progress: QrReassemblyProgress,
        val duplicate: Boolean,
    ) : QrReassemblyResult

    /** The caller owns [bytes] and should clear it after native admission or cancellation. */
    class Complete(val bytes: ByteArray) : QrReassemblyResult

    data class Rejected(
        val error: QrTransportError,
        val activeTransferPreserved: Boolean,
    ) : QrReassemblyResult

    data class TimedOut(val kind: QrTimeoutKind) : QrReassemblyResult
}

/**
 * Bounded one-transfer indexed reassembler.
 *
 * [nowMillis] arguments must come from one non-negative monotonic clock and never decrease.
 * Identical duplicates refresh the idle deadline but cannot bypass the absolute deadline.
 */
class QrInvitationReassembler(
    val idleTimeoutMillis: Long = DEFAULT_IDLE_TIMEOUT_MILLIS,
    val absoluteTimeoutMillis: Long = DEFAULT_ABSOLUTE_TIMEOUT_MILLIS,
) {
    init {
        require(idleTimeoutMillis > 0) { "idle timeout must be positive" }
        require(absoluteTimeoutMillis > 0) { "absolute timeout must be positive" }
    }

    private class ActiveTransfer(
        frame: QrInvitationFrame,
        val startedAtMillis: Long,
    ) {
        val transferId = frame.transferId
        val totalLength = frame.totalLength
        val frameCount = frame.count
        val digest = frame.digest
        val chunks = arrayOfNulls<ByteArray>(frame.count)
        var receivedFrames = 0
        var lastActivityAtMillis = startedAtMillis

        fun clear() {
            transferId.fill(0)
            digest.fill(0)
            for (chunk in chunks) chunk?.fill(0)
            chunks.fill(null)
            receivedFrames = 0
        }
    }

    private var active: ActiveTransfer? = null
    private var lastObservedNowMillis: Long? = null

    val progress: QrReassemblyProgress?
        get() = active?.let { QrReassemblyProgress(it.receivedFrames, it.frameCount) }

    val hasActiveTransfer: Boolean get() = active != null

    /** Exposed for lifecycle checks and tests; never includes completion/output storage. */
    val bufferedByteCount: Int
        get() = active?.chunks?.sumOf { it?.size ?: 0 } ?: 0

    fun offer(frameText: String, nowMillis: Long): QrReassemblyResult {
        observeMonotonic(nowMillis)
        timeoutKind(nowMillis)?.let { kind ->
            clearActive()
            return QrReassemblyResult.TimedOut(kind)
        }

        val decoded = QrInvitationTransport.decodeFrame(frameText)
        if (decoded is QrFrameDecodeResult.Rejected) {
            return QrReassemblyResult.Rejected(decoded.error, activeTransferPreserved = active != null)
        }
        val frame = (decoded as QrFrameDecodeResult.Decoded).frame
        try {
            var state = active
            if (state == null) {
                state = ActiveTransfer(frame, nowMillis)
                active = state
            } else {
                if (!frame.transferIdMatches(state.transferId)) {
                    return QrReassemblyResult.Rejected(
                        QrTransportError.DIFFERENT_TRANSFER,
                        activeTransferPreserved = true,
                    )
                }
                if (state.totalLength != frame.totalLength || state.frameCount != frame.count) {
                    clearActive()
                    return QrReassemblyResult.Rejected(
                        QrTransportError.METADATA_CONFLICT,
                        activeTransferPreserved = false,
                    )
                }
                if (!frame.digestMatches(state.digest)) {
                    clearActive()
                    return QrReassemblyResult.Rejected(
                        QrTransportError.DIGEST_CONFLICT,
                        activeTransferPreserved = false,
                    )
                }
            }

            val existing = state.chunks[frame.index]
            if (existing != null) {
                if (!frame.payloadMatches(existing)) {
                    clearActive()
                    return QrReassemblyResult.Rejected(
                        QrTransportError.DUPLICATE_CONFLICT,
                        activeTransferPreserved = false,
                    )
                }
                state.lastActivityAtMillis = nowMillis
                return QrReassemblyResult.Progress(
                    QrReassemblyProgress(state.receivedFrames, state.frameCount),
                    duplicate = true,
                )
            }

            state.chunks[frame.index] = frame.payloadCopy()
            state.receivedFrames++
            state.lastActivityAtMillis = nowMillis
            if (state.receivedFrames != state.frameCount) {
                return QrReassemblyResult.Progress(
                    QrReassemblyProgress(state.receivedFrames, state.frameCount),
                    duplicate = false,
                )
            }
            return complete(state)
        } finally {
            frame.clear()
        }
    }

    /** Clears and reports an elapsed deadline, or returns null while the active transfer is live. */
    fun checkTimeout(nowMillis: Long): QrReassemblyResult.TimedOut? {
        observeMonotonic(nowMillis)
        val kind = timeoutKind(nowMillis) ?: return null
        clearActive()
        return QrReassemblyResult.TimedOut(kind)
    }

    /** Cancels the active transfer and best-effort zeros every mutable buffer owned here. */
    fun cancel() {
        clearActive()
    }

    private fun complete(state: ActiveTransfer): QrReassemblyResult {
        val assembled = ByteArray(state.totalLength)
        var offset = 0
        for (chunk in state.chunks) {
            checkNotNull(chunk).copyInto(assembled, offset)
            offset += chunk.size
        }
        check(offset == assembled.size)
        val actualDigest = QrSha256.digest(assembled)
        val valid = constantTimeEquals(actualDigest, state.digest)
        actualDigest.fill(0)
        clearActive()
        if (!valid) {
            assembled.fill(0)
            return QrReassemblyResult.Rejected(
                QrTransportError.DIGEST_MISMATCH,
                activeTransferPreserved = false,
            )
        }
        return QrReassemblyResult.Complete(assembled)
    }

    private fun observeMonotonic(nowMillis: Long) {
        require(nowMillis >= 0) { "monotonic time must be non-negative" }
        val previous = lastObservedNowMillis
        require(previous == null || nowMillis >= previous) {
            "monotonic time moved backwards: $nowMillis < $previous"
        }
        lastObservedNowMillis = nowMillis
    }

    private fun timeoutKind(nowMillis: Long): QrTimeoutKind? {
        val state = active ?: return null
        return when {
            nowMillis - state.startedAtMillis >= absoluteTimeoutMillis -> QrTimeoutKind.ABSOLUTE
            nowMillis - state.lastActivityAtMillis >= idleTimeoutMillis -> QrTimeoutKind.IDLE
            else -> null
        }
    }

    private fun clearActive() {
        active?.clear()
        active = null
    }

    companion object {
        const val DEFAULT_IDLE_TIMEOUT_MILLIS: Long = 15_000
        const val DEFAULT_ABSOLUTE_TIMEOUT_MILLIS: Long = 120_000
    }
}

internal object QrBase64Url {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    fun encodedLength(byteCount: Int): Int =
        (byteCount / 3) * 4 + when (byteCount % 3) {
            0 -> 0
            1 -> 2
            else -> 3
        }

    fun encode(bytes: ByteArray): String {
        val out = CharArray(encodedLength(bytes.size))
        try {
            var source = 0
            var target = 0
            while (source + 3 <= bytes.size) {
                val bits = ((bytes[source].toInt() and 0xFF) shl 16) or
                    ((bytes[source + 1].toInt() and 0xFF) shl 8) or
                    (bytes[source + 2].toInt() and 0xFF)
                out[target++] = ALPHABET[(bits ushr 18) and 63]
                out[target++] = ALPHABET[(bits ushr 12) and 63]
                out[target++] = ALPHABET[(bits ushr 6) and 63]
                out[target++] = ALPHABET[bits and 63]
                source += 3
            }
            when (bytes.size - source) {
                1 -> {
                    val bits = (bytes[source].toInt() and 0xFF) shl 16
                    out[target++] = ALPHABET[(bits ushr 18) and 63]
                    out[target] = ALPHABET[(bits ushr 12) and 63]
                }
                2 -> {
                    val bits = ((bytes[source].toInt() and 0xFF) shl 16) or
                        ((bytes[source + 1].toInt() and 0xFF) shl 8)
                    out[target++] = ALPHABET[(bits ushr 18) and 63]
                    out[target++] = ALPHABET[(bits ushr 12) and 63]
                    out[target] = ALPHABET[(bits ushr 6) and 63]
                }
            }
            return out.concatToString()
        } finally {
            out.fill('\u0000')
        }
    }

    fun decode(text: String): ByteArray? {
        if (text.length % 4 == 1) return null
        val outputLength = (text.length / 4) * 3 + when (text.length % 4) {
            0 -> 0
            2 -> 1
            3 -> 2
            else -> return null
        }
        val out = ByteArray(outputLength)
        var source = 0
        var target = 0
        while (source + 4 <= text.length) {
            val a = decodeValue(text[source]) ?: return clearAndReject(out)
            val b = decodeValue(text[source + 1]) ?: return clearAndReject(out)
            val c = decodeValue(text[source + 2]) ?: return clearAndReject(out)
            val d = decodeValue(text[source + 3]) ?: return clearAndReject(out)
            out[target++] = ((a shl 2) or (b ushr 4)).toByte()
            out[target++] = ((b shl 4) or (c ushr 2)).toByte()
            out[target++] = ((c shl 6) or d).toByte()
            source += 4
        }
        when (text.length - source) {
            2 -> {
                val a = decodeValue(text[source]) ?: return clearAndReject(out)
                val b = decodeValue(text[source + 1]) ?: return clearAndReject(out)
                if (b and 0x0F != 0) return clearAndReject(out)
                out[target] = ((a shl 2) or (b ushr 4)).toByte()
            }
            3 -> {
                val a = decodeValue(text[source]) ?: return clearAndReject(out)
                val b = decodeValue(text[source + 1]) ?: return clearAndReject(out)
                val c = decodeValue(text[source + 2]) ?: return clearAndReject(out)
                if (c and 0x03 != 0) return clearAndReject(out)
                out[target++] = ((a shl 2) or (b ushr 4)).toByte()
                out[target] = ((b shl 4) or (c ushr 2)).toByte()
            }
        }
        return out
    }

    private fun decodeValue(char: Char): Int? = when (char) {
        in 'A'..'Z' -> char.code - 'A'.code
        in 'a'..'z' -> char.code - 'a'.code + 26
        in '0'..'9' -> char.code - '0'.code + 52
        '-' -> 62
        '_' -> 63
        else -> null
    }

    private fun clearAndReject(bytes: ByteArray): ByteArray? {
        bytes.fill(0)
        return null
    }
}

internal object QrSha256 {
    private val roundConstants = intArrayOf(
        0x428a2f98u.toInt(), 0x71374491u.toInt(), 0xb5c0fbcfu.toInt(), 0xe9b5dba5u.toInt(),
        0x3956c25bu.toInt(), 0x59f111f1u.toInt(), 0x923f82a4u.toInt(), 0xab1c5ed5u.toInt(),
        0xd807aa98u.toInt(), 0x12835b01u.toInt(), 0x243185beu.toInt(), 0x550c7dc3u.toInt(),
        0x72be5d74u.toInt(), 0x80deb1feu.toInt(), 0x9bdc06a7u.toInt(), 0xc19bf174u.toInt(),
        0xe49b69c1u.toInt(), 0xefbe4786u.toInt(), 0x0fc19dc6u.toInt(), 0x240ca1ccu.toInt(),
        0x2de92c6fu.toInt(), 0x4a7484aau.toInt(), 0x5cb0a9dcu.toInt(), 0x76f988dau.toInt(),
        0x983e5152u.toInt(), 0xa831c66du.toInt(), 0xb00327c8u.toInt(), 0xbf597fc7u.toInt(),
        0xc6e00bf3u.toInt(), 0xd5a79147u.toInt(), 0x06ca6351u.toInt(), 0x14292967u.toInt(),
        0x27b70a85u.toInt(), 0x2e1b2138u.toInt(), 0x4d2c6dfcu.toInt(), 0x53380d13u.toInt(),
        0x650a7354u.toInt(), 0x766a0abbu.toInt(), 0x81c2c92eu.toInt(), 0x92722c85u.toInt(),
        0xa2bfe8a1u.toInt(), 0xa81a664bu.toInt(), 0xc24b8b70u.toInt(), 0xc76c51a3u.toInt(),
        0xd192e819u.toInt(), 0xd6990624u.toInt(), 0xf40e3585u.toInt(), 0x106aa070u.toInt(),
        0x19a4c116u.toInt(), 0x1e376c08u.toInt(), 0x2748774cu.toInt(), 0x34b0bcb5u.toInt(),
        0x391c0cb3u.toInt(), 0x4ed8aa4au.toInt(), 0x5b9cca4fu.toInt(), 0x682e6ff3u.toInt(),
        0x748f82eeu.toInt(), 0x78a5636fu.toInt(), 0x84c87814u.toInt(), 0x8cc70208u.toInt(),
        0x90befffau.toInt(), 0xa4506cebu.toInt(), 0xbef9a3f7u.toInt(), 0xc67178f2u.toInt(),
    )

    fun digest(input: ByteArray): ByteArray {
        val paddedSize = ((input.size + 9 + 63) / 64) * 64
        val padded = ByteArray(paddedSize)
        val words = IntArray(64)
        try {
            input.copyInto(padded)
            padded[input.size] = 0x80.toByte()
            val bitLength = input.size.toLong() * 8
            for (index in 0 until 8) {
                padded[padded.lastIndex - index] = (bitLength ushr (index * 8)).toByte()
            }

            var h0 = 0x6a09e667u.toInt()
            var h1 = 0xbb67ae85u.toInt()
            var h2 = 0x3c6ef372u.toInt()
            var h3 = 0xa54ff53au.toInt()
            var h4 = 0x510e527fu.toInt()
            var h5 = 0x9b05688cu.toInt()
            var h6 = 0x1f83d9abu.toInt()
            var h7 = 0x5be0cd19u.toInt()

            var block = 0
            while (block < padded.size) {
                for (index in 0 until 16) {
                    val offset = block + index * 4
                    words[index] = ((padded[offset].toInt() and 0xFF) shl 24) or
                        ((padded[offset + 1].toInt() and 0xFF) shl 16) or
                        ((padded[offset + 2].toInt() and 0xFF) shl 8) or
                        (padded[offset + 3].toInt() and 0xFF)
                }
                for (index in 16 until 64) {
                    val s0 = rotateRight(words[index - 15], 7) xor
                        rotateRight(words[index - 15], 18) xor (words[index - 15] ushr 3)
                    val s1 = rotateRight(words[index - 2], 17) xor
                        rotateRight(words[index - 2], 19) xor (words[index - 2] ushr 10)
                    words[index] = words[index - 16] + s0 + words[index - 7] + s1
                }

                var a = h0
                var b = h1
                var c = h2
                var d = h3
                var e = h4
                var f = h5
                var g = h6
                var h = h7
                for (index in 0 until 64) {
                    val sum1 = rotateRight(e, 6) xor rotateRight(e, 11) xor rotateRight(e, 25)
                    val choose = (e and f) xor (e.inv() and g)
                    val temp1 = h + sum1 + choose + roundConstants[index] + words[index]
                    val sum0 = rotateRight(a, 2) xor rotateRight(a, 13) xor rotateRight(a, 22)
                    val majority = (a and b) xor (a and c) xor (b and c)
                    val temp2 = sum0 + majority
                    h = g
                    g = f
                    f = e
                    e = d + temp1
                    d = c
                    c = b
                    b = a
                    a = temp1 + temp2
                }
                h0 += a
                h1 += b
                h2 += c
                h3 += d
                h4 += e
                h5 += f
                h6 += g
                h7 += h
                block += 64
            }

            return ByteArray(32).also { output ->
                writeInt(output, 0, h0)
                writeInt(output, 4, h1)
                writeInt(output, 8, h2)
                writeInt(output, 12, h3)
                writeInt(output, 16, h4)
                writeInt(output, 20, h5)
                writeInt(output, 24, h6)
                writeInt(output, 28, h7)
            }
        } finally {
            padded.fill(0)
            words.fill(0)
        }
    }

    private fun rotateRight(value: Int, bits: Int): Int =
        (value ushr bits) or (value shl (32 - bits))

    private fun writeInt(target: ByteArray, offset: Int, value: Int) {
        target[offset] = (value ushr 24).toByte()
        target[offset + 1] = (value ushr 16).toByte()
        target[offset + 2] = (value ushr 8).toByte()
        target[offset + 3] = value.toByte()
    }
}

private fun constantTimeEquals(left: ByteArray, right: ByteArray): Boolean {
    if (left.size != right.size) return false
    var difference = 0
    for (index in left.indices) {
        difference = difference or (left[index].toInt() xor right[index].toInt())
    }
    return difference == 0
}
