package org.roundtable.ui.qr

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class QrInvitationTransportTest {
    private val transferId = ByteArray(QrInvitationTransport.TRANSFER_ID_BYTES) { it.toByte() }

    @Test
    fun sha256MatchesPublishedVectors() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            QrSha256.digest(byteArrayOf()).toHex(),
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            QrSha256.digest("abc".encodeToByteArray()).toHex(),
        )
        assertEquals(
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592",
            QrSha256.digest("The quick brown fox jumps over the lazy dog".encodeToByteArray()).toHex(),
        )
    }

    @Test
    fun unpaddedBase64UrlIsCanonical() {
        val vectors = mapOf(
            "" to "",
            "f" to "Zg",
            "fo" to "Zm8",
            "foo" to "Zm9v",
            "foob" to "Zm9vYg",
            "fooba" to "Zm9vYmE",
            "foobar" to "Zm9vYmFy",
        )
        for ((plain, encoded) in vectors) {
            assertEquals(encoded, QrBase64Url.encode(plain.encodeToByteArray()))
            assertContentEquals(plain.encodeToByteArray(), QrBase64Url.decode(encoded))
        }
        assertNull(QrBase64Url.decode("Zg=="))
        assertNull(QrBase64Url.decode("Zh")) // Non-zero unused low bits.
        assertNull(QrBase64Url.decode("Zm9"))
        assertNull(QrBase64Url.decode("A"))
        assertNull(QrBase64Url.decode("+/8"))
    }

    @Test
    fun singleFrameWireGoldenIsStable() {
        val payload = "Roundtable V3 golden invitation".encodeToByteArray() + byteArrayOf(0, 0xFF.toByte())
        val expected =
            "RTQR1:AwABAgMEBQYHCAkKCwwNDg8AAAAhAAAAAQAhTE-v3bbnAzNmxeL87UfzZEOBTiWJpDoiP36Iri7s2VtSb3VuZHRhYmxlIFYzIGdvbGRlbiBpbnZpdGF0aW9uAP8"
        val frameText = QrInvitationTransport.encodeV3(payload, transferId).single()
        assertEquals(expected, frameText)
        val decoded = assertIs<QrFrameDecodeResult.Decoded>(
            QrInvitationTransport.decodeFrame(frameText),
        ).frame
        try {
            assertContentEquals(transferId, decoded.transferId)
            assertEquals(payload.size, decoded.totalLength)
            assertEquals(0, decoded.index)
            assertEquals(1, decoded.count)
            assertEquals(
                "4c4fafddb6e7033366c5e2fced47f36443814e2589a43a223f7e88ae2eecd95b",
                decoded.digest.toHex(),
            )
            assertContentEquals(payload, decoded.payload)
        } finally {
            decoded.clear()
        }
    }

    @Test
    fun adaptiveBoundariesAndFrameSizesArePinned() {
        val expected = mapOf(
            641 to listOf(940),
            671 to listOf(980),
            675 to listOf(985),
            709 to listOf(1_030),
            743 to listOf(1_076),
            753 to listOf(1_089),
            754 to listOf(1_090),
            755 to listOf(1_090, 86),
            2_590 to listOf(1_090, 1_090, 1_090, 522),
            2_606 to listOf(1_090, 1_090, 1_090, 544),
            2_628 to listOf(1_090, 1_090, 1_090, 573),
            2_644 to listOf(1_090, 1_090, 1_090, 594),
            2_662 to listOf(1_090, 1_090, 1_090, 618),
            2_678 to listOf(1_090, 1_090, 1_090, 640),
        )
        for ((size, lengths) in expected) {
            val frames = QrInvitationTransport.encodeV3(payload(size), transferId)
            assertEquals(lengths, frames.map { it.length }, "$size-byte invitation")
            assertTrue(frames.all { it.startsWith(QrInvitationTransport.TEXT_PREFIX) })
            assertTrue(frames.all { frame -> frame.drop(6).all { it.isLetterOrDigit() || it == '-' || it == '_' } })
            assertFalse(frames.any { '=' in it })
        }
        assertEquals(4, QrInvitationTransport.MAX_FRAME_COUNT)
        assertEquals(2_678, QrInvitationTransport.MAX_INVITATION_BYTES)
    }

    @Test
    fun everyMaximumFrameFitsVersionTwentyThreeLow() {
        assertEquals(754, QrInvitationTransport.MAX_FRAME_PAYLOAD_BYTES)
        assertEquals(1_090, QrInvitationTransport.MAX_FRAME_TEXT_LENGTH)
        assertEquals(1_091, QrEncoder.byteCapacity(23, QrEcLevel.L))
        assertEquals(
            1_090,
            QrInvitationTransport.TEXT_PREFIX.length +
                QrBase64Url.encodedLength(
                    QrInvitationTransport.HEADER_BYTES +
                        QrInvitationTransport.MAX_FRAME_PAYLOAD_BYTES,
                ),
        )
        assertTrue(
            QrInvitationTransport.TEXT_PREFIX.length +
                QrBase64Url.encodedLength(
                    QrInvitationTransport.HEADER_BYTES +
                        QrInvitationTransport.MAX_FRAME_PAYLOAD_BYTES + 1,
                ) > QrEncoder.byteCapacity(23, QrEcLevel.L),
        )

        val default = QrInvitationTransport.encodeV3(payload(743), transferId).single()
        val defaultCode = QrInvitationTransport.encodeQrFrame(default, mask = 0)
        assertEquals(23, defaultCode.version)
        assertEquals(QrEcLevel.L, defaultCode.ecLevel)

        val maximum = QrInvitationTransport.encodeV3(payload(2_678), transferId)
        assertEquals(4, maximum.size)
        assertEquals(listOf(1_090, 1_090, 1_090, 640), maximum.map { it.length })
        for ((index, frame) in maximum.withIndex()) {
            assertTrue(frame.length <= QrEncoder.byteCapacity(23, QrEcLevel.L))
            val code = QrInvitationTransport.encodeQrFrame(frame, mask = index)
            assertTrue(code.version <= 23)
            assertEquals(QrEcLevel.L, code.ecLevel)
            if (index < 3) assertEquals(23, code.version)
        }
        assertTrue(maximum.first().length > QrEncoder.byteCapacity(22, QrEcLevel.L))
    }

    @Test
    fun framesCarryCanonicalIndexesLengthsIdAndFullDigest() {
        val bytes = payload(2_678)
        val expectedDigest = QrSha256.digest(bytes)
        val frames = QrInvitationTransport.encodeV3(bytes, transferId)
        for ((index, text) in frames.withIndex()) {
            val frame = assertIs<QrFrameDecodeResult.Decoded>(
                QrInvitationTransport.decodeFrame(text),
            ).frame
            try {
                assertEquals(index, frame.index)
                assertEquals(4, frame.count)
                assertEquals(2_678, frame.totalLength)
                assertContentEquals(transferId, frame.transferId)
                assertContentEquals(expectedDigest, frame.digest)
                assertEquals(if (index < 3) 754 else 416, frame.payload.size)
            } finally {
                frame.clear()
            }
        }
        expectedDigest.fill(0)
    }

    @Test
    fun decodedFrameGettersAreDefensiveAndClearZerosOwnedStorage() {
        val original = payload(32)
        val frame = assertIs<QrFrameDecodeResult.Decoded>(
            QrInvitationTransport.decodeFrame(
                QrInvitationTransport.encodeV3(original, transferId).single(),
            ),
        ).frame
        val idCopy = frame.transferId
        val digestCopy = frame.digest
        val payloadCopy = frame.payload
        val secondIdCopy = frame.transferId
        val secondDigestCopy = frame.digest
        val secondPayloadCopy = frame.payload
        assertFalse(idCopy === secondIdCopy)
        assertFalse(digestCopy === secondDigestCopy)
        assertFalse(payloadCopy === secondPayloadCopy)
        secondIdCopy.fill(0)
        secondDigestCopy.fill(0)
        secondPayloadCopy.fill(0)
        frame.clear()
        val clearedId = frame.transferId
        val clearedDigest = frame.digest
        val clearedPayload = frame.payload
        assertTrue(clearedId.all { it == 0.toByte() })
        assertTrue(clearedDigest.all { it == 0.toByte() })
        assertTrue(clearedPayload.all { it == 0.toByte() })
        assertContentEquals(transferId, idCopy)
        assertContentEquals(original, payloadCopy)
        clearedId.fill(0)
        clearedDigest.fill(0)
        clearedPayload.fill(0)
        idCopy.fill(0)
        digestCopy.fill(0)
        payloadCopy.fill(0)
    }

    @Test
    fun randomizedRoundTripPropertyPreservesExactBytesAndBounds() {
        val random = Random(0x51525054)
        val boundaries = intArrayOf(1, 2, 3, 753, 754, 755, 2_590, 2_628, 2_662, 2_678)
        repeat(250) { iteration ->
            val size = boundaries.getOrNull(iteration) ?: random.nextInt(1, 2_679)
            val bytes = random.nextBytes(size)
            val id = random.nextBytes(16)
            val frames = QrInvitationTransport.encodeV3(bytes, id)
            assertEquals((size + 753) / 754, frames.size)
            assertTrue(frames.all { it.length <= 1_090 })

            val order = frames.indices.shuffled(random)
            val reassembler = QrInvitationReassembler()
            var now = iteration.toLong() * 10
            var completed: QrReassemblyResult.Complete? = null
            for ((position, index) in order.withIndex()) {
                val result = reassembler.offer(frames[index], now++)
                if (position == order.lastIndex) {
                    completed = assertIs<QrReassemblyResult.Complete>(result)
                } else {
                    assertProgress(result, position + 1, frames.size)
                    if (random.nextBoolean()) {
                        val duplicate = assertIs<QrReassemblyResult.Progress>(
                            reassembler.offer(frames[index], now++),
                        )
                        assertTrue(duplicate.duplicate)
                        assertEquals(position + 1, duplicate.progress.receivedFrames)
                    }
                }
            }
            val exact = assertNotNull(completed)
            assertContentEquals(bytes, exact.bytes)
            exact.bytes.fill(0)
            bytes.fill(0)
            id.fill(0)
        }
    }

    @Test
    fun maximumRoundTripIsExactAndOutOfOrder() {
        val bytes = payload(2_678)
        val frames = QrInvitationTransport.encodeV3(bytes, transferId)
        val reassembler = QrInvitationReassembler(idleTimeoutMillis = 100, absoluteTimeoutMillis = 500)
        assertProgress(reassembler.offer(frames[3], 10), 1, 4)
        assertProgress(reassembler.offer(frames[1], 20), 2, 4)
        assertProgress(reassembler.offer(frames[0], 30), 3, 4)
        val complete = assertIs<QrReassemblyResult.Complete>(reassembler.offer(frames[2], 40))
        assertContentEquals(bytes, complete.bytes)
        assertFalse(reassembler.hasActiveTransfer)
        assertEquals(0, reassembler.bufferedByteCount)
        complete.bytes.fill(0)
    }

    @Test
    fun identicalDuplicatesAreAcceptedWithoutAdvancingProgress() {
        val frames = QrInvitationTransport.encodeV3(payload(1_000), transferId)
        val reassembler = QrInvitationReassembler(idleTimeoutMillis = 20, absoluteTimeoutMillis = 100)
        assertProgress(reassembler.offer(frames[1], 0), 1, 2)
        val duplicate = assertIs<QrReassemblyResult.Progress>(reassembler.offer(frames[1], 15))
        assertTrue(duplicate.duplicate)
        assertEquals(QrReassemblyProgress(1, 2), duplicate.progress)
        assertNull(reassembler.checkTimeout(34))
        val complete = assertIs<QrReassemblyResult.Complete>(reassembler.offer(frames[0], 34))
        assertContentEquals(payload(1_000), complete.bytes)
        complete.bytes.fill(0)
    }

    @Test
    fun aDifferentTransferCannotReplaceTheActiveOne() {
        val bytes = payload(1_000)
        val first = QrInvitationTransport.encodeV3(bytes, transferId)
        val otherId = ByteArray(16) { (it + 17).toByte() }
        val second = QrInvitationTransport.encodeV3(bytes, otherId)
        val reassembler = QrInvitationReassembler()
        assertProgress(reassembler.offer(first[0], 1), 1, 2)
        assertRejected(
            reassembler.offer(second[1], 2),
            QrTransportError.DIFFERENT_TRANSFER,
            preserved = true,
        )
        assertEquals(QrReassemblyProgress(1, 2), reassembler.progress)
        val complete = assertIs<QrReassemblyResult.Complete>(reassembler.offer(first[1], 3))
        assertContentEquals(bytes, complete.bytes)
        complete.bytes.fill(0)
    }

    @Test
    fun conflictingMetadataAbortsTheTransfer() {
        val first = QrInvitationTransport.encodeV3(payload(1_000), transferId)
        val changedLength = QrInvitationTransport.encodeV3(payload(1_001), transferId)
        val reassembler = QrInvitationReassembler()
        assertProgress(reassembler.offer(first[0], 1), 1, 2)
        assertRejected(
            reassembler.offer(changedLength[1], 2),
            QrTransportError.METADATA_CONFLICT,
            preserved = false,
        )
        assertFalse(reassembler.hasActiveTransfer)
        assertEquals(0, reassembler.bufferedByteCount)
    }

    @Test
    fun conflictingDigestAbortsTheTransfer() {
        val first = QrInvitationTransport.encodeV3(payload(1_000), transferId)
        val changedPayload = payload(1_000).also { it[999] = (it[999].toInt() xor 1).toByte() }
        val second = QrInvitationTransport.encodeV3(changedPayload, transferId)
        val reassembler = QrInvitationReassembler()
        assertProgress(reassembler.offer(first[0], 1), 1, 2)
        assertRejected(
            reassembler.offer(second[1], 2),
            QrTransportError.DIGEST_CONFLICT,
            preserved = false,
        )
    }

    @Test
    fun aConflictingDuplicateAbortsTheTransfer() {
        val frames = QrInvitationTransport.encodeV3(payload(1_000), transferId)
        val changed = mutateFrame(frames[0]) { it[QrInvitationTransport.HEADER_BYTES + 10] =
            (it[QrInvitationTransport.HEADER_BYTES + 10].toInt() xor 1).toByte()
        }
        val reassembler = QrInvitationReassembler()
        assertProgress(reassembler.offer(frames[0], 1), 1, 2)
        assertRejected(
            reassembler.offer(changed, 2),
            QrTransportError.DUPLICATE_CONFLICT,
            preserved = false,
        )
    }

    @Test
    fun completionRejectsAWholePayloadDigestMismatch() {
        val frames = QrInvitationTransport.encodeV3(payload(1_000), transferId)
        val corruptFirst = mutateFrame(frames[0]) {
            it[QrInvitationTransport.HEADER_BYTES + 10] =
                (it[QrInvitationTransport.HEADER_BYTES + 10].toInt() xor 1).toByte()
        }
        val reassembler = QrInvitationReassembler()
        assertProgress(reassembler.offer(corruptFirst, 1), 1, 2)
        assertRejected(
            reassembler.offer(frames[1], 2),
            QrTransportError.DIGEST_MISMATCH,
            preserved = false,
        )
        assertEquals(0, reassembler.bufferedByteCount)
    }

    @Test
    fun idleAndAbsoluteTimeoutsUseCallerMonotonicTime() {
        val frames = QrInvitationTransport.encodeV3(payload(1_000), transferId)

        val idle = QrInvitationReassembler(idleTimeoutMillis = 10, absoluteTimeoutMillis = 100)
        assertProgress(idle.offer(frames[0], 5), 1, 2)
        assertNull(idle.checkTimeout(14))
        assertEquals(QrTimeoutKind.IDLE, idle.checkTimeout(15)?.kind)
        assertFalse(idle.hasActiveTransfer)

        val absolute = QrInvitationReassembler(idleTimeoutMillis = 10, absoluteTimeoutMillis = 25)
        assertProgress(absolute.offer(frames[0], 0), 1, 2)
        assertTrue(assertIs<QrReassemblyResult.Progress>(absolute.offer(frames[0], 9)).duplicate)
        assertTrue(assertIs<QrReassemblyResult.Progress>(absolute.offer(frames[0], 18)).duplicate)
        assertNull(absolute.checkTimeout(24))
        assertEquals(QrTimeoutKind.ABSOLUTE, absolute.checkTimeout(25)?.kind)

        val monotonic = QrInvitationReassembler()
        assertProgress(monotonic.offer(frames[0], 50), 1, 2)
        assertFailsWith<IllegalArgumentException> { monotonic.checkTimeout(49) }
        monotonic.cancel()
        assertFailsWith<IllegalArgumentException> { monotonic.offer(frames[0], -1) }
    }

    @Test
    fun timeoutDetectedByOfferDoesNotConsumeTheNewFrame() {
        val frames = QrInvitationTransport.encodeV3(payload(1_000), transferId)
        val reassembler = QrInvitationReassembler(idleTimeoutMillis = 5, absoluteTimeoutMillis = 100)
        assertProgress(reassembler.offer(frames[0], 0), 1, 2)
        assertEquals(
            QrTimeoutKind.IDLE,
            assertIs<QrReassemblyResult.TimedOut>(reassembler.offer(frames[1], 5)).kind,
        )
        assertFalse(reassembler.hasActiveTransfer)
        assertProgress(reassembler.offer(frames[1], 6), 1, 2)
    }

    @Test
    fun cancellationClearsStateAndAllowsAnotherTransfer() {
        val frames = QrInvitationTransport.encodeV3(payload(1_000), transferId)
        val reassembler = QrInvitationReassembler()
        assertProgress(reassembler.offer(frames[0], 0), 1, 2)
        assertTrue(reassembler.bufferedByteCount > 0)
        reassembler.cancel()
        assertFalse(reassembler.hasActiveTransfer)
        assertEquals(0, reassembler.bufferedByteCount)
        assertNull(reassembler.progress)

        val other = QrInvitationTransport.encodeV3(
            payload(64),
            ByteArray(16) { (255 - it).toByte() },
        ).single()
        val complete = assertIs<QrReassemblyResult.Complete>(reassembler.offer(other, 1))
        assertContentEquals(payload(64), complete.bytes)
        complete.bytes.fill(0)
    }

    @Test
    fun encoderRejectsNonV3ShapeAndHostIdMistakes() {
        assertFailsWith<IllegalArgumentException> {
            QrInvitationTransport.encodeV3(byteArrayOf(), transferId)
        }
        assertFailsWith<IllegalArgumentException> {
            QrInvitationTransport.encodeV3(payload(2_679), transferId)
        }
        assertFailsWith<IllegalArgumentException> {
            QrInvitationTransport.encodeV3(payload(1), ByteArray(15))
        }
        assertFailsWith<IllegalArgumentException> {
            QrInvitationTransport.encodeV3(payload(1), ByteArray(17))
        }
    }

    @Test
    fun parserRejectsVersionEncodingTypeAndBoundsBeforeReassembly() {
        assertDecodeError("not a QR transport", QrTransportError.NOT_TRANSPORT)
        assertDecodeError("RTQR2:AA", QrTransportError.UNSUPPORTED_VERSION)
        assertDecodeError(
            "x".repeat(QrInvitationTransport.MAX_FRAME_TEXT_LENGTH + 1),
            QrTransportError.FRAME_TOO_LARGE,
        )
        assertDecodeError("RTQR1:A", QrTransportError.INVALID_ENCODING)
        assertDecodeError("RTQR1:AA=", QrTransportError.INVALID_ENCODING)
        assertDecodeError("RTQR1:AA", QrTransportError.INVALID_METADATA)

        val valid = QrInvitationTransport.encodeV3(payload(100), transferId).single()
        assertDecodeError(
            mutateFrame(valid) { it[0] = 2 },
            QrTransportError.INVALID_PAYLOAD_TYPE,
        )
        assertDecodeError(
            mutateFrame(valid) { writeU32(it, 17, 2_679) },
            QrTransportError.INVALID_METADATA,
        )
        assertDecodeError(
            mutateFrame(valid) { writeU16(it, 23, 5) },
            QrTransportError.INVALID_METADATA,
        )
        assertDecodeError(
            mutateFrame(valid) { writeU16(it, 21, 1) },
            QrTransportError.INVALID_METADATA,
        )
        assertDecodeError(
            mutateFrame(valid) { writeU16(it, 25, 99) },
            QrTransportError.INVALID_METADATA,
        )
        assertDecodeError(
            mutateFrame(valid) { writeU32(it, 17, 754) },
            QrTransportError.INVALID_METADATA,
        )
    }

    @Test
    fun malformedFramesNeverDisplaceAnActiveTransfer() {
        val frames = QrInvitationTransport.encodeV3(payload(1_000), transferId)
        val reassembler = QrInvitationReassembler()
        assertProgress(reassembler.offer(frames[0], 0), 1, 2)
        assertRejected(
            reassembler.offer("unrelated scanner text", 1),
            QrTransportError.NOT_TRANSPORT,
            preserved = true,
        )
        assertEquals(QrReassemblyProgress(1, 2), reassembler.progress)
    }

    @Test
    fun parserFuzzInputsReturnTypedErrorsInsteadOfThrowing() {
        val random = Random(0x52545152)
        val alphabet = "RTQR0123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_=+/ \n\u2603"
        repeat(2_000) {
            val length = random.nextInt(0, 1_200)
            val text = buildString(length) {
                repeat(length) { append(alphabet[random.nextInt(alphabet.length)]) }
            }
            val result = QrInvitationTransport.decodeFrame(text)
            if (result is QrFrameDecodeResult.Decoded) result.frame.clear()
        }
    }

    private fun payload(size: Int): ByteArray =
        ByteArray(size) { index -> ((index * 197 + 101) xor (index ushr 3)).toByte() }

    private fun assertProgress(
        result: QrReassemblyResult,
        received: Int,
        total: Int,
    ) {
        val progress = assertIs<QrReassemblyResult.Progress>(result)
        assertFalse(progress.duplicate)
        assertEquals(QrReassemblyProgress(received, total), progress.progress)
    }

    private fun assertRejected(
        result: QrReassemblyResult,
        error: QrTransportError,
        preserved: Boolean,
    ) {
        val rejection = assertIs<QrReassemblyResult.Rejected>(result)
        assertEquals(error, rejection.error)
        assertEquals(preserved, rejection.activeTransferPreserved)
    }

    private fun assertDecodeError(text: String, error: QrTransportError) {
        val rejected = assertIs<QrFrameDecodeResult.Rejected>(
            QrInvitationTransport.decodeFrame(text),
        )
        assertEquals(error, rejected.error)
    }

    private fun mutateFrame(frame: String, mutation: (ByteArray) -> Unit): String {
        val binary = assertNotNull(
            QrBase64Url.decode(frame.removePrefix(QrInvitationTransport.TEXT_PREFIX)),
        )
        return try {
            mutation(binary)
            QrInvitationTransport.TEXT_PREFIX + QrBase64Url.encode(binary)
        } finally {
            binary.fill(0)
        }
    }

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

    private fun ByteArray.toHex(): String =
        joinToString(separator = "") { byte -> (byte.toInt() and 0xFF).toString(16).padStart(2, '0') }
}
