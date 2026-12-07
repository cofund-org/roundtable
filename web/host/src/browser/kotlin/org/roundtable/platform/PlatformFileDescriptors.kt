/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.platform

import java.io.File
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import org.roundtable.engine.engineCreateFile
import org.roundtable.engine.engineDepositFile
import org.roundtable.engine.engineRelease
import org.roundtable.engine.engineTakeFile
import org.roundtable.RoundtableOwnedDescriptor

// The browser half of the file-descriptor seam. The Android and desktop halves lend the engine an
// operating-system descriptor of a file. A browser has none: the engine in this worker takes a
// host handle instead (`bitcoin_mdk_mobile::host_handles`), a small in-memory file. The contract
// is the one the other halves state: the file must already exist, the handle is lent for exactly
// the extent of [consume], and it is released on every path.

/** Lends the engine the bytes of an existing [file] for the duration of [consume]. */
internal inline fun <T> withPlatformReadDescriptor(file: File, consume: (Int) -> T): T {
    val bytes = FileChannel.open(file.toPath(), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
        val buffer = ByteBuffer.allocate(channel.size().toInt())
        while (buffer.hasRemaining()) check(channel.read(buffer) > 0) { "The file is shorter than its size" }
        buffer.array()
    }
    val handle = engineDepositFile(bytes)
    try { return consume(handle) } finally { engineRelease(handle) }
}

/**
 * Lends the engine an empty file to write once, for the duration of [consume], then saves what
 * it wrote into the existing [file]. The engine must finish writing before [consume] returns.
 */
internal fun <T> withPlatformWriteDescriptor(file: File, consume: (Int) -> T): T {
    check(file.exists()) { "The file to write must already exist" }
    val handle = engineCreateFile()
    try {
        val result = consume(handle)
        val written = ByteBuffer.wrap(engineTakeFile(handle))
        FileChannel.open(file.toPath(), StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
            while (written.hasRemaining()) channel.write(written)
            channel.force(true)
        }
        return result
    } finally { engineRelease(handle) }
}

/**
 * Keeps hold of a handle the caller was lent. A host handle cannot be duplicated, and the lender
 * keeps it open for the whole call, so the capture is the same handle and releases nothing.
 */
internal fun capturePlatformDescriptor(descriptor: Int): RoundtableOwnedDescriptor = RoundtableOwnedDescriptor(descriptor) { }
