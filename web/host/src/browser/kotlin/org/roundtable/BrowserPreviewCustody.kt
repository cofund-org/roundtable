/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import org.roundtable.engine.engineDepositCustody
import org.roundtable.engine.engineRelease

/**
 * PREVIEW-ONLY custody for the browser: disposable test custody for the research preview.
 *
 * Each purpose's 96-byte custody is a plain file in the origin's private storage. Nothing
 * protects it beyond the browser's own separation of sites: no wrapping key, and no defence
 * against the browser restoring older data. Never use it with value. The browser's real vault
 * replaces this class; what it gives the engine, a handle lent for one call, stays the same.
 */
internal class BrowserPreviewCustody(
    vaultDirectory: File,
    purpose: RoundtableSecretPurpose = RoundtableSecretPurpose.RuntimeCustody,
) : RoundtableRuntimeCustody {
    private val secretFile = File(vaultDirectory, "preview-plaintext-${purpose.fileName}")

    override fun exists(): Boolean = Files.isRegularFile(secretFile.toPath(), LinkOption.NOFOLLOW_LINKS)

    override fun createExclusive(secretSize: Int, initialize: (ByteArray) -> Unit) {
        require(secretSize == TABLE_CUSTODY_BYTES) { "Protected RoundTable custody has the wrong length" }
        val secret = ByteArray(secretSize)
        try {
            initialize(secret)
            FileChannel.open(secretFile.toPath(), setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)).use { channel ->
                val buffer = ByteBuffer.wrap(secret)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
        } finally { secret.fill(0) }
    }

    /** Deposits the custody with the engine for one call, which reads it once. */
    override fun <T> withSecretFileDescriptor(consume: (Int) -> T): T {
        if (!exists()) throw IOException("The preview custody file does not exist")
        val secret = FileChannel.open(secretFile.toPath(), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            if (channel.size() != TABLE_CUSTODY_BYTES.toLong()) throw IOException("The preview custody file has the wrong length")
            val buffer = ByteBuffer.allocate(TABLE_CUSTODY_BYTES)
            while (buffer.hasRemaining()) if (channel.read(buffer) <= 0) throw IOException("The preview custody file is truncated")
            buffer.array()
        }
        try {
            val handle = engineDepositCustody(secret)
            try { return consume(handle) } finally { engineRelease(handle) }
        } finally { secret.fill(0) }
    }
}
