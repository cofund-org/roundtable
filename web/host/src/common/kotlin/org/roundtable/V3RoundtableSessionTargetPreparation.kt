/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import org.roundtable.engine.browserTableBindWalletRegistry

/** Makes the table's native folder and custody ready. */
internal fun V3RoundtableSessionTarget.prepare(softwareCustody: ByteArray? = null) {
    RoundtableRuntimeLayout(runtimeHome, custody, NativeRoundtableTableHomeRecognizer).inspect(RoundtableImplementation.V3)
    if (!Files.exists(nativeHome.toPath(), LinkOption.NOFOLLOW_LINKS)) {
        Files.createDirectory(nativeHome.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        java.nio.channels.FileChannel.open(runtimeHome.toPath(), java.nio.file.StandardOpenOption.READ).use { it.force(true) }
    }
    check(Files.isDirectory(nativeHome.toPath(), LinkOption.NOFOLLOW_LINKS))
    check(Files.getPosixFilePermissions(nativeHome.toPath()) == PosixFilePermissions.fromString("rwx------"))
    browserTableBindWalletRegistry(nativeHome.absolutePath, registryHome.absolutePath)
    if (softwareCustody != null) writeTableCustody(custody, softwareCustody)
    else if (custody.authoritativeStatePresent()) check(custody.exists()) { "The table custody is unavailable" }
    else createSoftwareTableCustody(custody)
}
