/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File

/**
 * The browser side of the path inspector (on Android and the desktop this name checks owner,
 * mode and link count through the operating system). An origin's private storage has one owner,
 * no modes and no links, so an entry there is owned, private and singly linked by construction.
 */
internal object AndroidRoundtablePathInspector : RoundtablePathInspector {
    override fun stat(file: File): RoundtablePathStat? = HostFs.stat(file.path)?.let {
        RoundtablePathStat(directory = it.directory, regular = !it.directory, owned = true, private = true, singleLink = true, size = it.size)
    }
}
