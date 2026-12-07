/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable

/** Host-owned kit gate. Lives outside every table home so the layout inspector never sees it. */
internal enum class RecoveryKitRecord {
    NONE,
    PENDING,
    DONE,
}
