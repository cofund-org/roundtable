/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Host-owned kit gate. Lives outside every table home so the layout inspector never sees it. */
internal enum class RecoveryKitRecord {
    NONE,
    PENDING,
    DONE,
}
