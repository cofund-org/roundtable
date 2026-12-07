/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable

// Matches the V3 mdk_mobile_roundtable_invitation_max_bytes() bound. Native I/O
// remains authoritative and checks one sentinel byte beyond this maximum.
internal const val ROUNDTABLE_INVITATION_MAX_BYTES = 16_384L
