/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

// Matches the V3 mdk_mobile_roundtable_invitation_max_bytes() bound. Native I/O
// remains authoritative and checks one sentinel byte beyond this maximum.
internal const val ROUNDTABLE_INVITATION_MAX_BYTES = 16_384L
