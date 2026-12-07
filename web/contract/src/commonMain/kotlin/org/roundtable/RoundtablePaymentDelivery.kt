/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.Serializable

enum class RoundtablePaymentDeliveryKind { CONTRIBUTION, DECLINE }
enum class RoundtablePaymentDeliveryPhase { UNAVAILABLE, PREPARING, SHARING, SHARED, CHECKING, CHECKED }

/** Transport observations. The phase says nothing about peer approval or Bitcoin completion. */
@Serializable data class RoundtablePaymentDelivery(
    val kind: RoundtablePaymentDeliveryKind,
    val phase: RoundtablePaymentDeliveryPhase,
    val relayCount: Int,
    val minimumAcknowledgedRelays: Int,
    val requiredMessages: Int,
    val handedOffMessages: Int,
    val workActive: Boolean,
)

fun RoundtablePaymentDelivery.noticeText(): String? {
    val subject = if (kind == RoundtablePaymentDeliveryKind.DECLINE) "Decline" else "Signature"
    return when (phase) {
        RoundtablePaymentDeliveryPhase.UNAVAILABLE -> "Relay delivery status is unavailable."
        // The signing progress panel explains missing nonce/key/chain data.
        RoundtablePaymentDeliveryPhase.PREPARING -> null
        RoundtablePaymentDeliveryPhase.SHARING -> if (workActive)
            "$subject saved · delivery pending" else "$subject saved · delivery paused"
        RoundtablePaymentDeliveryPhase.SHARED ->
            "Each message was acknowledged by at least $minimumAcknowledgedRelays of $relayCount relays. Member receipt is unconfirmed."
        RoundtablePaymentDeliveryPhase.CHECKING -> "Checking the relays for updated payment messages."
        RoundtablePaymentDeliveryPhase.CHECKED -> "Checked the relays for payment updates. A check cannot confirm what another member received."
    }
}
