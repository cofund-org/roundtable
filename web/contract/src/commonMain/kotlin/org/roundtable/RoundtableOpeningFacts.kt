/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Public observations only; the review reference requires the original host registry. */
data class RoundtableOpeningFacts(
    val txid: String, val settled: Boolean, val detail: RoundtableSessionProposalDetail?,
    val review: RoundtableReviewFacts?, val needsWalletRefresh: Boolean,
) {
    internal fun validate() {
        fun invalid(): Nothing = throw RoundtableEnvelopeException(RoundtableEnvelopeError.IDENTITY)
        if (RoundtableBridgeValues.transactionId(txid) == null) invalid()
        if (settled) {
            if (detail != null || review != null || needsWalletRefresh) invalid()
        } else {
            if (detail == null || detail.motion.txid != txid) invalid()
            review?.let {
                if (RoundtableBridgeValues.transactionId(it.reference) == null || needsWalletRefresh ||
                    it.payment.txid != txid || it.detail == null || it.detail.motion.txid != txid) invalid()
            }
        }
    }
}
