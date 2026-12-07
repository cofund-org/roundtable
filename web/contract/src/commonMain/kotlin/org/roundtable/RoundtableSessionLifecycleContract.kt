/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

sealed interface RoundtableSessionLifecycleAction {
    data class Open(val budgetMs: ULong) : RoundtableSessionLifecycleAction
    data class CreateSoftware(val network: RoundtableInvitationNetwork, val walletKind: RoundtableSessionWalletKind,
        val name: String, val ownLabel: String?, val members: UInt, val threshold: UInt,
        val formation: List<String>, val wallet: List<String>) : RoundtableSessionLifecycleAction

    data object Restore : RoundtableSessionLifecycleAction
}
sealed interface RoundtableSessionLifecycleResult {
    /** An original open returned a session; false never proves an empty destination. */
    data class Opened(val present: Boolean) : RoundtableSessionLifecycleResult
    /** No session, private bytes, retrieval, activation or replay capability. */
    data object Created : RoundtableSessionLifecycleResult
    data object Restored : RoundtableSessionLifecycleResult
}
internal fun RoundtableSessionLifecycleAction.validate(resources: String) {
    if (RoundtableBridgeValues.transactionId(resources) == null) EnvelopeJson.identity()
    if (this is RoundtableSessionLifecycleAction.CreateSoftware &&
        (formation.size > EnvelopeJson.MAX_ITEMS || wallet.size > EnvelopeJson.MAX_ITEMS)) EnvelopeJson.size()
}
fun RoundtableSessionLifecycleAction.matches(result: RoundtableSessionLifecycleResult): Boolean = when(this) {
    is RoundtableSessionLifecycleAction.Open -> result is RoundtableSessionLifecycleResult.Opened
    is RoundtableSessionLifecycleAction.CreateSoftware ->
        result === RoundtableSessionLifecycleResult.Created
    RoundtableSessionLifecycleAction.Restore -> result === RoundtableSessionLifecycleResult.Restored
}
