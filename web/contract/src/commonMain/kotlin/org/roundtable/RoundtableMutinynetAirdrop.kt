/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/**
 * The address a new Mutinynet table asks the faucet to pay, or null when this device does not ask.
 *
 * Only the founder's device asks, so a table of three is paid once and not three times. It asks
 * only for a wallet whose chain scan has finished and found nothing: a table that was ever paid,
 * including a founder seat restored on another device, has history and is left alone. The host
 * adds what a snapshot cannot say: that this device has not already asked for this table.
 */
fun RoundtableSnapshot.mutinynetAirdropAddress(mutinynet: Boolean): String? {
    if (!mutinynet || this !is RoundtableSnapshot.Wallet) return null
    if (role != RoundtableParticipantRole.FOUNDER || requiresReopen) return null
    if (walletFreshness?.state != RoundtableWalletSyncState.COMPLETE) return null
    if (displayBalanceSats != 0L || transactions?.isEmpty() != true || sentAwaitingActivity.isNotEmpty()) return null
    return receiveAddress.takeIf { it.isNotBlank() }
}
