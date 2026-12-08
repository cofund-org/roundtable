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

/**
 * How long a relay is given to answer the request. The faucet's relays keep a post well before
 * they acknowledge it: acknowledgements of this wallet's own posts have taken 40 seconds, and
 * the faucet's coins have arrived before the relay's answer did.
 */
const val MUTINYNET_AIRDROP_ANSWER_WAIT_MS: Int = 60_000

/** What one relay did with the faucet request. */
enum class MutinynetAirdropAnswer {
    /** `["OK", id, true]`: the relay has the request, and the faucet reads it from there. */
    ACCEPTED,

    /** `["OK", id, false]`: the relay said no. */
    REFUSED,

    /**
     * The request was written to an open socket and the relay said nothing in time, or closed
     * the socket without a word. It may have the request all the same: this is not a refusal.
     */
    UNANSWERED,

    /** The socket never opened, so the request was never written. */
    UNREACHED;

    companion object {
        /** The word the page's socket code reports. Anything else is no evidence the relay has it. */
        fun of(word: String): MutinynetAirdropAnswer = entries.firstOrNull { it.name.equals(word, ignoreCase = true) } ?: UNREACHED
    }
}

/** One request's outcome over the faucet's relays, as the developer log tells it. */
data class MutinynetAirdropOutcome(val accepted: Int, val refused: Int, val unanswered: Int, val total: Int) {
    constructor(answers: List<MutinynetAirdropAnswer>) : this(
        answers.count { it == MutinynetAirdropAnswer.ACCEPTED }, answers.count { it == MutinynetAirdropAnswer.REFUSED },
        answers.count { it == MutinynetAirdropAnswer.UNANSWERED }, answers.size)

    /**
     * Whether this device has asked for the table and does not ask again: a relay is known to
     * have the request. A request no relay answered is not known to be anywhere, so the table
     * is asked again at the next start if its wallet is still empty then.
     */
    val asked: Boolean get() = accepted > 0

    /**
     * The developer log's event. A request that went out and was not answered in time is not
     * one that was not sent: `faucet.unsent` is kept for a request no relay can have.
     */
    val event: String get() = when {
        accepted > 0 -> "faucet.requested"
        unanswered > 0 -> "faucet.unanswered"
        else -> "faucet.unsent"
    }

    /** The counts as the `name=number` words the engine reads them from. */
    val counts: String get() = "accepted=$accepted refused=$refused unanswered=$unanswered total=$total"
}
