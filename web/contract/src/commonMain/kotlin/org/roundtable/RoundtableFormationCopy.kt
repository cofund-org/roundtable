package org.roundtable

/** Only explicit native formation stages signal a stop. Delivery expiry and recovery duties do not. */
val RoundtableFormationProgress.setupStopped: Boolean
    get() = stage in setOf(RoundtableFormationStage.STOPPED, RoundtableFormationStage.CANCELED) ||
        frost?.stage == RoundtableFrostFormationStage.STOPPED

val RoundtableFormationProgress.retainingRecoveryAfterStop: Boolean
    get() = setupStopped && frost?.retirementBlocked == true

fun RoundtableFrostFormationProgress.message(): String = when (stage) {
    RoundtableFrostFormationStage.WAITING_MEMBERS -> "Waiting for every member to join"
    RoundtableFrostFormationStage.AGREEING_SETUP -> "Checking the shared setup"
    RoundtableFrostFormationStage.KEY_CONTRIBUTIONS -> "Creating the shared wallet key"
    RoundtableFrostFormationStage.KEY_CONFIRMATIONS -> "Confirming the shared wallet key"
    RoundtableFrostFormationStage.VERIFYING_RECOVERY -> "Verifying the key-generation certificate"
    RoundtableFrostFormationStage.REVIEW_WALLET -> "Review the resulting wallet setup"
    RoundtableFrostFormationStage.FINAL_AGREEMENT -> "Finishing the wallet agreement"
    RoundtableFrostFormationStage.RECOVERY_REQUIRED -> "Save and verify your recovery kit"
    RoundtableFrostFormationStage.READY -> if (activated) "Wallet ready" else "Finishing setup on this device"
    RoundtableFrostFormationStage.STOPPED -> if (retirementBlocked) "Setup stopped; retaining recovery data" else "Setup stopped on this device"
}

fun RoundtableFormationProgress.message(): String = when {
    retainingRecoveryAfterStop -> "Setup stopped; retaining recovery data"
    stage == RoundtableFormationStage.CANCELED -> "Table canceled"
    setupStopped -> "Setup stopped on this device"
    else -> frost?.message() ?: when (stage) {
        RoundtableFormationStage.WAITING_PARTICIPANTS -> if (ownJoinSaved && localPublicationPending) "Waiting to send your acceptance" else "Waiting for people to join"
        RoundtableFormationStage.WAITING_APPROVALS -> if (localPublicationPending) "Sending the wallet confirmation" else "Waiting for wallet confirmations"
        RoundtableFormationStage.CERTIFIED_HANDOFF -> "Finishing wallet setup"
        RoundtableFormationStage.READY -> "Wallet ready"
        RoundtableFormationStage.STOPPED -> "Setup stopped on this device"
        RoundtableFormationStage.CANCELED -> "Table canceled"
    }
}

object AppleProjectionCopy {
    fun formationMessage(progress: RoundtableFormationProgress) = progress.message()
    fun relayNotice(
        publicationRefused: Boolean,
        refused: Int,
        down: Int,
        count: Int = 0,
        publicationPending: Boolean = false,
        retryAt: Long? = null,
    ) = when {
        count > 0 && refused >= count -> "The relay refused this table"
        count > 0 && down + refused >= count -> "Reconnecting to this table’s relays…"
        else -> ""
    }
}
