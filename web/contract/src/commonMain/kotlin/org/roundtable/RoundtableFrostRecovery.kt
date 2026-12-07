package org.roundtable

/** A formed FROST key awaiting local backup. This is deliberately not an activated Wallet. */
data class RoundtableFrostRecoveryRequirement(
    val tableName: String,
    val threshold: Int,
    val participantCount: Int,
    val progress: RoundtableFrostFormationProgress,
)

/** No ordinary formation stage, local export receipt or descriptor can open this recovery gate. */
fun RoundtableSnapshot.frostRecoveryRequirement(): RoundtableFrostRecoveryRequirement? {
    val name: String
    val threshold: Int
    val type: RoundtableWalletType
    val progress: RoundtableFormationProgress
    when (this) {
        is RoundtableSnapshot.CreatorFormation -> {
            name = tableName; threshold = this.threshold; type = walletType; progress = this.progress ?: return null
        }
        is RoundtableSnapshot.Joining -> {
            name = tableName; threshold = this.threshold ?: return null; type = walletType; progress = this.progress ?: return null
        }
        else -> return null
    }
    if (type != RoundtableWalletType.FROST || progress.setupStopped) return null
    val frost = progress.frost ?: return null
    val n = progress.participantCount
    if (RoundtableQuorum.from(n, threshold) !in RoundtableQuorum.FROST ||
        frost.stage !in setOf(RoundtableFrostFormationStage.RECOVERY_REQUIRED, RoundtableFrostFormationStage.READY) ||
        !frost.setupAgreed || !frost.recoveryVerified || progress.approvals != n || frost.recoveryAcknowledgments != n) return null
    return RoundtableFrostRecoveryRequirement(name, threshold, n, frost)
}
