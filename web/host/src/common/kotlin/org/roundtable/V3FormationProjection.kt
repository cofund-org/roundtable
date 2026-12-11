/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import org.roundtable.engine.BrowserTableWalletKind

internal fun RoundtableSessionWalletKind.toApp() = when (this) {
    RoundtableSessionWalletKind.SCRIPT_MULTISIG -> RoundtableWalletType.SCRIPT_MULTISIG
    RoundtableSessionWalletKind.MUSIG2 -> RoundtableWalletType.MUSIG2
    RoundtableSessionWalletKind.FROST -> RoundtableWalletType.FROST
    RoundtableSessionWalletKind.POST_QUANTUM -> RoundtableWalletType.POST_QUANTUM
}

internal fun RoundtableWalletType.toNative() = when (this) {
    RoundtableWalletType.SCRIPT_MULTISIG -> BrowserTableWalletKind.SCRIPT_MULTISIG
    RoundtableWalletType.MUSIG2 -> BrowserTableWalletKind.MUSIG2
    RoundtableWalletType.FROST -> BrowserTableWalletKind.FROST
    RoundtableWalletType.POST_QUANTUM -> BrowserTableWalletKind.POST_QUANTUM
}

internal fun RoundtableSessionExecution.toApp() = RoundtableExecution(
    relayActive, serviceEligible, serviceDeadlineUnix?.toLong(), nextWakeUnix?.toLong(), retryAvailable,
)

internal fun RoundtableSessionDeliveryProgress.toApp() = RoundtableDeliveryProgress(
    RoundtableDeliveryPhase.valueOf(phase.name), received.toInt(), total.toInt(),
    localReceipts.map { RoundtableLocalReceipt(it.seat.toInt() + 1, RoundtableLocalReceiptStatus.valueOf(it.status.name)) },
)

internal fun RoundtableSessionSnapshot.formationProgress(): RoundtableFormationProgress = formation.let {
    RoundtableFormationProgress(
        stage = RoundtableFormationStage.valueOf(it.stage.name),
        claimedSeats = it.claimedSeats.toInt(),
        completeRoster = it.completeRoster,
        approvals = it.approvals?.toInt(),
        ownJoinSaved = it.ownJoinSaved,
        ownApprovalSaved = it.ownApprovalSaved,
        participantCount = participantCount.toInt(),
        candidateId = it.candidateId, canApprove = it.canApprove, canReject = it.canReject, policySummary = it.policySummary,
        // This is the original formation outbox, not the independent repair courier.
        localPublicationPending = it.stage.name != "READY" && owedWraps > 0u,
        failure = it.failure?.let { reason -> RoundtableFormationFailure.valueOf(reason.name) },
        incompatibility = it.incompatibility?.let { reason -> RoundtableFormationIncompatibility.valueOf(reason.name) },
        replayEvidenceComplete = it.replayEvidenceComplete,
        delivery = it.delivery?.toApp(),
        postQuantumKeysPending = postQuantumKeysPending,
        frost = it.frost?.let { frost -> RoundtableFrostFormationProgress(
            stage = RoundtableFrostFormationStage.valueOf(frost.stage.name),
            setupAgreed = frost.setupAgreed,
            keyContributions = frost.keyContributions?.toInt(),
            keyConfirmations = frost.keyConfirmations?.toInt(),
            recoveryVerified = frost.recoveryVerified,
            recoveryAcknowledgments = frost.recoveryAcknowledgments?.toInt(),
            backupState = RoundtableFrostBackupState.valueOf(frost.backupState.name),
            activated = frost.activated,
            setupFingerprint = frost.setupFingerprint,
            parametersFingerprint = frost.parametersFingerprint,
            retirementBlocked = frost.retirementBlocked,
        ) },
    )
}

internal fun BrowserTableWalletKind.toApp() = toSessionValue().toApp()
