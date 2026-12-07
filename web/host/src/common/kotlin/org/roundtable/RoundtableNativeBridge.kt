/*
 * Copyright 2026 Bitcoin MDK contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package org.roundtable

/**
 * Narrow adapter around the generated UniFFI surface.
 *
 * App code deliberately cannot inspect invitation bytes or advance individual protocol
 * transitions. The only protocol command exposed here is one bounded, cooperative Rust drive.
 */
internal interface RoundtableNativeBridge {
    /** Bounded provider-FD read into one caller-owned private regular file. */
    fun spoolInvitationAttachment(sourceFileDescriptor: Int, destinationFileDescriptor: Int): ULong

    fun readInvitation(fileDescriptor: Int, currentTimeSeconds: ULong): NativeInvitation

    fun createTable(
        homeDirectory: String,
        network: RoundtableBitcoinNetwork,
        runtimeCustodyFileDescriptor: Int,
        relayUrls: List<String>,
        currentTimeSeconds: ULong,
    ): NativeRoundtableSession

    fun joinInvitation(
        homeDirectory: String,
        network: RoundtableBitcoinNetwork,
        runtimeCustodyFileDescriptor: Int,
        invitation: NativeInvitation,
        currentTimeSeconds: ULong,
    ): NativeRoundtableSession

    fun open(
        homeDirectory: String,
        runtimeCustodyFileDescriptor: Int,
        currentTimeSeconds: ULong,
    ): NativeRoundtableSession
}

internal interface NativeInvitation : AutoCloseable {
    fun writeToFileDescriptor(fileDescriptor: Int)
}

internal interface NativeRoundtableSession : AutoCloseable {
    fun invitations(currentTimeSeconds: ULong): List<NativeInvitation>

    fun driveOnce(currentTimeSeconds: ULong): NativeRoundtableDrive

    fun snapshot(): NativeRoundtableSnapshot

    fun wallet(): NativeRoundtableWallet

    fun preparePayment(
        recipient: String,
        amountSat: ULong,
        feeRateSatPerVb: ULong,
        electrumEndpoint: String,
        currentTimeSeconds: ULong,
    ): NativeMotionReview

    /** Retained review plus authoritative detail from the same native prepare command. */
    fun preparePaymentWithProjection(
        recipient: String,
        amountSat: ULong,
        feeRateSatPerVb: ULong,
        electrumEndpoint: String,
        currentTimeSeconds: ULong,
    ): NativePreparePaymentResult

    fun motionReviews(): List<NativeMotionReview>

    fun motionSummaries(): List<NativeMotionSummary>

    fun motionDetail(motionId: ByteArray): NativeMotionDetail

    /**
     * Summaries, review capabilities, and one optional selected detail from a
     * single native protected-authority open; separate reads each
     * re-authenticate the protected journal.
     */
    fun motionProjection(
        selectedMotionId: ByteArray?,
        includeReviews: Boolean,
    ): NativeMotionProjection

    fun approveAndSign(
        review: NativeMotionReview,
        electrumEndpoint: String,
        currentTimeSeconds: ULong,
    ): NativeApproveAndSignResult

    fun driveMotionsOnce(
        electrumEndpoint: String,
        currentTimeSeconds: ULong,
    ): NativeMotionDrive

    /** Honest generation-fenced state of the Rust-owned standing relay feed. */
    fun relayFeedStatus(): NativeRelayFeedStatus = NativeRelayFeedStatus.off()

    /**
     * One bounded blocking wait on the feed's durable-work signal. This method is deliberately
     * safe to call concurrently with ordinary session commands: it touches only the independent
     * Rust feed lifecycle and never enters protected wallet state.
     */
    fun waitRelayFeedWake(
        generation: ULong,
        afterEpoch: ULong,
        timeoutMilliseconds: UInt,
    ): NativeRelayFeedWait = NativeRelayFeedWait(
        state = NativeRelayFeedWaitState.STOPPED,
        wakeEpoch = afterEpoch,
    )

    /** Stop only the named feed generation; stale lifecycle work cannot retire a replacement. */
    fun stopRelayFeed(generation: ULong): Boolean = false

    /** Reattach only the retained Agenda transport projection; never run semantic work. */
    fun ensureRelayFeedOwner(currentTimeSeconds: ULong): NativeRelayFeedOwnerRefresh =
        NativeRelayFeedOwnerRefresh.UNAVAILABLE

    /** Reproject the stable protected-duty head without performing semantic admission. */
    fun refreshProtectedRelayFeed(currentTimeSeconds: ULong): NativeProtectedRelayFeedRefresh =
        NativeProtectedRelayFeedRefresh.UNAVAILABLE

    /** Redaction-safe state of the retained formation/spending relay owner. */
    fun protectedRelayFeedStatus(): NativeProtectedRelayFeedStatus =
        NativeProtectedRelayFeedStatus.off()

    /** Numeric-only durable NewEvent evidence for one exact protected operation. */
    fun protectedOperationNewEventWatermark(
        operationId: ByteArray,
    ): NativeProtectedOperationNewEventWatermark =
        NativeProtectedOperationNewEventWatermark.unavailable()

    /** Closed evidence-sink health; observability only, never protocol authority. */
    fun relayFeedDiagnosticsHealthy(): Boolean = true

    fun waitProtectedRelayFeedWake(
        generation: ULong,
        afterEpoch: ULong,
        timeoutMilliseconds: UInt,
    ): NativeProtectedRelayFeedWait = NativeProtectedRelayFeedWait(
        state = NativeProtectedRelayFeedWaitState.STOPPED,
        wakeEpoch = afterEpoch,
    )

    /** Suspend the exact protected transport generation and retain durable drain authority. */
    fun suspendProtectedRelayFeed(
        generation: ULong,
        currentTimeSeconds: ULong,
    ): Boolean = stopProtectedRelayFeed(generation)

    /** Compatibility seam for old test doubles; production lifecycle uses suspension. */
    fun stopProtectedRelayFeed(generation: ULong): Boolean = false
}

internal enum class NativeRelayFeedMode {
    OFF,
    SHADOW,
    CANONICAL,
}

internal enum class NativeRelayFeedTerminalCause {
    ACTOR_DISCONNECTED,
    RETRYABLE_ACTOR_OPERATION_FAILURE,
    FATAL_ACTOR_OPERATION_FAILURE,
    ACTOR_PANICKED,
    WORKER_PANICKED,
    WORKER_FATAL,
}

internal data class NativeRelayFeedStatus(
    val mode: NativeRelayFeedMode,
    val generation: ULong?,
    /** Exact generation baseline captured before its producer can signal. */
    val startWakeEpoch: ULong?,
    val wakeEpoch: ULong,
    /** Greatest exact wake edge covered by a complete native discovery/import sweep. */
    val drainedWakeEpoch: ULong?,
    /** Process-local route generation; transport telemetry, not protocol authority. */
    val routeGeneration: ULong? = null,
    val laneCount: ULong = 0uL,
    val liveLaneCount: ULong = 0uL,
    val installedLaneCount: ULong = 0uL,
    /** EOSE on every exact current request chunk; transport evidence only. */
    val activeTransportCaughtUp: Boolean = false,
    val reconciliationRequired: Boolean = false,
    val connectionAttemptCount: ULong = 0uL,
    val connectionFailureCount: ULong = 0uL,
    val reconnectCount: ULong = 0uL,
    val relayMessageCount: ULong = 0uL,
    val semanticEventCount: ULong = 0uL,
    val eoseSettlementCount: ULong = 0uL,
    val durableShortcutCount: ULong = 0uL,
    val authenticationChallengeCount: ULong = 0uL,
    val authenticationCompletedCount: ULong = 0uL,
    val catchUpFanoutCount: ULong = 0uL,
    val catchUpInterruptFailureCount: ULong = 0uL,
    val actorFailureCount: ULong = 0uL,
    val pumpFailureCount: ULong = 0uL,
    val wakeCallbackPanicCount: ULong = 0uL,
    val actorPanicCount: ULong = 0uL,
    val workerPanicCount: ULong = 0uL,
    val workerFatalExitCount: ULong = 0uL,
    val fatalWorkerCount: ULong = 0uL,
    val terminalCause: NativeRelayFeedTerminalCause? = null,
) {
    init {
        require((mode == NativeRelayFeedMode.OFF) == (generation == null)) {
            "Only an active native relay feed may expose a generation"
        }
        require((generation == null) == (startWakeEpoch == null)) {
            "A native relay feed generation and its start cursor must be projected together"
        }
        require((generation == null) == (drainedWakeEpoch == null)) {
            "A native relay feed generation and its drained cursor must be projected together"
        }
        require(generation == null || generation > 0uL) {
            "Native relay feed generations must be nonzero"
        }
        require(startWakeEpoch == null || startWakeEpoch <= wakeEpoch) {
            "Native relay feed generation cursor cannot exceed its latest wake"
        }
        require(
            startWakeEpoch == null ||
                (drainedWakeEpoch != null && drainedWakeEpoch in startWakeEpoch..wakeEpoch),
        ) {
            "Native relay feed drained cursor must stay within its generation wake range"
        }
        require(liveLaneCount <= laneCount) {
            "Native relay feed live-lane count cannot exceed its route lane count"
        }
        require(installedLaneCount <= laneCount) {
            "Native relay feed installed-lane count cannot exceed its route lane count"
        }
        require(authenticationCompletedCount <= authenticationChallengeCount) {
            "Native relay feed completed authentications cannot exceed observed challenges"
        }
        require(terminalCause == null || (mode != NativeRelayFeedMode.OFF && !activeTransportCaughtUp)) {
            "A terminal native relay feed must retain a stopped non-Off diagnostic snapshot"
        }
        if (mode == NativeRelayFeedMode.OFF) {
            require(
                routeGeneration == null &&
                    laneCount == 0uL &&
                    liveLaneCount == 0uL &&
                    installedLaneCount == 0uL &&
                    !activeTransportCaughtUp &&
                    !reconciliationRequired &&
                    connectionAttemptCount == 0uL &&
                    connectionFailureCount == 0uL &&
                    reconnectCount == 0uL &&
                    relayMessageCount == 0uL &&
                    semanticEventCount == 0uL &&
                    eoseSettlementCount == 0uL &&
                    durableShortcutCount == 0uL &&
                    authenticationChallengeCount == 0uL &&
                    authenticationCompletedCount == 0uL &&
                    catchUpFanoutCount == 0uL &&
                    catchUpInterruptFailureCount == 0uL &&
                    actorFailureCount == 0uL &&
                    pumpFailureCount == 0uL &&
                    wakeCallbackPanicCount == 0uL &&
                    actorPanicCount == 0uL &&
                    workerPanicCount == 0uL &&
                    workerFatalExitCount == 0uL &&
                    terminalCause == null &&
                    fatalWorkerCount == 0uL,
            ) {
                "An inactive native relay feed cannot expose transport telemetry"
            }
        }
    }

    companion object {
        fun off(wakeEpoch: ULong = 0uL): NativeRelayFeedStatus = NativeRelayFeedStatus(
            mode = NativeRelayFeedMode.OFF,
            generation = null,
            startWakeEpoch = null,
            wakeEpoch = wakeEpoch,
            drainedWakeEpoch = null,
        )
    }
}

internal enum class NativeRelayFeedWaitState {
    DIRTY,
    TIMED_OUT,
    STOPPED,
}

internal enum class NativeRelayFeedOwnerRefresh {
    UNAVAILABLE,
    UNCHANGED,
    RESTARTED,
}

internal data class NativeRelayFeedWait(
    val state: NativeRelayFeedWaitState,
    val wakeEpoch: ULong,
)

/** Protected-only classifier: catch-up changes status but grants no semantic drive authority. */
internal enum class NativeProtectedRelayFeedWaitState {
    DIRTY,
    TRANSPORT_CHANGED,
    TIMED_OUT,
    STOPPED,
}

internal enum class NativeProtectedRelayFeedRefresh {
    UNAVAILABLE,
    STARTED,
    UNCHANGED,
    RECONFIGURED,
    DEFERRED_PENDING_DRAIN,
    WAITING_PENDING_DRAIN,
    /** Transport/projection edge only; never semantic drive authority. */
    WAITING_HANDOVER_CATCH_UP,
    RESTARTED,
}

internal enum class NativeProtectedRelayFeedMode {
    OFF,
    SUSPENDED,
    SHADOW,
}

internal data class NativeProtectedRelayFeedStatus(
    val mode: NativeProtectedRelayFeedMode,
    val generation: ULong?,
    val startWakeEpoch: ULong?,
    val wakeEpoch: ULong,
    val routeGeneration: ULong?,
    val laneCount: ULong,
    val liveLaneCount: ULong,
    val caughtUpLaneCount: ULong,
    /** Transport evidence only; never semantic permission. */
    val activeTransportCaughtUp: Boolean,
    val pendingEventCount: ULong,
    val acknowledgedEventCount: ULong,
    val reconciliationRequired: Boolean,
    val connectionAttemptCount: ULong,
    val connectionFailureCount: ULong = 0uL,
    val reconnectCount: ULong = 0uL,
    val relayMessageCount: ULong = 0uL,
    val durableEventCount: ULong,
    val durableReplayCount: ULong = 0uL,
    val rejectedCandidateCount: ULong = 0uL,
    val reconciliationSignalCount: ULong = 0uL,
    val authenticationChallengeCount: ULong = 0uL,
    val authenticationCompletedCount: ULong = 0uL,
    val catchUpCompletedCount: ULong = 0uL,
    val catchUpRevokedCount: ULong = 0uL,
    val workerFailureCount: ULong = 0uL,
    val wakeCallbackPanicCount: ULong = 0uL,
    val fatalWorkerCount: ULong,
    /** Projection-only deadline; it never grants Formation, Motion, or Electrum authority. */
    val nextExpiryWakeSeconds: ULong? = null,
) {
    init {
        require((generation == null) == (startWakeEpoch == null))
        require(mode != NativeProtectedRelayFeedMode.SHADOW || generation != null)
        require(mode != NativeProtectedRelayFeedMode.OFF || generation == null)
        require(generation == null || generation > 0uL)
        require(startWakeEpoch == null || startWakeEpoch <= wakeEpoch)
        require(liveLaneCount <= laneCount)
        require(caughtUpLaneCount <= laneCount)
        require(authenticationCompletedCount <= authenticationChallengeCount)
        require(mode == NativeProtectedRelayFeedMode.SHADOW || !activeTransportCaughtUp)
        require(mode == NativeProtectedRelayFeedMode.SHADOW || liveLaneCount == 0uL)
        require(mode == NativeProtectedRelayFeedMode.SHADOW || caughtUpLaneCount == 0uL)
        if (mode == NativeProtectedRelayFeedMode.OFF) {
            require(
                routeGeneration == null &&
                    laneCount == 0uL &&
                    pendingEventCount == 0uL &&
                    acknowledgedEventCount == 0uL &&
                    !reconciliationRequired &&
                    nextExpiryWakeSeconds == null,
            )
        } else {
            require(routeGeneration != null)
        }
    }

    companion object {
        fun off(wakeEpoch: ULong = 0uL): NativeProtectedRelayFeedStatus =
            NativeProtectedRelayFeedStatus(
                mode = NativeProtectedRelayFeedMode.OFF,
                generation = null,
                startWakeEpoch = null,
                wakeEpoch = wakeEpoch,
                routeGeneration = null,
                laneCount = 0uL,
                liveLaneCount = 0uL,
                caughtUpLaneCount = 0uL,
                activeTransportCaughtUp = false,
                pendingEventCount = 0uL,
                acknowledgedEventCount = 0uL,
                reconciliationRequired = false,
                connectionAttemptCount = 0uL,
                connectionFailureCount = 0uL,
                reconnectCount = 0uL,
                relayMessageCount = 0uL,
                durableEventCount = 0uL,
                durableReplayCount = 0uL,
                rejectedCandidateCount = 0uL,
                reconciliationSignalCount = 0uL,
                authenticationChallengeCount = 0uL,
                authenticationCompletedCount = 0uL,
                catchUpCompletedCount = 0uL,
                catchUpRevokedCount = 0uL,
                workerFailureCount = 0uL,
                wakeCallbackPanicCount = 0uL,
                fatalWorkerCount = 0uL,
            )
    }
}

/**
 * Redaction-safe durable ingress evidence for a caller-supplied exact operation.
 * The operation identifier is deliberately absent from this returned value.
 */
internal data class NativeProtectedOperationNewEventWatermark(
    val ownerRetained: Boolean,
    val newEventCount: ULong,
    val lastNewEventSequence: ULong,
) {
    init {
        require(ownerRetained || (newEventCount == 0uL && lastNewEventSequence == 0uL))
        require((newEventCount == 0uL) == (lastNewEventSequence == 0uL))
        require(newEventCount <= lastNewEventSequence)
    }

    companion object {
        fun unavailable(): NativeProtectedOperationNewEventWatermark =
            NativeProtectedOperationNewEventWatermark(
                ownerRetained = false,
                newEventCount = 0uL,
                lastNewEventSequence = 0uL,
            )
    }
}

internal data class NativeProtectedRelayFeedWait(
    val state: NativeProtectedRelayFeedWaitState,
    val wakeEpoch: ULong,
)

/** Exact Rust review capability. It is retained by the repository and never enters UI state. */
internal interface NativeMotionReview : AutoCloseable {
    fun details(): NativeMotionReviewDetails
}

internal interface NativeRoundtableWallet : AutoCloseable {
    fun balance(): NativeWalletBalance

    fun fullScanElectrum(endpoint: String)
}

internal enum class NativeRoundtableRole {
    FOUNDER,
    INVITEE,
}

internal enum class NativeRoundtablePhase {
    CREATING_WALLET,
    JOINING,
    WAITING_FOR_PEOPLE,
    SETTING_UP_WALLET,
    WALLET_READY,
}

internal enum class NativeRoundtableProgress {
    PROTECTED_STATE,
    RELAY_PUBLICATION,
    RELAY_FETCH,
    FORMATION,
    RECOVERY,
}

internal data class NativeFormedWallet(
    val certificateCommitment: ByteArray,
    val manifestCommitment: ByteArray,
    val walletId: ByteArray,
    val externalDescriptorChecksum: String,
    val internalDescriptorChecksum: String,
    val firstReceiveAddress: String,
)

internal data class NativeRoundtableSnapshot(
    val role: NativeRoundtableRole,
    val phase: NativeRoundtablePhase,
    val network: RoundtableBitcoinNetwork,
    val threshold: Int,
    val participantCount: Int,
    val invitationCount: Int,
    val admittedJoinCount: Int,
    val protectedAnchorGeneration: ULong,
    /** Absolute Unix time, or null when there is no protocol wake deadline. */
    val nextWakeSeconds: ULong?,
    val formedWallet: NativeFormedWallet?,
)

internal data class NativeRoundtableDrive(
    val snapshot: NativeRoundtableSnapshot,
    val progress: List<NativeRoundtableProgress>,
    val transitionCount: UInt,
    val cooperativeYield: Boolean,
)

internal data class NativeWalletBalance(
    val confirmedSats: ULong,
    val pendingSats: ULong,
)

internal enum class NativeMotionDirection {
    PROPOSED_BY_YOU,
    PROPOSED_BY_ANOTHER_MEMBER,
}

internal enum class NativeMotionPhase {
    REVIEW_REQUIRED,
    APPROVED,
    SIGNING,
    WAITING_FOR_OTHERS,
    FINALIZING,
    BROADCAST,
    CONFIRMED,
    CANNOT_COMPLETE,
}

internal enum class NativeMotionFailure {
    COMPETING_MOTION,
    INPUT_ALREADY_SPENT,
    INVALID_MOTION,
    SIGNING_NEEDS_RECONCILIATION,
}

internal enum class NativeMotionProgress {
    WALLET_SYNCHRONIZED,
    MOTION_DISCOVERED,
    MOTION_PUBLISHED,
    CONTRIBUTION_CREATED,
    CONTRIBUTION_ADMITTED,
    QUORUM_SELECTED,
    TRANSACTION_BROADCAST,
    CONFIRMATION_OBSERVED,
}

internal data class NativeMotionReviewDetails(
    val motionId: ByteArray,
    val direction: NativeMotionDirection,
    val recipientAddress: String,
    val amountSat: ULong,
    val feeSat: ULong,
    val totalInputSat: ULong,
    val changeSat: ULong,
    val maximumFinalizedVbytes: ULong,
    val maximumFeeRateSatPerKwu: ULong,
    val explicitlyRbf: Boolean,
    val absoluteLockTime: UInt,
    val reviewCommitment: ByteArray,
)

internal data class NativeMotionStatus(
    val phase: NativeMotionPhase,
    val signedByThisDevice: Boolean,
    val signaturesCollected: Int,
    val signaturesRequired: Int,
    val transactionId: String?,
    val confirmations: UInt,
    val failure: NativeMotionFailure?,
)

internal data class NativeMotionSummary(
    val motionId: ByteArray,
    val direction: NativeMotionDirection,
    val recipientAddress: String,
    val amountSat: ULong,
    val feeSat: ULong,
    val status: NativeMotionStatus,
)

internal data class NativeMotionDetail(
    val summary: NativeMotionSummary,
    val review: NativeMotionReviewDetails,
)

internal data class NativePreparePaymentResult(
    val review: NativeMotionReview,
    val motion: NativeMotionDetail,
)

internal data class NativeMotionProjection(
    val summaries: List<NativeMotionSummary>,
    val reviews: List<NativeMotionReview>,
    /** Null when no Motion was selected or the selection is no longer retained. */
    val detail: NativeMotionDetail?,
)

/** Post-commit proof returned by Rust after rereading protected Stage/Activate authority. */
internal data class NativeApprovalReceipt(
    val motionId: ByteArray,
    val motionCommitment: ByteArray,
    val stageBindingCommitment: ByteArray,
    val activationBindingCommitment: ByteArray,
    val observedStaged: Boolean,
    val observedActive: Boolean,
)

internal data class NativeApproveAndSignResult(
    val motion: NativeMotionDetail,
    val receipt: NativeApprovalReceipt,
)

internal data class NativeMotionDrive(
    val motions: List<NativeMotionSummary>,
    /** Exact capabilities projected from the same reconciled slice as [motions]. */
    val reviews: List<NativeMotionReview>,
    val progress: List<NativeMotionProgress>,
    val transitionCount: UInt,
    /** Absolute Unix time, or null when Rust has no retained Motion wake. */
    val nextWakeSeconds: ULong?,
    val cooperativeYield: Boolean,
)
