/*
 * Copyright 2026 RoundTable Contributors.
 * Licensed under the MIT License.
 */
package org.roundtable

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield

/** UI projection boundary. Rust remains authoritative for every protocol transition. */
/** Native owners can keep an in-flight review read across a Members visit. */
internal interface RoundtableReviewNavigation {
    fun selectTabKeepingReview(tab: WalletTab)
}

internal interface RoundtableRepository {
    /** Read-only application journal; never opens a wallet or drives its execution. */
    suspend fun developerLogPage(query: RoundtableDeveloperLogQuery): RoundtableDeveloperLogPage = throw UnsupportedOperationException()
    suspend fun developerLogCapture(level: RoundtableDeveloperLogLevel, table: String?, categories: List<RoundtableDeveloperLogCategory>): RoundtableDeveloperLogCapture = throw UnsupportedOperationException()
    suspend fun developerLogExport(query: RoundtableDeveloperLogQuery): RoundtableDeveloperLogExport = throw UnsupportedOperationException()
    /** App owner only; individual table closure is not process shutdown. */
    suspend fun developerLogLifecycle(event: String) = Unit
    /** What the table message in a relay event said, decrypted, if it is still held in memory. */
    suspend fun developerLogRawEvent(eventId: String): String? = null
    /** A line for the developer log: a new table asked the Mutinynet faucet, and how many relays took the request. */
    suspend fun developerLogFaucet(tableId: String, amountSats: Long, outcome: MutinynetAirdropOutcome) = Unit
    val snapshots: StateFlow<RoundtableSnapshot>
    /** Closed scheduler health used by test-only qualification output. */
    val runtimeState: StateFlow<RoundtableRuntimeState>
    /** Closed pause source used by test-only qualification output; null while running. */
    val runtimePauseReason: StateFlow<RoundtableRuntimePauseReason?>
    /** Best-effort, identifier-free measurements for completed automatic scheduler turns. */
    val schedulerTelemetry: SharedFlow<RoundtableSchedulerTelemetry>
    /** Closed capability seam used by the UI and the local acceptance controller. */
    val motionApiAvailable: Boolean
    val invitationReviewAvailable: Boolean get() = false

    /** Opens and projects protected local state without driving relay or Electrum work. */
    suspend fun resume()
    /** Deliberate new execution allowance for retained bytes; never another consent action. */
    suspend fun retryFormation() = resume()
    suspend fun approveFormation(candidateId: String) { error("Formation approval is unavailable") }
    suspend fun rejectFormation() { error("Formation refusal is unavailable") }
    /** Drives one bounded formation slice, and no Motion work, for the local acceptance gate. */
    suspend fun driveNow()
    fun onForeground()
    /** Pins only this already-authorized table command while the process owns its service lease. */
    fun holdUserCommand(): AutoCloseable = AutoCloseable {}
    fun onNetworkChanged() = Unit
    fun onBackground()
    /** Separates a visible screen from a service-only driver without creating another owner. */
    fun onUiVisibilityChanged(visible: Boolean) = Unit
    suspend fun createTable(draft: RoundtableTableDraft)
    /** Host-owned software seed blob for the next create or accept. Never logged. */
    fun offerSoftwareCustody(blob: ByteArray) = Unit
    /** Drops a previously offered blob that this table will not use. */
    fun clearSoftwareCustody() = Unit
    /** Install a formed table from an authenticated recovery archive after the host offered custody. */
    suspend fun restoreTable(archiveFile: HostFile) {
        throw UnsupportedOperationException()
    }
    /** Changes only the proposal for a new V3 table; retained tables keep their authenticated policy. */
    suspend fun configureWalletRelays(relayUrls: List<String>) {
        throw UnsupportedOperationException("Wallet relay settings are unavailable in this implementation")
    }
    suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int)
    /** Write the formed table's recovery archive: sealed for Script/MuSig2, signed public for FROST. */
    suspend fun exportRecoveryToFileDescriptor(fileDescriptor: Int) {
        throw UnsupportedOperationException()
    }
    /** Write a Post-quantum table's watch-only export; the person acknowledged its warning. */
    suspend fun exportWatchOnlyToFileDescriptor(fileDescriptor: Int) {
        throw UnsupportedOperationException("Watch-only export is unavailable")
    }
    /** Reopen and authenticate the actual saved artifact before reporting success. */
    suspend fun verifyRecoveryFromFileDescriptor(fileDescriptor: Int): Unit =
        throw UnsupportedOperationException("Recovery verification is unavailable")
    /** The twelve English recovery words for this seat, when available. */
    suspend fun softwareCustodyWords(): List<String>? = null
    /** Public receive descriptor after the table has formed. Never a protocol-snapshot field. */
    suspend fun publicDescriptors(): RoundtableSessionPublicDescriptors? = null
    suspend fun recoveryKitRecord(): RecoveryKitRecord = RecoveryKitRecord.NONE
    suspend fun markRecoveryKit(record: RecoveryKitRecord) = Unit
    fun markShareSheetOpened(seatNumber: Int)
    suspend fun admitInvitationFromFileDescriptor(fileDescriptor: Int): InvitationAdmission
    suspend fun acceptInvitation(reviewId: String) { throw UnsupportedOperationException() }
    suspend fun acceptInvitation(reviewId: String, initialMemberName: String?) {
        check(initialMemberName == null) { "Member names require the shared V3 runtime" }
        acceptInvitation(reviewId)
    }
    suspend fun rejectInvitation(reviewId: String) { throw UnsupportedOperationException() }
    suspend fun closeInvitation(reviewId: String) { throw UnsupportedOperationException() }
    suspend fun dismissCancellation(contextFingerprint: String) { throw UnsupportedOperationException() }
    suspend fun startNewTable(contextFingerprint: String) { throw UnsupportedOperationException() }
    suspend fun viewCancellation(contextFingerprint: String) { throw UnsupportedOperationException() }
    suspend fun retryCancellation(contextFingerprint: String) { throw UnsupportedOperationException() }
    /** Guards a queued chooser effect against retirement or cancellation. */
    fun invitationShareContext(): String? = null
    suspend fun validateInvitationShareContext(contextToken: String?, seatNumber: Int) = Unit
    fun selectTab(tab: WalletTab)
    suspend fun refreshWallet()
    suspend fun retryWalletUpdates() = refreshWallet()
    /** Retains an unsigned review and returns its ID without changing tab or detail selection. */
    suspend fun preparePayment(recipient: String, amountSats: Long, feeRateSatPerVbyte: Long): String
    suspend fun prepareRecoveryReplacement(parent: String, recipient: String, amountSats: Long, feeRateSatPerVbyte: Long): String = throw UnsupportedOperationException()
    suspend fun scanRecoveryWallet(stopGap: Int) { throw UnsupportedOperationException() }
    val durablePreparationReceipts: Boolean get() = false
    suspend fun prepareWithIntent(operationId: String, request: RoundtablePreparationCommand): RoundtablePreparationReceipt = throw UnsupportedOperationException()
    suspend fun recoveredPreparations(): List<RoundtablePreparationReceipt> = emptyList()
    suspend fun preparationOutcome(operationId: String): RoundtablePreparationReceipt? = null
    suspend fun acknowledgePreparations(ids: List<String>) = Unit
    val durableCommandReceipts: Boolean get() = false
    suspend fun executeProposalCommand(operationId: String, request: RoundtableProposalCommand): RoundtableCommandReceipt = throw UnsupportedOperationException()
    suspend fun recoveredProposalCommands(): List<RoundtableCommandReceipt> = emptyList()
    suspend fun proposalCommandOutcome(operationId: String, motionId: String): RoundtableCommandReceipt? = null
    suspend fun acknowledgeProposalCommands(ids: List<String>) = Unit

    /** Selects that retained review locally; performs no native, Bitcoin or relay operation. */
    fun selectPreparedPayment(motionId: String)
    suspend fun openMotion(motionId: String)
    fun closeMotion()
    suspend fun approveAndSignMotion(motionId: String): RoundtableApprovalReceipt
    suspend fun approveAndSignMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String?): RoundtableApprovalReceipt {
        check(acknowledgement == null && authorityFingerprint == null) { "Exact proposal authority is unavailable" }
        return approveAndSignMotion(motionId)
    }
    suspend fun proposalPage(cursor: String?): RoundtableProposalPage {
        check(cursor == null)
        return RoundtableProposalPage((snapshots.value as? RoundtableSnapshot.Wallet)?.motions.orEmpty().take(32), null, 0)
    }
    /** Legacy/static repositories expose their complete retained projection as one local window. */
    suspend fun proposalWindow(anchor: String?, direction: RoundtablePageDirection): RoundtableProposalWindow {
        val rows = (snapshots.value as? RoundtableSnapshot.Wallet)?.motions.orEmpty()
        val boundary = anchor?.removePrefix("local:")?.toIntOrNull()
        val start = if (direction == RoundtablePageDirection.AFTER) boundary?.plus(1) ?: 0
            else ((boundary ?: rows.size) - 32).coerceAtLeast(0)
        val selected = rows.withIndex().drop(start).take(if (direction == RoundtablePageDirection.BEFORE && boundary != null) (boundary - start).coerceAtLeast(0) else 32)
        val cursors = selected.map { "local:${it.index}" }
        return RoundtableProposalWindow(selected.map { it.value }, cursors, cursors.firstOrNull(), cursors.lastOrNull(), start > 0, start + selected.size < rows.size, 0)
    }
    /** Device-local hidden proposal browser; legacy engines have none. */
    suspend fun dismissedProposalWindow(anchor: String?, direction: RoundtablePageDirection): RoundtableProposalWindow =
        RoundtableProposalWindow(emptyList(), emptyList(), null, null, false, false, 0)
    /** Hide only this device's ordinary proposal presentation. */
    suspend fun hideProposal(motionId: String) { throw UnsupportedOperationException() }
    /** Restore this device's ordinary proposal presentation. */
    suspend fun restoreProposal(motionId: String) { throw UnsupportedOperationException() }
    /** Read-only exact retained facts; does not select or grant an opaque approval review. */
    suspend fun proposalDetail(motionId: String): RoundtableMotionDetail =
        (snapshots.value as? RoundtableSnapshot.Wallet)?.selectedMotion?.takeIf { it.summary.id == motionId }
            ?: throw UnsupportedOperationException()
    suspend fun proposalOverlaps(motionId: String, cursor: String?): RoundtableProposalPage = throw UnsupportedOperationException()
    suspend fun declineMotion(motionId: String, authorityFingerprint: String, operationId: String) { throw UnsupportedOperationException() }
    suspend fun resumeMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String, operationId: String) { throw UnsupportedOperationException() }
    suspend fun discardPreparation(motionId: String, incarnation: Long) { throw UnsupportedOperationException() }
    /** D9: stop this device's work on a payment nobody finished. Sends nothing; keeps approval. */
    suspend fun stopPaymentWork(motionId: String) { throw UnsupportedOperationException() }
    suspend fun acknowledgeProposalClosures(highWater: Long) { throw UnsupportedOperationException() }
    /** Bounded public evidence read only; never approves or refreshes private nonces. */
    suspend fun checkSavedSignatures(motionId: String) { throw UnsupportedOperationException() }
    suspend fun driveMotions()
    /** Forces one ordered, redaction-safe snapshot of both native feed owners for qualification. */
    suspend fun captureRelayFeedDiagnostics()
    /** Captures aligned feed status plus numeric-only NewEvent evidence for one exact Motion. */
    suspend fun captureMotionRelayFeedDiagnostics(
        motionId: String,
    ): NativeProtectedOperationNewEventWatermark
}

/** Deliberately closed: no native error text or protected data crosses this boundary. */
internal enum class RoundtableRuntimeState {
    STOPPED,
    RUNNING,
    PAUSED,
}

/**
 * Closed, redaction-safe source of an Android scheduler pause.
 *
 * These values identify repository control-flow boundaries only. They must never be constructed
 * from native exception text, exception classes, relay data, or protocol identifiers.
 */
internal enum class RoundtableRuntimePauseReason(internal val performanceWireName: String) {
    FOREGROUND_DRIVE("foreground_drive"),
    PROTECTED_REFRESH("protected_refresh"),
    AGENDA_WAITER_WAIT("agenda_waiter_wait"),
    AGENDA_WAITER_DIRTY("agenda_waiter_dirty"),
    AGENDA_WAITER_FOLLOWUP("agenda_waiter_followup"),
    AGENDA_WAITER_TERMINAL("agenda_waiter_terminal"),
    PROTECTED_WAITER_WAIT("protected_waiter_wait"),
    PROTECTED_WAITER_DIRTY("protected_waiter_dirty"),
    PROTECTED_WAITER_FOLLOWUP("protected_waiter_followup"),
    PROTECTED_WAITER_TERMINAL("protected_waiter_terminal"),
    CREATE_TABLE_LIFECYCLE("create_table_lifecycle"),
    INVITATION_LIFECYCLE("invitation_lifecycle"),
}

/** Closed, identifier-free cause of one automatic scheduler turn. */
internal enum class RoundtableSchedulerWakeCause(internal val performanceWireName: String) {
    FOREGROUND_ENTRY("foreground_entry"),
    USER_INTENT("user_intent"),
    AGENDA_FEED("agenda_feed"),
    PROTECTED_FEED("protected_feed"),
    IMMEDIATE_CONTINUATION("immediate_continuation"),
    NATIVE_DEADLINE("native_deadline"),
    PROTECTED_REFRESH_RETRY("protected_refresh_retry"),
    CHAIN_CHANGED("chain_changed"),
}

/** One closed scheduler-turn measurement; no protocol or transport identifiers are admitted. */
internal data class RoundtableSchedulerTelemetry(
    val wakeCause: RoundtableSchedulerWakeCause,
    val lockWaitMillis: ULong,
    val nativeCallMillis: ULong,
    val nativeCallCount: ULong,
    val coalescedWakeCount: ULong,
)

/** The repository receives only a borrowed descriptor, never plaintext custody bytes. */
internal interface RoundtableRuntimeCustody {
    fun exists(): Boolean
    /** Includes an empty or malformed committed vault; does not include uncommitted vault temps. */
    fun authoritativeStatePresent(): Boolean = exists()
    fun createExclusive(secretSize: Int, initialize: (ByteArray) -> Unit)
    fun <T> withSecretFileDescriptor(consume: (Int) -> T): T
}

internal data class RoundtableRuntimeConfiguration(
    val network: RoundtableBitcoinNetwork,
    /** Wallet relays for V3; the legacy implementation still uses its single relay pool. */
    val relayUrls: List<String>,
    val electrumEndpoint: String?,
    val formationRelayUrls: List<String> = DEFAULT_FORMATION_RELAY_URLS,
) {
    init {
        require(relayUrls.size <= MAX_RELAY_COUNT) { "Too many RoundTable relay URLs" }
        require(relayUrls.none(String::isBlank)) { "RoundTable relay URLs cannot be blank" }
        require(relayUrls.distinct().size == relayUrls.size) { "RoundTable relay URLs must be unique" }
        require(relayUrls.none { it.any(Char::isWhitespace) }) {
            "RoundTable relay URLs cannot contain whitespace"
        }
        require(electrumEndpoint?.isBlank() != true) { "Electrum endpoint cannot be blank" }
        require(formationRelayUrls.size in 1..MAX_RELAY_COUNT) { "One through four formation relays are required" }
        require(formationRelayUrls.distinct().size == formationRelayUrls.size) { "Formation relay URLs must be unique" }
    }

    fun requireFounderRelayConfigured() {
        check(relayUrls.isNotEmpty()) {
            "No RoundTable relay is configured for ${network.wireName}. Set an explicit build-time relay URL."
        }
    }

    companion object {
        private const val MAX_RELAY_COUNT = 4
        val DEFAULT_FORMATION_RELAY_URLS = listOf("wss://relay.minibolt.info/")

        fun parseWalletRelays(input: String): List<String> = RoundtableRelayInput.parseWalletRelays(input)
        fun validateWalletRelays(relays: List<String>): List<String> = RoundtableRelayInput.validateWalletRelays(relays)

        fun parse(
            network: RoundtableBitcoinNetwork,
            relayUrls: String,
            electrumEndpoint: String,
            formationRelayUrls: String = DEFAULT_FORMATION_RELAY_URLS.joinToString(","),
        ): RoundtableRuntimeConfiguration = RoundtableRuntimeConfiguration(
            network = network,
            relayUrls = relayUrls.split(',').map(String::trim).filter(String::isNotEmpty),
            electrumEndpoint = electrumEndpoint.trim().ifEmpty { null },
            formationRelayUrls = formationRelayUrls.split(',').map(String::trim).filter(String::isNotEmpty),
        )
    }
}

internal class WalletServerUnreachable : IllegalStateException()
