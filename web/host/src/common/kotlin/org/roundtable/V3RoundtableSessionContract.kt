/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(ExperimentalUuidApi::class)
package org.roundtable

import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid
import kotlinx.coroutines.ensureActive

/** Opaque native approval authority; public facts are captured once with the review. */
internal interface V3RoundtableReview : AutoCloseable {
    val payment: RoundtableSessionPayment
    val detail: RoundtableSessionProposalDetail? get() = null
}

/** An opening carries an opaque review, never reconstructed approval authority. */
internal data class V3ProposalOpening(
    val txid: String, val settled: Boolean, val detail: RoundtableSessionProposalDetail?,
    val review: V3RoundtableReview?, val needsWalletRefresh: Boolean = false,
)

/** Public display facts only; no review or signing authority. */
internal data class V3ScreenProjection(
    val projection: RoundtableSessionProjection?, val diagnostics: V3InvitationDiagnostics?,
    val snapshot: RoundtableSessionSnapshot = checkNotNull(projection).snapshot,
)

/** The actual native boundary, independently replaceable in JVM scheduling tests. */
internal interface V3RoundtableSession : AutoCloseable {
    suspend fun executeCommand(operationId: String, command: RoundtableSessionCommand, review: V3RoundtableReview?, now: ULong, beforeFirstPoll: suspend () -> Unit = {}): RoundtableSessionCommandOutcome = throw UnsupportedOperationException()
    suspend fun commandOutcome(operationId: String): RoundtableSessionCommandOutcome = throw UnsupportedOperationException()
    suspend fun commandFailure(operationId: String): RoundtableCommandFailure? = null
    fun proposalIsSettled(id: String): Boolean = false
    /** The native override retains one operation, request, timestamp and result. */
    suspend fun openProposal(id: String, endpoint: String, now: ULong, budgetMillis: ULong = 10_000u): V3ProposalOpening =
        compatibilityProposalOpening(this, id, endpoint, now, budgetMillis)
    suspend fun preparationReview(operationId: String): V3RoundtableReview? = throw UnsupportedOperationException()
    val supportsProjectionBundle: Boolean get() = false
    fun tryProject(selectedTxid: String?, now: ULong): RoundtableSessionProjection? = throw UnsupportedOperationException()
    /** Busy native owners defer; invoked bookkeeping drains before cancellation completes. */
    suspend fun projectSnapshot(selectedTxid: String?, now: ULong): V3ScreenProjection? {
        val snapshot = snapshot()
        if (snapshot.storagePending) return V3ScreenProjection(null, null, snapshot)
        return tryProject(selectedTxid, now)?.let { V3ScreenProjection(it, runCatching { invitationDiagnostics() }.getOrNull()) }
    }
    /** Immutable per-call context; this borrowed view does not own the session lease. */
    fun withOperation(context: RoundtableOperationContext): V3RoundtableSession = this
    /** Adoption is a host lifecycle decision; opening and reading a session stays dormant. */
    fun activateExecution(generation: Long) = Unit
    /** Ephemeral authority while the host UI is visible; never renews saved delivery work. */
    fun activateVisibleExecution(generation: Long) = Unit
    /** Independent of background execution and the native member mutex. */
    fun revokeVisibleExecution() = Unit
    /** Must remain short and independent of the native session/member mutex. */
    fun revokeExecution() = Unit

    fun walletFreshness(): RoundtableSessionWalletFreshness? = null
    fun snapshot(): RoundtableSessionSnapshot
    /**
     * The table's state for a command's own checks. A screen's read refuses at once while a relay
     * turn holds the table; a person's command waits for that turn instead (P34), within a bound,
     * and only then reports the table busy.
     */
    suspend fun commandSnapshot(budgetMillis: ULong = 10_000u): RoundtableSessionSnapshot =
        awaitingTableTurnSuspending(boundMillis = budgetMillis.coerceAtMost(10_000u).toLong()) { snapshot() }
    /** Local-only expiry/projection; must never connect to a relay. */
    suspend fun refreshExecution(now: ULong, budgetMillis: ULong = 10_000u): RoundtableSessionSnapshot
    suspend fun retryFormation(now: ULong): RoundtableSessionSnapshot
    suspend fun approveFormation(candidateId: String, now: ULong): RoundtableSessionSnapshot = error("Approval unavailable")
    suspend fun rejectFormation(now: ULong): RoundtableSessionSnapshot = error("Refusal unavailable")
    /** Explicit local visibility/retry activation, never a relay-driven renewal. */
    suspend fun resumeDelivery(now: ULong): RoundtableSessionSnapshot
    /** Consume existing local delivery work within the current owner's time budget. */
    suspend fun deliverOwed(budgetMs: ULong, endpoint: String?, now: ULong): RoundtableSessionSnapshot
    /** Implementations must retain the original allocation through native admission. */
    suspend fun deliverClosing(budget: RoundtableClosingDeliveryBudget, endpoint: String?, now: ULong): RoundtableSessionSnapshot =
        throw UnsupportedOperationException("Original closing-delivery bounds are required")
    suspend fun driveRelay(now: ULong): RoundtableSessionSnapshot
    /** Resume existing signing only; native rechecks every hint under its original owner. */
    suspend fun continueSigning(now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    suspend fun continuePublicInbox(now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    suspend fun checkSavedSignatures(id: String, now: ULong): RoundtableSessionTallyRepairStatus = throw UnsupportedOperationException()
    suspend fun republishMotion(id: String, now: ULong): RoundtableSessionSnapshot
    suspend fun refreshChain(endpoint: String, now: ULong): RoundtableSessionSnapshot
    suspend fun refreshReviewChain(endpoint: String, now: ULong): RoundtableSessionSnapshot = refreshChain(endpoint, now)
    /** Passive balance discovery; never signs, broadcasts, or drives relay work. */
    suspend fun pollWallet(endpoint: String): RoundtableSessionSnapshot = refreshWallet(endpoint)
    suspend fun refreshWallet(endpoint: String): RoundtableSessionSnapshot
    suspend fun syncWallet(endpoint: String): RoundtableSessionSnapshot
    suspend fun scanRecoveryWallet(endpoint: String, stopGap: UInt): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    suspend fun writeInvitation(slot: UByte, descriptor: Int)
    suspend fun exportRecovery(fileDescriptor: Int, now: ULong) {
        error("Recovery export is unavailable")
    }
    suspend fun exportWatchOnly(fileDescriptor: Int, now: ULong) {
        error("Watch-only export is unavailable")
    }
    suspend fun matchRecovery(fileDescriptor: Int, now: ULong): String = error("Recovery matching unavailable")
    suspend fun verifyRecovery(fileDescriptor: Int, now: ULong): RoundtableSessionSnapshot
    suspend fun softwareCustodyWords(): List<String> {
        error("Software words are unavailable")
    }
    suspend fun publicDescriptors(): RoundtableSessionPublicDescriptors {
        error("Descriptors are unavailable")
    }
    fun preparePayment(recipient: String, amount: ULong, feeRate: ULong, endpoint: String, now: ULong): V3RoundtableReview
    fun prepareRecoveryReplacement(parent: String, recipient: String, amount: ULong, feeRate: ULong, endpoint: String, now: ULong): V3RoundtableReview = throw UnsupportedOperationException()

    fun reviewMotion(id: String, endpoint: String): V3RoundtableReview
    fun approveAndSign(review: V3RoundtableReview, endpoint: String, now: ULong): RoundtableSessionApprovalReceipt
    fun approveAndSign(review: V3RoundtableReview, endpoint: String, now: ULong, acknowledgement: String?): RoundtableSessionApprovalReceipt {
        check(acknowledgement == null)
        return approveAndSign(review, endpoint, now)
    }
    // Command queries may persist display bookkeeping. Production retains one
    // invocation; immediate display methods below remain a separate interface.
    suspend fun commandProposalPage(cursor: String?, limit: UInt, now: ULong): RoundtableSessionProposalPage? = proposalPage(cursor, limit, now)
    suspend fun commandProposalWindow(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, now: ULong): RoundtableSessionProposalWindow? = proposalWindow(anchor, direction, limit, now)
    suspend fun commandDismissedProposalWindow(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, now: ULong): RoundtableSessionProposalWindow? = dismissedProposalWindow(anchor, direction, limit, now)
    suspend fun commandProposalDetail(id: String, now: ULong): RoundtableSessionProposalDetail? = proposalDetail(id, now)
    suspend fun commandProposalOverlaps(id: String, cursor: String?, limit: UInt, now: ULong): RoundtableSessionProposalPage = proposalOverlaps(id, cursor, limit, now)
    fun proposalOverview(now: ULong): RoundtableSessionProposalOverview? = null
    fun proposalPage(cursor: String?, limit: UInt, now: ULong): RoundtableSessionProposalPage? = null
    fun proposalWindow(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, now: ULong): RoundtableSessionProposalWindow? = null
    fun dismissedProposalWindow(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, now: ULong): RoundtableSessionProposalWindow? = null
    suspend fun hideProposal(id: String, now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    suspend fun restoreProposal(id: String, now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    fun proposalDetail(id: String, now: ULong): RoundtableSessionProposalDetail? = null
    fun proposalOverlaps(id: String, cursor: String?, limit: UInt, now: ULong): RoundtableSessionProposalPage = throw UnsupportedOperationException()
    fun declineMotion(review: V3RoundtableReview, operationId: String, now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    fun resumeMotion(review: V3RoundtableReview, acknowledgement: String?, operationId: String, endpoint: String, now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    suspend fun discardPreparation(id: String, incarnation: ULong, now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    suspend fun stopPaymentWork(id: String, now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    suspend fun acknowledgeProposalClosures(highWater: ULong, now: ULong): RoundtableSessionSnapshot = throw UnsupportedOperationException()
    /** Immediate display read; busy state is not command authority. */
    fun invitationDiagnostics(): V3InvitationDiagnostics? = null
    suspend fun commandInvitationDiagnostics(budgetMillis: ULong = 10_000u): V3InvitationDiagnostics? =
        awaitingTableTurnSuspending(boundMillis = budgetMillis.coerceAtMost(10_000u).toLong()) { invitationDiagnostics() }
}

/**
 * There is deliberately no `join`. Under V3 nothing joins from a bare invitation artifact:
 * admission spools the attachment, opens an immutable review, and the person's explicit accept
 * goes through [V3InvitationDecisions.completeAcceptance], which installs the session from the
 * decision store. The artifact descriptor therefore never has to stay open across a custody lend.
 */
internal interface V3RoundtableSessionFactory {
    suspend fun developerLogPage(query: RoundtableDeveloperLogQuery): RoundtableDeveloperLogPage = throw UnsupportedOperationException()
    suspend fun developerLogCapture(level: RoundtableDeveloperLogLevel, table: String?, categories: List<RoundtableDeveloperLogCategory>): RoundtableDeveloperLogCapture = throw UnsupportedOperationException()
    suspend fun developerLogExport(query: RoundtableDeveloperLogQuery): RoundtableDeveloperLogExport = throw UnsupportedOperationException()
    fun newOperation(trigger: String, parent: String? = null, root: String? = null) = RoundtableOperationContext(Uuid.random().toString(), parent, trigger, root)
    fun hostEvent(event: String, message: String, table: String? = null, context: RoundtableOperationContext? = null) = Unit
    suspend fun flushDeveloperLog(): Boolean = true
    suspend fun open(now: ULong, budgetMillis: ULong = 10_000u): V3RoundtableSession?
    suspend fun create(now: ULong, walletRelayUrls: List<String>, draft: RoundtableTableDraft): V3RoundtableSession

    suspend fun restore(now: ULong, archiveFile: HostFile): V3RoundtableSession = error("Restore unavailable")
    suspend fun restoreExcluding(now: ULong, archiveFile: HostFile, retainedWallets: Set<String>): V3RoundtableSession =
        restore(now, archiveFile)
    /** Spooling completes before the existing session's lease is released. */
    fun spoolInvitation(descriptor: Int): AutoCloseableInvitation
    suspend fun openInvitation(descriptor: Int): V3InvitationReview = throw UnsupportedOperationException()
    suspend fun decisions(create: Boolean): V3InvitationDecisions? = null
    suspend fun stageNewAttempt(retirementId: String) { throw UnsupportedOperationException() }
    suspend fun hasFreshSetup(): Boolean = false
    fun offerSoftwareCustody(blob: ByteArray) = Unit
    fun clearSoftwareCustody() = Unit
}

internal interface AutoCloseableInvitation : AutoCloseable

/** Immutable installation/open destination; choosing another screen never changes this authority. */
internal data class V3RoundtableSessionTarget(
    val runtimeHome: HostFile,
    val custody: RoundtableRuntimeCustody,
    val registryHome: HostFile = checkNotNull(runtimeHome.parentFile),
) {
    val nativeHome: HostFile get() = HostFile(runtimeHome, "v3")
}

/** Compatibility observation for non-native facades. The real native session
 * overrides this with one retained job; each wait spends the original budget.
 */
internal suspend fun <T> awaitingTableTurnSuspending(
    boundMillis: Long = 10_000,
    pause: suspend (Long) -> Unit = { kotlinx.coroutines.delay(it) },
    clock: () -> Long = ::hostMonotonicNanos,
    read: () -> T,
): T {
    require(boundMillis in 0..10_000)
    val started = clock()
    fun remaining(): Long {
        val elapsed = clock() - started
        if (elapsed < 0 || elapsed >= boundMillis * 1_000_000L)
            throw roundtableExecutionFailure(RoundtableExecutionStatus.DEADLINE, "Table read deadline expired")
        return boundMillis * 1_000_000L - elapsed
    }
    while (true) {
        kotlinx.coroutines.currentCoroutineContext().ensureActive()
        remaining()
        try { return read().also { remaining(); kotlinx.coroutines.currentCoroutineContext().ensureActive() } }
        catch (busy: Exception) {
            // Only the engine's own "busy" is waited out; any other failure is returned as is.
            if ((roundtableNativeFailure(busy) as? RoundtableOperationFailure.Execution)?.status != RoundtableExecutionStatus.DEFERRED) throw busy
        }
        pause(minOf(20L, (remaining() + 999_999L) / 1_000_000L))
    }
}

/** Test/compatibility facades share one observation budget. The production native
 * override runs the combined bookkeeping body only once in its retained worker.
 */
private suspend fun compatibilityProposalOpening(session: V3RoundtableSession, id: String, endpoint: String, now: ULong, budgetMillis: ULong): V3ProposalOpening {
    val started = hostMonotonicNanos()
    val bound = budgetMillis.coerceAtMost(10_000u).toLong()
    fun remaining(): Long {
        val spent = hostMonotonicNanos() - started
        if (spent < 0 || spent >= bound * 1_000_000L) throw roundtableExecutionFailure(RoundtableExecutionStatus.DEADLINE, "Proposal opening deadline expired")
        return ((bound * 1_000_000L - spent) / 1_000_000L).coerceAtLeast(1)
    }
    suspend fun <T> read(block: () -> T): T = awaitingTableTurnSuspending(remaining(), read = block)
    var owned: V3RoundtableReview? = null
    try {
        if (read { session.proposalIsSettled(id) }) return V3ProposalOpening(id, true, null, null)
        val detail = read { session.proposalDetail(id, now) }
        val motion = detail?.motion ?: read { session.snapshot() }.motions.singleOrNull { it.txid == id }
            ?: error("This proposal is no longer available")
        var needsWalletRefresh = false
        if (detail?.visible != false && motion.details == RoundtableSessionPaymentDetails.AVAILABLE) {
            try { read { session.reviewMotion(id, endpoint).also { owned = it } } }
            catch (failure: Exception) {
                if (roundtableNativeInvalidInputDetails(failure) != "review.unknown_input") throw failure
                needsWalletRefresh = true
            }
        }
        kotlinx.coroutines.currentCoroutineContext().ensureActive()
        remaining()
        return V3ProposalOpening(id, false, detail, owned, needsWalletRefresh).also { owned = null }
    } finally { owned?.close() }
}
