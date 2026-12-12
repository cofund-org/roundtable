/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/**
 * One page's tables on two Bitcoin networks: a workspace for each, unchanged, behind one
 * [MultiTableRoundtableRepository]. Script, MuSig2 and FROST tables live on the primary
 * network (Mutinynet), Post-quantum tables on the secondary one (Shrincsnet).
 *
 * Each workspace keeps its own storage, lease, vault, invitation decisions and Electrum: a
 * table never leaves its network, and one network's trouble does not reach the other's tables.
 * This class only routes and merges:
 *
 * - the table list is both lists, each summary tagged with its network;
 * - the selected table, and the screen shown, belong to the [active] workspace: the one that
 *   owns the selected table, or the one a create, join or restore was routed to;
 * - a new table goes where its wallet type lives; an invitation and a recovery file go where
 *   their network is (each workspace refuses another network's, by name);
 * - lifecycle reaches every open workspace, and the secondary one opens lazily: at start when
 *   it already holds tables, otherwise on its first table.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal class RoundtableNetworkWorkspaces(
    private val primaryNetwork: RoundtableBitcoinNetwork,
    primary: MultiTableRoundtableRepository,
    private val secondaryNetwork: RoundtableBitcoinNetwork,
    /** The secondary workspace if it already holds tables; otherwise it opens on first use. */
    secondary: MultiTableRoundtableRepository?,
    private val openSecondary: () -> MultiTableRoundtableRepository,
    private val scope: CoroutineScope,
    override val memberLimit: Int = ROUNDTABLE_LOADED_TABLE_LIMIT,
) : MultiTableRoundtableRepository {

    /** One network's workspace. */
    class Member(val network: RoundtableBitcoinNetwork, val repository: MultiTableRoundtableRepository)

    private val first = Member(primaryNetwork, primary)
    private val members = MutableStateFlow(listOfNotNull(first, secondary?.let { Member(secondaryNetwork, it) }))
    private val active = MutableStateFlow(
        members.value.firstOrNull { it.repository.tables.value.isNotEmpty() && it.repository.selectedTableId.value != null }
            ?: first,
    )

    // What each lifecycle signal last said, for a workspace opened later.
    private var foreground = false
    private var uiVisible: Boolean? = null
    private var overviewVisible: Boolean? = null
    /** Every workspace open at start has opened its saved tables. Until then a workspace
     * restoring its own selection does not take the screen from one that has a table selected. */
    private var settled = false

    /** The seed offered for the next create, join or restore, until it is known where that goes. */
    private var pendingCustody: ByteArray? = null
    /** The workspace that admitted the invitation now under review. */
    private var reviewing: Member? = null

    private val watched = mutableSetOf<RoundtableBitcoinNetwork>()

    init {
        // A workspace that changes its own selection (a table it just installed, an invitation
        // that matched a seat it holds) brings its screen forward.
        scope.launch {
            members.collect { list ->
                for (member in list) watchSelection(member)
            }
        }
    }

    private fun watchSelection(member: Member) {
        if (!watched.add(member.network)) return
        scope.launch {
            member.repository.selectedTableId.drop(1).distinctUntilChanged().collect { id ->
                if (id != null && active.value !== member &&
                    (settled || active.value.repository.selectedTableId.value == null)) show(member)
            }
        }
    }

    /**
     * The open workspace for [network]. The secondary one is opened here on first use, brought
     * to the others' lifecycle, and has opened its (empty) saved tables before it is returned:
     * a workspace admits nothing before that.
     */
    private suspend fun memberFor(network: RoundtableBitcoinNetwork): Member {
        members.value.firstOrNull { it.network == network }?.let { return it }
        check(network == secondaryNetwork) { "No workspace holds ${network.wireName} tables" }
        val opened = Member(secondaryNetwork, openSecondary())
        opened.repository.onUiVisibilityChanged(uiVisible ?: false)
        overviewVisible?.let { opened.repository.setWalletOverviewVisible(it) }
        members.value = members.value + opened
        opened.repository.resume()
        if (foreground) opened.repository.onForeground()
        return opened
    }

    /** The network a new table of [type] lives on. */
    fun networkFor(type: RoundtableWalletType): RoundtableBitcoinNetwork =
        if (type == RoundtableWalletType.POST_QUANTUM) secondaryNetwork else primaryNetwork

    /** The network of a table this page holds, if any. */
    fun networkOf(tableId: String): RoundtableBitcoinNetwork? = ownerOf(tableId)?.network

    private fun ownerOf(tableId: String): Member? =
        members.value.firstOrNull { member -> member.repository.tables.value.any { it.id == tableId } }

    private val activeRepository: MultiTableRoundtableRepository get() = active.value.repository
    private val openRepositories: List<MultiTableRoundtableRepository> get() = members.value.map { it.repository }

    /** Hands the pending seed, as a copy, to the workspace an admission goes to. */
    private fun offerPendingCustodyTo(member: Member) {
        pendingCustody?.let { member.repository.offerSoftwareCustody(it.copyOf()) }
    }

    private fun clearPendingCustody() {
        pendingCustody?.fill(0)
        pendingCustody = null
    }

    /** No create, join or restore past the page's limit, whichever network it goes to. */
    private fun checkCapacity() {
        val occupied = members.value.sumOf { member -> member.repository.tables.value.count { it.occupied } }
        if (occupied >= memberLimit) throw RoundtableTableCapacityException(memberLimit)
    }

    // ---- Merged state ----

    override val tables: StateFlow<List<RoundtableTableSummary>> = members
        .flatMapLatest { list ->
            if (list.isEmpty()) flowOf(emptyList())
            else combine(list.map { member ->
                member.repository.tables.map { rows -> rows.map { it.copy(network = member.network.wireName) } }
            }) { lists -> lists.toList().flatten() }
        }
        .stateIn(scope, SharingStarted.Eagerly, primary.tables.value.map { it.copy(network = primaryNetwork.wireName) })

    /** The active workspace's selection, set at once by [selectTable] as a single workspace's is. */
    private val selected = MutableStateFlow(active.value.repository.selectedTableId.value)
    override val selectedTableId: StateFlow<String?> = selected

    init {
        scope.launch { active.flatMapLatest { it.repository.selectedTableId }.collect { selected.value = it } }
    }

    /**
     * The mirror follows a workspace's selection only after a dispatch, but the view model reads
     * it as soon as a command returns, as it does a single workspace's. Commands that change
     * which table is selected set it themselves.
     */
    private fun followSelection() { selected.value = active.value.repository.selectedTableId.value }

    /** Brings [member]'s screen forward, with its selection. */
    private fun show(member: Member) {
        active.value = member
        followSelection()
    }

    override val readyTableIds: StateFlow<Set<String>> = members
        .flatMapLatest { list -> combine(list.map { it.repository.readyTableIds }) { sets -> sets.toList().flatten().toSet() } }
        .stateIn(scope, SharingStarted.Eagerly, primary.readyTableIds.value)

    override val snapshots: StateFlow<RoundtableSnapshot> = active
        .flatMapLatest { it.repository.snapshots }
        .stateIn(scope, SharingStarted.Eagerly, active.value.repository.snapshots.value)

    /** The one aggregate the lifecycle owner reads: any workspace's work that needs execution. */
    override val executionSnapshots: StateFlow<RoundtableSnapshot> = combine(members, active) { list, current -> list to current }
        .flatMapLatest { (list, current) ->
            combine(list.map { it.repository.executionSnapshots }) { snapshots ->
                snapshots.firstOrNull { it.requiresActiveCeremonyService() } ?: current.repository.executionSnapshots.value
            }
        }
        .stateIn(scope, SharingStarted.Eagerly, primary.executionSnapshots.value)

    override val runtimeState: StateFlow<RoundtableRuntimeState> = members
        .flatMapLatest { list ->
            combine(list.map { it.repository.runtimeState }) { states ->
                when {
                    RoundtableRuntimeState.RUNNING in states -> RoundtableRuntimeState.RUNNING
                    RoundtableRuntimeState.PAUSED in states -> RoundtableRuntimeState.PAUSED
                    else -> RoundtableRuntimeState.STOPPED
                }
            }
        }
        .stateIn(scope, SharingStarted.Eagerly, primary.runtimeState.value)

    override val runtimePauseReason: StateFlow<RoundtableRuntimePauseReason?> = active
        .flatMapLatest { it.repository.runtimePauseReason }
        .stateIn(scope, SharingStarted.Eagerly, primary.runtimePauseReason.value)

    private val telemetry = kotlinx.coroutines.flow.MutableSharedFlow<RoundtableSchedulerTelemetry>(extraBufferCapacity = 64)
    override val schedulerTelemetry: kotlinx.coroutines.flow.SharedFlow<RoundtableSchedulerTelemetry> = telemetry
    init {
        scope.launch {
            members.flatMapLatest { list -> merge(*list.map { it.repository.schedulerTelemetry }.toTypedArray()) }
                .collect { telemetry.tryEmit(it) }
        }
    }

    override val motionApiAvailable: Boolean get() = first.repository.motionApiAvailable
    override val invitationReviewAvailable: Boolean get() = first.repository.invitationReviewAvailable
    override val lastOpenedTableId: String?
        get() = activeRepository.lastOpenedTableId ?: openRepositories.firstNotNullOfOrNull { it.lastOpenedTableId }
    override val openInvitationContext: String?
        get() = openRepositories.firstNotNullOfOrNull { it.openInvitationContext }
    override val invitationContexts: Flow<String?> = members.flatMapLatest { list ->
        combine(list.map { it.repository.invitationContexts }) { contexts -> contexts.firstNotNullOfOrNull { it } }
    }.distinctUntilChanged()

    // ---- Tables and selection ----

    override fun tableRepository(tableId: String): RoundtableRepository =
        (ownerOf(tableId) ?: active.value).repository.tableRepository(tableId)

    override fun tableRepositoryOrNull(tableId: String): RoundtableRepository? =
        ownerOf(tableId)?.repository?.tableRepositoryOrNull(tableId)

    override fun selectTable(tableId: String) {
        val owner = ownerOf(tableId) ?: return activeRepository.selectTable(tableId).also { followSelection() }
        active.value = owner
        owner.repository.selectTable(tableId)
        followSelection()
    }

    override fun setDisplayedTable(tableId: String?) {
        val owner = tableId?.let(::ownerOf)
        for (member in members.value) member.repository.setDisplayedTable(if (member === owner) tableId else null)
    }

    override fun requestWalletOverviewRefresh() = openRepositories.forEach { it.requestWalletOverviewRefresh() }

    override fun setWalletOverviewVisible(visible: Boolean) {
        overviewVisible = visible
        openRepositories.forEach { it.setWalletOverviewVisible(visible) }
    }

    override suspend fun unloadTable(tableId: String, revision: Long) =
        try { (ownerOf(tableId) ?: active.value).repository.unloadTable(tableId, revision) } finally { followSelection() }

    override suspend fun identifyRecoveryFile(file: File): RoundtableSavedTableFile? {
        for (member in members.value) member.repository.identifyRecoveryFile(file)?.let { return it }
        return null
    }

    override suspend fun loadSavedTable(file: File, expected: RoundtableSavedTableFile) {
        val owner = ownerOf(expected.tableId) ?: active.value
        show(owner)
        try { owner.repository.loadSavedTable(file, expected) } finally { followSelection() }
    }

    // ---- Lifecycle: every open workspace ----

    override suspend fun resume() {
        try {
            for (repository in openRepositories) repository.resume()
        } finally {
            settled = true
            // A workspace with no selection yields the screen to one that has a table.
            if (active.value.repository.selectedTableId.value == null) {
                members.value.firstOrNull { it.repository.selectedTableId.value != null }?.let(::show)
            }
        }
    }

    override fun onForeground() {
        foreground = true
        openRepositories.forEach { it.onForeground() }
    }

    override fun onBackground() {
        foreground = false
        openRepositories.forEach { it.onBackground() }
    }

    override fun onNetworkChanged() = openRepositories.forEach { it.onNetworkChanged() }

    override fun onUiVisibilityChanged(visible: Boolean) {
        uiVisible = visible
        openRepositories.forEach { it.onUiVisibilityChanged(visible) }
    }

    override fun holdUserCommand(): AutoCloseable = activeRepository.holdUserCommand()

    override suspend fun developerLogLifecycle(event: String) {
        for (repository in openRepositories) repository.developerLogLifecycle(event)
    }

    // ---- Admission: create, join, restore ----

    override fun offerSoftwareCustody(blob: ByteArray) {
        pendingCustody?.fill(0)
        pendingCustody = blob.copyOf()
    }

    override fun clearSoftwareCustody() {
        clearPendingCustody()
        openRepositories.forEach { it.clearSoftwareCustody() }
    }

    override suspend fun createTable(draft: RoundtableTableDraft) {
        checkCapacity()
        val target = memberFor(networkFor(draft.walletType))
        show(target)
        offerPendingCustodyTo(target)
        try { target.repository.createTable(draft) } finally { clearPendingCustody(); followSelection() }
    }

    override suspend fun restoreTable(archiveFile: File) {
        checkCapacity()
        val order = listOf(primaryNetwork, secondaryNetwork)
        try {
            for ((index, network) in order.withIndex()) {
                val target = memberFor(network)
                val previous = active.value
                show(target)
                offerPendingCustodyTo(target)
                try {
                    return target.repository.restoreTable(archiveFile)
                } catch (refused: RoundtableRecoveryFileRefused) {
                    show(previous)
                    target.repository.clearSoftwareCustody()
                    if (refused.reason != RecoveryFileRefusal.WRONG_NETWORK || index == order.lastIndex) throw refused
                }
            }
        } finally {
            clearPendingCustody()
            followSelection()
        }
    }

    override suspend fun admitInvitationFromFileDescriptor(fileDescriptor: Int): InvitationAdmission {
        // The invitation names its network; a workspace refuses another's by name, and the
        // engine's copy of the file stays readable for the next one.
        val tried = mutableSetOf<RoundtableBitcoinNetwork>()
        var result: InvitationAdmission = InvitationAdmission.Invalid(INVITATION_WRONG_NETWORK_NOTICE)
        for (network in listOf(active.value.network, primaryNetwork, secondaryNetwork)) {
            if (!tried.add(network)) continue
            val target = memberFor(network)
            result = target.repository.admitInvitationFromFileDescriptor(fileDescriptor)
            if (result is InvitationAdmission.Invalid && result.message == INVITATION_WRONG_NETWORK_NOTICE) continue
            reviewing = target
            show(target)
            return result
        }
        return result
    }

    /** The workspace holding the invitation under review. */
    private fun reviewer(): Member =
        reviewing?.takeIf { it.repository.openInvitationContext != null }
            ?: members.value.firstOrNull { it.repository.openInvitationContext != null }
            ?: active.value

    override suspend fun acceptInvitation(reviewId: String) = acceptInvitation(reviewId, null)

    override suspend fun acceptInvitation(reviewId: String, name: String?) {
        // Capped by its own workspace: accepting may only reopen a seat this page already holds.
        val target = reviewer()
        show(target)
        offerPendingCustodyTo(target)
        try { target.repository.acceptInvitation(reviewId, name) } finally { clearPendingCustody(); followSelection() }
    }

    override suspend fun rejectInvitation(reviewId: String) = reviewer().repository.rejectInvitation(reviewId)
    override suspend fun closeInvitation(reviewId: String) = reviewer().repository.closeInvitation(reviewId)

    override suspend fun configureWalletRelays(relayUrls: List<String>) {
        for (repository in openRepositories) repository.configureWalletRelays(relayUrls)
    }

    // Cancellation screens are shown by the workspace whose formation was cancelled.
    override suspend fun dismissCancellation(contextFingerprint: String) = activeRepository.dismissCancellation(contextFingerprint)
    override suspend fun startNewTable(contextFingerprint: String) = activeRepository.startNewTable(contextFingerprint)
    override suspend fun viewCancellation(contextFingerprint: String) = activeRepository.viewCancellation(contextFingerprint)
    override suspend fun retryCancellation(contextFingerprint: String) = activeRepository.retryCancellation(contextFingerprint)

    // ---- Developer log: the selected table's workspace ----

    override suspend fun developerLogPage(query: RoundtableDeveloperLogQuery) = activeRepository.developerLogPage(query)
    override suspend fun developerLogCapture(level: RoundtableDeveloperLogLevel, table: String?, categories: List<RoundtableDeveloperLogCategory>) =
        ((table?.let(::ownerOf)) ?: active.value).repository.developerLogCapture(level, table, categories)
    override suspend fun developerLogExport(query: RoundtableDeveloperLogQuery) = activeRepository.developerLogExport(query)
    override suspend fun developerLogRawEvent(eventId: String): String? {
        for (repository in openRepositories) repository.developerLogRawEvent(eventId)?.let { return it }
        return null
    }
    override suspend fun developerLogFaucet(tableId: String, amountSats: Long, outcome: MutinynetAirdropOutcome) =
        (ownerOf(tableId) ?: first).repository.developerLogFaucet(tableId, amountSats, outcome)

    // ---- The selected table: its own workspace ----

    override suspend fun retryFormation() = activeRepository.retryFormation()
    override suspend fun approveFormation(candidateId: String) = activeRepository.approveFormation(candidateId)
    override suspend fun rejectFormation() = activeRepository.rejectFormation()
    override suspend fun driveNow() = activeRepository.driveNow()
    override suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int) =
        activeRepository.writeInvitationToFileDescriptor(seatNumber, fileDescriptor)
    override suspend fun exportRecoveryToFileDescriptor(fileDescriptor: Int) = activeRepository.exportRecoveryToFileDescriptor(fileDescriptor)
    override suspend fun exportWatchOnlyToFileDescriptor(fileDescriptor: Int) = activeRepository.exportWatchOnlyToFileDescriptor(fileDescriptor)
    override suspend fun softwareCustodyWords() = activeRepository.softwareCustodyWords()
    override suspend fun publicDescriptors() = activeRepository.publicDescriptors()
    override suspend fun recoveryKitRecord() = activeRepository.recoveryKitRecord()
    override suspend fun markRecoveryKit(record: RecoveryKitRecord) = activeRepository.markRecoveryKit(record)
    override fun markShareSheetOpened(seatNumber: Int) = activeRepository.markShareSheetOpened(seatNumber)
    override fun invitationShareContext() = activeRepository.invitationShareContext()
    override suspend fun validateInvitationShareContext(contextToken: String?, seatNumber: Int) =
        activeRepository.validateInvitationShareContext(contextToken, seatNumber)
    override fun selectTab(tab: WalletTab) = activeRepository.selectTab(tab)
    override suspend fun refreshWallet() = activeRepository.refreshWallet()
    override suspend fun retryWalletUpdates() = activeRepository.retryWalletUpdates()
    override suspend fun preparePayment(recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) =
        activeRepository.preparePayment(recipient, amountSats, feeRateSatPerVbyte)
    override suspend fun prepareRecoveryReplacement(parent: String, recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) =
        activeRepository.prepareRecoveryReplacement(parent, recipient, amountSats, feeRateSatPerVbyte)
    override suspend fun scanRecoveryWallet(stopGap: Int) = activeRepository.scanRecoveryWallet(stopGap)
    override suspend fun verifyRecoveryFromFileDescriptor(fileDescriptor: Int) = activeRepository.verifyRecoveryFromFileDescriptor(fileDescriptor)
    override fun selectPreparedPayment(motionId: String) = activeRepository.selectPreparedPayment(motionId)
    override suspend fun openMotion(motionId: String) = activeRepository.openMotion(motionId)
    override fun closeMotion() = activeRepository.closeMotion()
    override suspend fun approveAndSignMotion(motionId: String) = activeRepository.approveAndSignMotion(motionId)
    override suspend fun approveAndSignMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String?) =
        activeRepository.approveAndSignMotion(motionId, acknowledgement, authorityFingerprint)
    override suspend fun proposalDetail(motionId: String) = activeRepository.proposalDetail(motionId)
    override suspend fun proposalPage(cursor: String?) = activeRepository.proposalPage(cursor)
    override suspend fun proposalWindow(anchor: String?, direction: RoundtablePageDirection) = activeRepository.proposalWindow(anchor, direction)
    override suspend fun dismissedProposalWindow(anchor: String?, direction: RoundtablePageDirection) =
        activeRepository.dismissedProposalWindow(anchor, direction)
    override suspend fun hideProposal(motionId: String) = activeRepository.hideProposal(motionId)
    override suspend fun restoreProposal(motionId: String) = activeRepository.restoreProposal(motionId)
    override suspend fun proposalOverlaps(motionId: String, cursor: String?) = activeRepository.proposalOverlaps(motionId, cursor)
    override suspend fun declineMotion(motionId: String, authorityFingerprint: String, operationId: String) =
        activeRepository.declineMotion(motionId, authorityFingerprint, operationId)
    override suspend fun resumeMotion(motionId: String, acknowledgement: String?, authorityFingerprint: String, operationId: String) =
        activeRepository.resumeMotion(motionId, acknowledgement, authorityFingerprint, operationId)
    override suspend fun discardPreparation(motionId: String, incarnation: Long) = activeRepository.discardPreparation(motionId, incarnation)
    override suspend fun stopPaymentWork(motionId: String) = activeRepository.stopPaymentWork(motionId)
    override suspend fun acknowledgeProposalClosures(highWater: Long) = activeRepository.acknowledgeProposalClosures(highWater)
    override suspend fun checkSavedSignatures(motionId: String) = activeRepository.checkSavedSignatures(motionId)
    override suspend fun driveMotions() = activeRepository.driveMotions()
    override suspend fun captureRelayFeedDiagnostics() = activeRepository.captureRelayFeedDiagnostics()
    override suspend fun captureMotionRelayFeedDiagnostics(motionId: String) = activeRepository.captureMotionRelayFeedDiagnostics(motionId)
}
