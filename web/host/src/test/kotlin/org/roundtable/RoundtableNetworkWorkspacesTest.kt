/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import kotlin.js.Promise
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.promise

/** One network's workspace as the composite sees it: it records what reaches it. */
private class FakeWorkspace(val name: String) : MultiTableRoundtableRepository {
    val calls = mutableListOf<String>()
    val custodyOffers = mutableListOf<ByteArray>()
    var admission: InvitationAdmission = InvitationAdmission.Valid
    var restoreRefusal: RecoveryFileRefusal? = null
    var invitationOpen: String? = null

    override val tables = MutableStateFlow<List<RoundtableTableSummary>>(emptyList())
    override val selectedTableId = MutableStateFlow<String?>(null)
    override val readyTableIds = MutableStateFlow<Set<String>>(emptySet())
    override val snapshots = MutableStateFlow<RoundtableSnapshot>(welcome(name))
    override val executionSnapshots = MutableStateFlow<RoundtableSnapshot>(welcome(name))
    override val runtimeState = MutableStateFlow(RoundtableRuntimeState.STOPPED)
    override val runtimePauseReason: StateFlow<RoundtableRuntimePauseReason?> = MutableStateFlow(null)
    override val schedulerTelemetry = MutableSharedFlow<RoundtableSchedulerTelemetry>()
    override val motionApiAvailable = true
    override val openInvitationContext: String? get() = invitationOpen

    /** Adds a table, as installing one does, and selects it. */
    var acceptInstalls = false

    fun install(id: String) {
        tables.value = tables.value + RoundtableTableSummary(id, welcome(name))
        selectedTableId.value = id
        snapshots.value = welcome("$name:$id")
    }

    override fun tableRepository(tableId: String): RoundtableRepository = this.also { calls += "table $tableId" }
    override fun selectTable(tableId: String) { calls += "select $tableId"; selectedTableId.value = tableId }
    override fun setDisplayedTable(tableId: String?) { calls += "display $tableId" }
    override suspend fun resume() { calls += "resume" }
    override suspend fun driveNow() = Unit
    override fun onForeground() { calls += "foreground" }
    override fun onBackground() { calls += "background" }
    override fun onUiVisibilityChanged(visible: Boolean) { calls += "visible $visible" }
    override fun offerSoftwareCustody(blob: ByteArray) { custodyOffers += blob }
    override fun clearSoftwareCustody() { calls += "clear custody" }
    override suspend fun createTable(draft: RoundtableTableDraft) { calls += "create ${draft.walletType}"; install("new-$name") }
    override suspend fun restoreTable(archiveFile: File) {
        calls += "restore"
        restoreRefusal?.let { throw RoundtableRecoveryFileRefused(it) }
        install("restored-$name")
    }
    override suspend fun admitInvitationFromFileDescriptor(fileDescriptor: Int): InvitationAdmission {
        calls += "admit $fileDescriptor"
        if (admission is InvitationAdmission.Valid) invitationOpen = "context-$name"
        return admission
    }
    override suspend fun acceptInvitation(reviewId: String, name: String?) {
        calls += "accept $reviewId"
        if (acceptInstalls) install("joined-${this.name}")
    }
    override suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int) = Unit
    override fun markShareSheetOpened(seatNumber: Int) = Unit
    override fun selectTab(tab: WalletTab) { calls += "tab" }
    override suspend fun refreshWallet() { calls += "refresh" }
    override suspend fun preparePayment(recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = "motion".also { calls += "prepare" }
    override fun selectPreparedPayment(motionId: String) = Unit
    override suspend fun openMotion(motionId: String) = Unit
    override fun closeMotion() = Unit
    override suspend fun approveAndSignMotion(motionId: String): RoundtableApprovalReceipt = throw UnsupportedOperationException()
    override suspend fun driveMotions() = Unit
    override suspend fun captureRelayFeedDiagnostics() = Unit
    override suspend fun captureMotionRelayFeedDiagnostics(motionId: String): NativeProtectedOperationNewEventWatermark =
        throw UnsupportedOperationException()
}

private fun welcome(notice: String) = RoundtableSnapshot.Welcome(notice, invitationImportAvailable = true)

private class Pages(secondaryAtStart: Boolean = false, scope: CoroutineScope = CoroutineScope(Dispatchers.Unconfined)) {
    val mutinynet = FakeWorkspace("mutinynet")
    val shrincsnet = FakeWorkspace("shrincsnet")
    var opened = 0
    val composite = RoundtableNetworkWorkspaces(
        primaryNetwork = RoundtableBitcoinNetwork.Mutinynet,
        primary = mutinynet,
        secondaryNetwork = RoundtableBitcoinNetwork.Shrincsnet,
        secondary = if (secondaryAtStart) shrincsnet else null,
        openSecondary = { opened++; shrincsnet },
        scope = scope,
    )
}

private fun async(block: suspend () -> Unit): Promise<JsAny?> =
    CoroutineScope(Dispatchers.Unconfined).promise { block(); null }

/** Lets the composite's merged flows take their turn. */
private suspend fun settle() = kotlinx.coroutines.delay(20)

class RoundtableNetworkWorkspacesTest {
    @Test
    fun a_post_quantum_table_is_created_on_shrincsnet_opened_on_first_use() = async {
        val pages = Pages()
        pages.composite.resume()
        pages.composite.onUiVisibilityChanged(true)
        pages.composite.onForeground()
        assertEquals(0, pages.opened)
        pages.composite.offerSoftwareCustody(ByteArray(4) { 7 })
        pages.composite.createTable(RoundtableTableDraft("pq", walletType = RoundtableWalletType.POST_QUANTUM))

        assertEquals(1, pages.opened)
        // Opened, brought to the page's lifecycle, then given the table and the seed.
        assertEquals(listOf("visible true", "resume", "foreground", "create POST_QUANTUM"), pages.shrincsnet.calls)
        assertEquals(listOf(7, 7, 7, 7), pages.shrincsnet.custodyOffers.single().map { it.toInt() })
        assertTrue(pages.mutinynet.custodyOffers.isEmpty())
        settle()
        // The new table is listed with its network and is on screen.
        assertEquals(listOf("new-shrincsnet" to "shrincsnet"), pages.composite.tables.value.map { it.id to it.network })
        assertEquals("new-shrincsnet", pages.composite.selectedTableId.value)
        assertEquals("shrincsnet:new-shrincsnet", pages.composite.snapshots.value.runtimeNotice)
        assertEquals(RoundtableBitcoinNetwork.Shrincsnet, pages.composite.networkOf("new-shrincsnet"))
    }

    @Test
    fun every_other_wallet_type_is_created_on_mutinynet() = async {
        val pages = Pages()
        pages.composite.resume()
        for (type in listOf(RoundtableWalletType.SCRIPT_MULTISIG, RoundtableWalletType.MUSIG2, RoundtableWalletType.FROST)) {
            pages.composite.createTable(RoundtableTableDraft("t", walletType = type))
        }
        assertEquals(0, pages.opened)
        assertEquals(listOf("resume", "create SCRIPT_MULTISIG", "create MUSIG2", "create FROST"), pages.mutinynet.calls)
    }

    @Test
    fun an_invitation_opens_on_the_network_it_names() = async {
        val pages = Pages()
        pages.composite.resume()
        pages.mutinynet.admission = InvitationAdmission.Invalid(INVITATION_WRONG_NETWORK_NOTICE)
        assertEquals(InvitationAdmission.Valid, pages.composite.admitInvitationFromFileDescriptor(9))
        assertEquals(listOf("resume", "admit 9"), pages.mutinynet.calls)
        assertTrue("admit 9" in pages.shrincsnet.calls)
        pages.composite.offerSoftwareCustody(ByteArray(2))
        pages.composite.acceptInvitation("review", "Riley")
        assertTrue("accept review" in pages.shrincsnet.calls)
        assertTrue(pages.mutinynet.calls.none { it.startsWith("accept") })
        assertEquals(1, pages.shrincsnet.custodyOffers.size)
    }

    @Test
    fun an_invitation_neither_network_takes_keeps_its_refusal() = async {
        val pages = Pages(secondaryAtStart = true)
        pages.mutinynet.admission = InvitationAdmission.Invalid(INVITATION_WRONG_NETWORK_NOTICE)
        pages.shrincsnet.admission = InvitationAdmission.Invalid("This invitation could not be opened")
        assertEquals(InvitationAdmission.Invalid("This invitation could not be opened"),
            pages.composite.admitInvitationFromFileDescriptor(3))
    }

    @Test
    fun a_recovery_file_is_restored_on_its_network_with_the_seed_offered_again() = async {
        val pages = Pages(secondaryAtStart = true)
        pages.mutinynet.restoreRefusal = RecoveryFileRefusal.WRONG_NETWORK
        pages.composite.offerSoftwareCustody(ByteArray(3) { 1 })
        pages.composite.restoreTable(File("/kit.roundtable"))
        settle()
        assertEquals(1, pages.mutinynet.custodyOffers.size)
        assertEquals(1, pages.shrincsnet.custodyOffers.size)
        assertEquals("restored-shrincsnet", pages.composite.selectedTableId.value)
    }

    @Test
    fun a_table_just_installed_is_selected_when_the_command_returns() = async {
        // As in the browser, the composite's own collectors run only after a dispatch. The view
        // model reads the selection as soon as create, restore or accept returns (to close the
        // restore screen, for one), as it does a single workspace's.
        val pages = Pages(secondaryAtStart = true, scope = CoroutineScope(Dispatchers.Default))
        pages.composite.resume()
        pages.composite.createTable(RoundtableTableDraft("pq", walletType = RoundtableWalletType.POST_QUANTUM))
        assertEquals("new-shrincsnet", pages.composite.selectedTableId.value)
        pages.composite.restoreTable(File("/kit.roundtable"))
        assertEquals("restored-mutinynet", pages.composite.selectedTableId.value)
        pages.shrincsnet.acceptInstalls = true
        pages.shrincsnet.admission = InvitationAdmission.Valid
        pages.mutinynet.admission = InvitationAdmission.Invalid(INVITATION_WRONG_NETWORK_NOTICE)
        pages.composite.admitInvitationFromFileDescriptor(3)
        pages.composite.acceptInvitation("review", "seat")
        assertEquals("joined-shrincsnet", pages.composite.selectedTableId.value)
        pages.composite.selectTable("restored-mutinynet")
        assertEquals("restored-mutinynet", pages.composite.selectedTableId.value)
        settle()
        assertEquals("restored-mutinynet", pages.composite.selectedTableId.value)
    }

    @Test
    fun another_refusal_is_not_tried_on_the_other_network() = async {
        val pages = Pages(secondaryAtStart = true)
        pages.mutinynet.restoreRefusal = RecoveryFileRefusal.EXISTING_SEAT
        assertFailsWith<RoundtableRecoveryFileRefused> { pages.composite.restoreTable(File("/kit.roundtable")) }
        assertTrue(pages.shrincsnet.calls.none { it == "restore" })
    }

    @Test
    fun the_table_limit_counts_both_networks() = async {
        val pages = Pages(secondaryAtStart = true)
        repeat(3) { pages.mutinynet.install("m$it") }
        repeat(2) { pages.shrincsnet.install("s$it") }
        settle()
        assertFailsWith<RoundtableTableCapacityException> {
            pages.composite.createTable(RoundtableTableDraft("one too many"))
        }
    }

    @Test
    fun selecting_a_table_routes_to_its_network_and_its_table_commands_follow() = async {
        val pages = Pages(secondaryAtStart = true)
        pages.mutinynet.install("m")
        pages.shrincsnet.install("s")
        pages.composite.selectTable("m")
        pages.composite.refreshWallet()
        assertTrue("refresh" in pages.mutinynet.calls)
        pages.composite.selectTable("s")
        pages.composite.setDisplayedTable("s")
        pages.composite.refreshWallet()
        assertTrue("refresh" in pages.shrincsnet.calls)
        assertTrue("display null" in pages.mutinynet.calls)
        assertTrue("display s" in pages.shrincsnet.calls)
        assertSame(pages.shrincsnet, pages.composite.tableRepository("s"))
        assertSame(pages.mutinynet, pages.composite.tableRepository("m"))
    }

    @Test
    fun work_that_needs_execution_on_either_network_reaches_the_lifecycle_owner() = async {
        val pages = Pages(secondaryAtStart = true)
        val busy = RoundtableSnapshot.Welcome("busy", invitationImportAvailable = true,
            pendingWork = RoundtablePendingWork(formation = true))
        pages.shrincsnet.executionSnapshots.value = busy
        settle()
        assertSame(busy, pages.composite.executionSnapshots.value)
        pages.shrincsnet.runtimeState.value = RoundtableRuntimeState.RUNNING
        settle()
        assertEquals(RoundtableRuntimeState.RUNNING, pages.composite.runtimeState.value)
    }

    @Test
    fun lifecycle_reaches_both_networks() = async {
        val pages = Pages(secondaryAtStart = true)
        pages.composite.onForeground()
        pages.composite.onBackground()
        for (workspace in listOf(pages.mutinynet, pages.shrincsnet)) {
            assertTrue("foreground" in workspace.calls && "background" in workspace.calls, workspace.name)
        }
    }
}
