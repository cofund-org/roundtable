/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import kotlin.js.Promise
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.promise

/** A workspace of one network: it admits only its own network's invitations and recovery files. */
private class NetworkWorkspace(val network: RoundtableBitcoinNetwork) : MultiTableRoundtableRepository {
    var nextInvitationNetwork = RoundtableBitcoinNetwork.Mutinynet
    var nextFileNetwork = RoundtableBitcoinNetwork.Mutinynet
    /** The seeds this workspace was offered, and the wallet type of each table it created. */
    val custodyOffers = mutableListOf<ByteArray>()
    val createdTypes = mutableMapOf<String, RoundtableWalletType>()
    var reviewing = false
    var serial = 0

    override val tables = MutableStateFlow<List<RoundtableTableSummary>>(emptyList())
    override val selectedTableId = MutableStateFlow<String?>(null)
    override val readyTableIds = MutableStateFlow<Set<String>>(emptySet())
    override val snapshots = MutableStateFlow<RoundtableSnapshot>(RoundtableSnapshot.Welcome(network.wireName, true))
    override val executionSnapshots = MutableStateFlow<RoundtableSnapshot>(RoundtableSnapshot.Welcome(network.wireName, true))
    override val runtimeState = MutableStateFlow(RoundtableRuntimeState.RUNNING)
    override val runtimePauseReason: StateFlow<RoundtableRuntimePauseReason?> = MutableStateFlow(null)
    override val schedulerTelemetry = MutableSharedFlow<RoundtableSchedulerTelemetry>()
    override val motionApiAvailable = true
    override val openInvitationContext: String? get() = if (reviewing) "review-${network.wireName}" else null

    private fun install(type: RoundtableWalletType?) {
        val id = "${network.wireName}-${serial++}"
        type?.let { createdTypes[id] = it }
        tables.value = tables.value + RoundtableTableSummary(id, RoundtableSnapshot.Welcome(id, true))
        readyTableIds.value = readyTableIds.value + id
        selectedTableId.value = id
        snapshots.value = RoundtableSnapshot.Welcome(id, true)
    }

    override fun tableRepository(tableId: String): RoundtableRepository {
        check(tables.value.any { it.id == tableId }) { "$tableId is not a ${network.wireName} table" }
        return this
    }
    override fun selectTable(tableId: String) {
        check(tables.value.any { it.id == tableId }) { "$tableId selected on ${network.wireName}" }
        selectedTableId.value = tableId
        snapshots.value = RoundtableSnapshot.Welcome(tableId, true)
    }
    override suspend fun resume() = Unit
    override suspend fun driveNow() = Unit
    override fun onForeground() = Unit
    override fun onBackground() = Unit
    override fun offerSoftwareCustody(blob: ByteArray) { custodyOffers += blob }
    override suspend fun createTable(draft: RoundtableTableDraft) = install(draft.walletType)
    override suspend fun restoreTable(archiveFile: File) {
        if (nextFileNetwork != network) throw RoundtableRecoveryFileRefused(RecoveryFileRefusal.WRONG_NETWORK)
        install(null)
    }
    override suspend fun admitInvitationFromFileDescriptor(fileDescriptor: Int): InvitationAdmission {
        if (nextInvitationNetwork != network) return InvitationAdmission.Invalid(INVITATION_WRONG_NETWORK_NOTICE)
        reviewing = true
        return InvitationAdmission.Valid
    }
    override suspend fun acceptInvitation(reviewId: String, name: String?) {
        check(reviewing) { "accept on ${network.wireName} without its review" }
        reviewing = false
        install(null)
    }
    override suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int) = Unit
    override fun markShareSheetOpened(seatNumber: Int) = Unit
    override fun selectTab(tab: WalletTab) = Unit
    override suspend fun refreshWallet() = Unit
    override suspend fun preparePayment(recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = "m"
    override fun selectPreparedPayment(motionId: String) = Unit
    override suspend fun openMotion(motionId: String) = Unit
    override fun closeMotion() = Unit
    override suspend fun approveAndSignMotion(motionId: String): RoundtableApprovalReceipt = throw UnsupportedOperationException()
    override suspend fun driveMotions() = Unit
    override suspend fun captureRelayFeedDiagnostics() = Unit
    override suspend fun captureMotionRelayFeedDiagnostics(motionId: String): NativeProtectedOperationNewEventWatermark =
        throw UnsupportedOperationException()
}

private class Random(var state: Long) {
    fun next(): Int {
        state = state * 6364136223846793005L + 1442695040888963407L
        return ((state ushr 33) and 0x7fffffff).toInt()
    }
    fun below(n: Int) = next() % n
}

class RoundtableNetworkWorkspacesMonkeyTest {
    // Seeds split across tests: each runs within the browser runner's own time budget.
    private fun seeds(range: LongRange): Promise<JsAny?> =
        // On a dispatching scope, as in the browser: the composite's collectors run only after
        // a dispatch, and the test's own yields queue behind them.
        CoroutineScope(Dispatchers.Default).promise { for (seed in range) run(seed, steps = 50); null }

    @Test fun random_admissions_and_selections_keep_every_table_on_its_network_1() = seeds(1L..20L)
    @Test fun random_admissions_and_selections_keep_every_table_on_its_network_2() = seeds(21L..40L)
    @Test fun random_admissions_and_selections_keep_every_table_on_its_network_3() = seeds(41L..60L)
    @Test fun random_admissions_and_selections_keep_every_table_on_its_network_4() = seeds(61L..80L)
    @Test fun random_admissions_and_selections_keep_every_table_on_its_network_5() = seeds(81L..100L)

    private suspend fun run(seed: Long, steps: Int) {
        val random = Random(seed)
        val mutinynet = NetworkWorkspace(RoundtableBitcoinNetwork.Mutinynet)
        val shrincsnet = NetworkWorkspace(RoundtableBitcoinNetwork.Shrincsnet)
        var opened = false
        val composite = RoundtableNetworkWorkspaces(
            RoundtableBitcoinNetwork.Mutinynet, mutinynet, RoundtableBitcoinNetwork.Shrincsnet,
            if (random.below(2) == 0) shrincsnet.also { opened = true } else null,
            { check(!opened) { "seed $seed: Shrincsnet opened twice" }; opened = true; shrincsnet },
            CoroutineScope(Dispatchers.Default),
        )
        composite.resume()
        val networks = listOf(RoundtableBitcoinNetwork.Mutinynet, RoundtableBitcoinNetwork.Shrincsnet)
        val types = RoundtableWalletType.entries
        for (step in 0 until steps) {
            val where = "seed $seed step $step"
            val total = mutinynet.tables.value.size + shrincsnet.tables.value.size
            val offersBefore = mutinynet.custodyOffers.size to shrincsnet.custodyOffers.size
            when (random.below(7)) {
                0, 1 -> {
                    val type = types[random.below(types.size)]
                    val seedOffered = random.below(2) == 0
                    if (seedOffered) composite.offerSoftwareCustody(ByteArray(4) { step.toByte() })
                    try {
                        composite.createTable(RoundtableTableDraft("t", walletType = type))
                        assertTrue(total < ROUNDTABLE_LOADED_TABLE_LIMIT, "$where: created past the limit")
                        val target = if (type == RoundtableWalletType.POST_QUANTUM) shrincsnet else mutinynet
                        assertEquals(target.selectedTableId.value, composite.selectedTableId.value, "$where: created table selected at once")
                        val other = if (target === mutinynet) shrincsnet else mutinynet
                        val offers = if (target === mutinynet) offersBefore.first else offersBefore.second
                        assertEquals(offers + (if (seedOffered) 1 else 0), target.custodyOffers.size, "$where: seed to the target")
                        assertEquals(if (other === mutinynet) offersBefore.first else offersBefore.second, other.custodyOffers.size,
                            "$where: seed to the other network")
                    } catch (_: RoundtableTableCapacityException) {
                        assertTrue(total >= ROUNDTABLE_LOADED_TABLE_LIMIT, "$where: refused below the limit")
                    }
                }
                2 -> {
                    val all = composite.tables.value
                    if (all.isNotEmpty()) {
                        val pick = all[random.below(all.size)]
                        composite.selectTable(pick.id)
                        assertEquals(pick.id, composite.selectedTableId.value, "$where: selection is immediate")
                    }
                }
                3 -> {
                    val network = networks[random.below(2)]
                    mutinynet.nextInvitationNetwork = network
                    shrincsnet.nextInvitationNetwork = network
                    val result = composite.admitInvitationFromFileDescriptor(step)
                    assertEquals(InvitationAdmission.Valid, result, "$where: an invitation for ${network.wireName}")
                    val holder = if (network == RoundtableBitcoinNetwork.Shrincsnet) shrincsnet else mutinynet
                    assertTrue(holder.reviewing, "$where: reviewed where it belongs")
                    if (random.below(3) > 0) {
                        composite.acceptInvitation("r", null)
                        assertEquals(holder.selectedTableId.value, composite.selectedTableId.value, "$where: joined table selected at once")
                    } else holder.reviewing = false
                }
                4 -> {
                    val network = networks[random.below(2)]
                    mutinynet.nextFileNetwork = network
                    shrincsnet.nextFileNetwork = network
                    try {
                        composite.restoreTable(File("/kit"))
                        assertTrue(total < ROUNDTABLE_LOADED_TABLE_LIMIT, "$where: restored past the limit")
                        val holder = if (network == RoundtableBitcoinNetwork.Shrincsnet) shrincsnet else mutinynet
                        assertEquals(holder.selectedTableId.value, composite.selectedTableId.value, "$where: restored table selected at once")
                    } catch (_: RoundtableTableCapacityException) {
                        assertTrue(total >= ROUNDTABLE_LOADED_TABLE_LIMIT, "$where: restore refused below the limit")
                    }
                }
                5 -> composite.setDisplayedTable(composite.tables.value.randomOrNull(random)?.id)
                else -> { composite.onUiVisibilityChanged(random.below(2) == 0); composite.onForeground() }
            }
            settle()
            check(composite, mutinynet, shrincsnet, opened, where)
        }
    }

    /** Lets the composite's merged flows take their turn. */
    private suspend fun settle() = repeat(8) { kotlinx.coroutines.yield() }

    private fun List<RoundtableTableSummary>.randomOrNull(random: Random) = if (isEmpty()) null else this[random.below(size)]

    private fun check(composite: RoundtableNetworkWorkspaces, mutinynet: NetworkWorkspace, shrincsnet: NetworkWorkspace,
        opened: Boolean, where: String) {
        val expected = mutinynet.tables.value.map { it.id to "mutinynet" } +
            (if (opened) shrincsnet.tables.value.map { it.id to "shrincsnet" } else emptyList())
        assertEquals(expected.toSet(), composite.tables.value.map { it.id to it.network }.toSet(), "$where: merged list")
        for (workspace in listOf(mutinynet, shrincsnet)) {
            for ((id, type) in workspace.createdTypes) {
                val onShrincsnet = workspace === shrincsnet
                assertEquals(type == RoundtableWalletType.POST_QUANTUM, onShrincsnet, "$where: $id ($type) on ${workspace.network}")
            }
        }
        composite.selectedTableId.value?.let { id ->
            val owner = listOf(mutinynet, shrincsnet).firstOrNull { ws -> ws.tables.value.any { it.id == id } }
                ?: fail("$where: selected $id belongs to no workspace")
            if (composite.tableRepository(id) !== owner) fail("$where: $id resolves to the wrong workspace")
            assertEquals(id, owner.selectedTableId.value, "$where: the owner holds the selection")
        }
        for (summary in composite.tables.value) {
            val owner = if (summary.network == "shrincsnet") shrincsnet else mutinynet
            if (composite.tableRepository(summary.id) !== owner) fail("$where: ${summary.id} resolves elsewhere")
        }
    }
}
