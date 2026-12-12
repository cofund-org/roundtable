/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class RoundtableShownNetworkTest {
    private val welcome = RoundtableSnapshot.Welcome("", invitationImportAvailable = true)
    private val workspace = RoundtableWorkspaceUiState(
        tables = listOf(
            RoundtableTableSummary("m", welcome, network = "mutinynet"),
            RoundtableTableSummary("s", welcome, network = "shrincsnet"),
        ),
        selectedTableId = "s",
    )

    @Test
    fun a_page_of_one_network_always_shows_it() {
        assertEquals("mutinynet", roundtableShownNetwork("mutinynet", welcome, workspace, RoundtableCreateForm(), false, canCreatePostQuantum = false))
        assertEquals("shrincsnet", roundtableShownNetwork("shrincsnet", welcome, workspace, RoundtableCreateForm(), false, canCreatePostQuantum = true))
    }

    @Test
    fun a_two_network_page_shows_the_selected_table_s_network() {
        assertEquals("shrincsnet", roundtableShownNetwork("mutinynet", welcome, workspace, RoundtableCreateForm(), false, true))
        assertEquals("mutinynet", roundtableShownNetwork("mutinynet", welcome, workspace.copy(selectedTableId = "m"),
            RoundtableCreateForm(), false, true))
        assertEquals("mutinynet", roundtableShownNetwork("mutinynet", welcome, workspace.copy(selectedTableId = null),
            RoundtableCreateForm(), false, true))
    }

    @Test
    fun creating_shows_the_network_of_the_chosen_wallet_type() {
        val pq = RoundtableCreateForm(RoundtableTableDraft("t", walletType = RoundtableWalletType.POST_QUANTUM))
        val script = RoundtableCreateForm(RoundtableTableDraft("t"))
        assertEquals("shrincsnet", roundtableShownNetwork("mutinynet", welcome, workspace, pq, creating = true, canCreatePostQuantum = true))
        assertEquals("mutinynet", roundtableShownNetwork("mutinynet", welcome, workspace, script, creating = true, canCreatePostQuantum = true))
    }

    @Test
    fun only_a_shrincsnet_table_names_its_network_in_the_list() {
        assertEquals("shrincsnet", workspace.tables[1].networkTag)
        assertNull(workspace.tables[0].networkTag)
        assertNull(RoundtableTableSummary("x", welcome).networkTag)
    }
}
