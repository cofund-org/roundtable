/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableTableSummary
import org.roundtable.RoundtableUnavailableReason
import org.roundtable.RoundtableWorkspaceUiState
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The three derivations the collection row added when it took the design's shape (HTML 1662-1688):
 * which table is the active one, the badge beside the name and whether the balance figure is drawn
 * dim. A full roster still needs approval and handoff before it becomes a wallet.
 */
class TableRowBadgeTest {
    private fun facts(
        seats: Int = 0,
        seated: Int = 0,
        balanceSats: Long? = null,
        forming: Boolean = false,
    ) = TableRowFacts(
        name = "Ski trip fund",
        quorum = "2-of-3",
        status = "All settled",
        balanceSats = balanceSats,
        seats = seats,
        seated = seated,
        forming = forming,
    )

    private fun workspace(selected: String?, showTables: Boolean) = RoundtableWorkspaceUiState(
        tables = listOf("alpha", "beta").map {
            RoundtableTableSummary(it,
                RoundtableSnapshot.Unavailable(RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE))
        },
        selectedTableId = selected,
        showTables = showTables,
    )

    /**
     * The collection is the only screen that draws this badge, and it is on screen exactly when
     * `showTables` is true. The badge still identifies the selected table while the collection is visible.
     */
    @Test fun theSelectedTableIsStillActiveWhileTheCollectionIsTheScreen() {
        assertTrue(tableIsActive("alpha", workspace(selected = "alpha", showTables = true)))
        assertFalse(tableIsActive("beta", workspace(selected = "alpha", showTables = true)))
    }

    @Test fun noTableIsActiveBeforeOneIsSelected() {
        assertFalse(tableIsActive("alpha", workspace(selected = null, showTables = true)))
    }

    @Test fun theTableTheAppIsLookingAtIsBadgedOpen() {
        assertEquals("SELECTED", tableRowBadge(facts(seats = 3, seated = 3), active = true))
    }

    @Test fun selectingAFormingTableDoesNotMakeItAnOpenWallet() {
        assertEquals("FORMING", tableRowBadge(facts(seats = 3, seated = 2, forming = true), active = true))
    }

    @Test fun aTableWithSeatsStillToFillIsBadgedForming() {
        assertEquals("FORMING", tableRowBadge(facts(seats = 3, seated = 2, forming = true), active = false))
    }

    @Test fun aFullRosterCanStillBeForming() {
        assertEquals("FORMING", tableRowBadge(facts(seats = 3, seated = 3, forming = true), active = false))
        assertNull(tableRowBadge(facts(seats = 3, seated = 3), active = false))
    }

    @Test fun missingSeatsDoNotMislabelAStoppedSetupAsForming() {
        assertNull(tableRowBadge(facts(seats = 3, seated = 2), active = false))
    }

    /** A row with no seat count to show — a canceled or unavailable table — claims nothing. */
    @Test fun aRowWithNoSeatCountCarriesNoBadge() {
        assertNull(tableRowBadge(facts(seats = 0, seated = 0), active = false))
    }

    @Test fun aFundedTablesFigureIsFullInk() {
        assertFalse(tableRowBalanceIsDim(facts(balanceSats = 1)))
    }

    @Test fun aTableWithNoBalanceToStateIsDim() {
        assertTrue(tableRowBalanceIsDim(facts(balanceSats = null)))
    }

    /** Zero is a balance, and it is still nothing: the design dims `!t.balance`, not `null`. */
    @Test fun anEmptyTablesFigureIsDim() {
        assertTrue(tableRowBalanceIsDim(facts(balanceSats = 0)))
    }
}
