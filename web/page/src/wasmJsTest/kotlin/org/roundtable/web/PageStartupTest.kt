package org.roundtable.web

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.roundtable.RoundtableHostToPage
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWorkspaceUiState

class PageStartupTest {
    @Test fun discoveringTheCatalogAndTableKeepsTheSameLoader() {
        val page = PageState {}
        val workspace = RoundtableWorkspaceUiState(selectedTableId = "table", supportsMultipleTables = true)
        assertTrue(page.awaitingStartupDestination)
        page.receive(RoundtableHostToPage.Tables(RoundtableSnapshot.Opening(tableName = "Saved table"), workspace))
        page.receive(RoundtableHostToPage.Opening(opened = true, failed = false))
        assertTrue(page.awaitingStartupDestination)

        page.receive(RoundtableHostToPage.Tables(RoundtableSnapshot.Opening(waiting = false), workspace))
        assertFalse(page.awaitingStartupDestination)
        page.receive(RoundtableHostToPage.Tables(RoundtableSnapshot.Opening(), workspace.copy(showTables = true)))
        assertFalse(page.awaitingStartupDestination)
    }

    @Test fun aFailedOrLockedWalletCanShowItsMessageBeforeTheCatalogOpens() {
        val page = PageState {}
        page.openElsewhere = true
        assertFalse(page.awaitingStartupDestination)
        page.openElsewhere = false
        page.receive(RoundtableHostToPage.Opening(opened = false, failed = true))
        assertFalse(page.awaitingStartupDestination)
    }
}
