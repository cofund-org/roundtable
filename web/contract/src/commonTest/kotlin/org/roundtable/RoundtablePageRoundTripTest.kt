/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RoundtablePageRoundTripTest {
    private fun form(name: String) = RoundtableCreateForm(RoundtableTableDraft(name))
    private fun edit(name: String) = RoundtableAction.EditCreateDraft(RoundtableTableDraft(name))
    private fun RoundtablePageRoundTrip.take(message: RoundtableHostToPage, into: MutableList<RoundtableHostToPage>) =
        received(message) { into += it }

    @Test fun hostMessagesWaitUntilTheHostHasAppliedEverythingSent() {
        val trip = RoundtablePageRoundTrip()
        val shown = ArrayList<RoundtableHostToPage>()
        trip.take(RoundtableHostToPage.Message("before"), shown)
        assertEquals(listOf<RoundtableHostToPage>(RoundtableHostToPage.Message("before")), shown)

        trip.sending(RoundtableAction.StartTable); trip.sending(RoundtableAction.ShowTables)
        assertTrue(trip.waiting)
        trip.take(RoundtableHostToPage.Message("a"), shown)
        trip.take(RoundtableHostToPage.Applied(1), shown)
        trip.take(RoundtableHostToPage.Message("b"), shown)
        assertEquals(1, shown.size, "nothing is applied while an action is unapplied")
        trip.take(RoundtableHostToPage.Applied(2), shown)
        assertFalse(trip.waiting)
        assertEquals(listOf<RoundtableHostToPage>(RoundtableHostToPage.Message("before"),
            RoundtableHostToPage.Message("a"), RoundtableHostToPage.Message("b")), shown,
            "then everything held, in the order it came, and never the acknowledgement itself")

        trip.take(RoundtableHostToPage.Message("after"), shown)
        assertEquals(RoundtableHostToPage.Message("after"), shown.last())
    }

    @Test fun anAcknowledgementCanNeverGoBackwards() {
        val trip = RoundtablePageRoundTrip()
        val shown = ArrayList<RoundtableHostToPage>()
        trip.sending(RoundtableAction.StartTable)
        trip.take(RoundtableHostToPage.Applied(1), shown)
        trip.take(RoundtableHostToPage.Applied(0), shown)
        assertFalse(trip.waiting)
        trip.take(RoundtableHostToPage.Message("now"), shown)
        assertEquals(listOf<RoundtableHostToPage>(RoundtableHostToPage.Message("now")), shown)
    }

    @Test fun aTypedEditIsShownAtOnceAndTheHostsLateCopiesNeverOverwriteIt() {
        val trip = RoundtablePageRoundTrip()
        trip.sending(edit("1"))
        trip.sending(edit("12"))
        assertEquals("12", trip.shown.createForm.draft.name, "drawn in the frame it was typed")
        // The host's answer to the first key arrives while the second is on its way.
        trip.received(RoundtableHostToPage.CreateForm(form("1"))) {}
        trip.received(RoundtableHostToPage.Applied(1)) {}
        assertEquals("12", trip.shown.createForm.draft.name, "an older copy is held, not shown")
        trip.received(RoundtableHostToPage.CreateForm(form("12"))) {}
        trip.received(RoundtableHostToPage.Applied(2)) {}
        assertEquals(form("12"), trip.shown.createForm)
    }

    @Test fun anEditTheHostRefusedIsUndoneThoughTheHostSentNothingForIt() {
        // A refused edit changes nothing, and the host sends a value only when it changes: the
        // only word of the refusal is that the action was applied.
        val trip = RoundtablePageRoundTrip()
        trip.received(RoundtableHostToPage.CreateForm(form("Ski"))) {}
        trip.sending(edit("Ski!"))
        assertEquals("Ski!", trip.shown.createForm.draft.name)
        trip.received(RoundtableHostToPage.Applied(1)) {}
        assertEquals("Ski", trip.shown.createForm.draft.name)
    }

    @Test fun aRefusalWhoseCauseCameInAnotherMessageIsUndoneToo() {
        // The person leaves the Send page and types before the page has drawn the next screen: the
        // host refuses the edit because of the first action, which changed nothing it types into.
        val sendDraft = RoundtableSendDraft(amount = "100")
        val wallet = RoundtableWalletUiState().editActiveSendDraft(sendDraft)
        val trip = RoundtablePageRoundTrip(RoundtableTypedState(walletUiState = wallet))
        val applied = ArrayList<RoundtableHostToPage>()
        trip.sending(RoundtableAction.ShowTables)
        trip.sending(RoundtableAction.ForTable("table", RoundtableAction.EditSendDraft("wallet", sendDraft.copy(amount = "1007"))))
        assertEquals("1007", trip.shown.walletUiState.activeSendDraft.amount)
        trip.received(RoundtableHostToPage.Routes(welcome = false, create = false, join = false)) { applied += it }
        trip.received(RoundtableHostToPage.Applied(1)) { applied += it }
        trip.received(RoundtableHostToPage.Applied(2)) { applied += it }
        assertEquals("100", trip.shown.walletUiState.activeSendDraft.amount, "the host's draft, which a payment is checked against")
        assertEquals(listOf<RoundtableHostToPage>(RoundtableHostToPage.Routes(false, false, false)), applied)
    }

    @Test fun whatTheHostSendsWhileNothingIsOnItsWayIsShownAtOnce() {
        val trip = RoundtablePageRoundTrip()
        trip.received(RoundtableHostToPage.InvitationNames(mapOf("seat-1" to "Ana"))) {}
        assertEquals(mapOf("seat-1" to "Ana"), trip.shown.invitationNames)
        trip.received(RoundtableHostToPage.RestoreDraft(RoundtableRestoreDraft(fileName = "a.table"))) {}
        assertEquals("a.table", trip.shown.restoreDraft?.fileName)
        trip.received(RoundtableHostToPage.DeveloperLog(RoundtableDeveloperLogUiState(filter = RoundtableDeveloperLogQuery(search = "x")))) {}
        assertEquals("x", trip.shown.developerLog.filter.search)
    }

    @Test fun typedEditsAreAppliedAsTheHostAppliesThem() {
        val before = RoundtableTypedState(form("Ski"), RoundtableRestoreDraft(fileName = "a.table", words = "abandon", attempted = true),
            RoundtableWalletUiState(), mapOf("seat-1" to "Ana"), RoundtableDeveloperLogUiState())
        val draft = RoundtableTableDraft("Ski trip", RoundtableQuorum.TWO_OF_THREE, "Marta")
        assertEquals(before.createForm.edited(draft), before.typed(RoundtableAction.EditCreateDraft(draft))?.createForm)
        val words = before.typed(RoundtableAction.EditRestoreWords("abandon ability"))?.restoreDraft
        assertEquals("abandon ability", words?.words)
        assertEquals(false, words?.attempted)
        assertEquals(mapOf("seat-1" to "Ana", "seat-2" to "Bo"),
            before.typed(RoundtableAction.EditInvitationName("seat-2", "Bo"))?.invitationNames)
        val sendDraft = RoundtableSendDraft(amount = "1500")
        assertEquals(before.walletUiState.editActiveSendDraft(sendDraft),
            before.typed(RoundtableAction.ForTable("table", RoundtableAction.EditSendDraft("wallet", sendDraft)))?.walletUiState)
        assertEquals("needle", before.typed(RoundtableAction.DeveloperLog(RoundtableDeveloperLogCommand.Search("needle")))
            ?.developerLog?.filter?.search)
        assertNull(before.typed(RoundtableAction.DeveloperLog(RoundtableDeveloperLogCommand.Search("   ")))?.developerLog?.filter?.search)
        assertEquals(200, before.typed(RoundtableAction.DeveloperLog(RoundtableDeveloperLogCommand.Search("x".repeat(300))))
            ?.developerLog?.filter?.search?.length)
        assertNull(RoundtableTypedState().typed(RoundtableAction.EditRestoreWords("words")),
            "no restore draft on the page: nothing to type into")
        assertNull(before.typed(RoundtableAction.StartTable), "not a typed edit")
    }

    @Test fun theAcknowledgementCrossesTheWire() {
        val message = RoundtableHostToPage.Applied(42)
        assertEquals(message, RoundtablePageWire.decodeFromHost(RoundtablePageWire.encode(message)))
    }
}
