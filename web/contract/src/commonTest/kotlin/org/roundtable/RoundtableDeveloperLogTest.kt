package org.roundtable

import kotlin.test.*

class RoundtableDeveloperLogTest {
    private fun entry(sequence: ULong) = RoundtableDeveloperLogEntry(sequence, 1_800_000_000_000uL + sequence,
        RoundtableDeveloperLogChannel.NOSTR, "table-a", "wss://relay.example", "inbound", "message", "refused",
        "OK refused", "{\"relay_text\":\"blocked\"}", timestamp = "2026-09-18T18:00:00.000Z", runId = "run-a",
        level = RoundtableDeveloperLogLevel.WARN, event = "nostr.delivery.refused", operationId = "child", rootOperationId = "root")
    private fun page(vararg rows: RoundtableDeveloperLogEntry, latest: ULong = rows.maxOfOrNull { it.sequence } ?: 0u,
        older: ULong? = null) = RoundtableDeveloperLogPage(rows.toList(), 1u, latest, older, true)
    private fun opened() = RoundtableDeveloperLogUiState().reset()

    @Test fun combinedIsDefaultAndStalePagesCannotCrossQuickFiltersSearchOrReopen() {
        val initial = opened()
        assertEquals(RoundtableDeveloperLogView.ALL, initial.quickView)
        val request = initial.request()!!
        val signing = initial.reset(RoundtableDeveloperLogQuery(categories = RoundtableDeveloperLogView.SIGNING.categories))
        assertEquals(signing, signing.receive(request, page(entry(3u))))
        val search = initial.reset(RoundtableDeveloperLogQuery(search = "blocked"))
        assertEquals(search, search.receive(request, page(entry(3u))))
        assertEquals(initial.close(), initial.close().receive(request, page(entry(3u))))
        val reopened = initial.close().reset()
        assertEquals(reopened, reopened.receive(request, page(entry(3u))))
    }

    @Test fun pageCompletionPreservesActionErrorsUntilAnExplicitReset() {
        val initial = opened()
        val request = initial.request()!!
        val rejected = initial.copy(loading = true, error = "Invalid time range")
        val received = rejected.receive(request, page(entry(1u)))
        assertEquals(rejected.error, received.error)
        assertEquals(rejected.filter, received.filter)
        assertTrue(received.initialized)
        assertFalse(received.loading)
        assertNull(received.reset().error)
    }

    @Test fun querySendsAllFiltersToRetainedHistoryRatherThanFilteringVisibleRows() {
        val query = RoundtableDeveloperLogQuery(categories = RoundtableDeveloperLogView.NOSTR.categories,
            minimumLevel = RoundtableDeveloperLogLevel.WARN, tableContext = "table-a", endpoint = "wss://relay.example",
            search = "old refusal", operationId = "root", txid = "tx", scheme = "frost", runId = "run-a",
            sinceUnixMs = 10u, untilUnixMs = 20u)
        val state = opened().reset(query)
        assertEquals(query, state.request()!!.query)
        // Native is authoritative: even text absent from the row summary can match structured fields.
        val received = state.receive(state.request()!!, page(entry(1u)))
        assertEquals(listOf(1uL), received.entries.map { it.sequence })
        assertFalse(RoundtableAction.DeveloperLog(RoundtableDeveloperLogCommand.Open).tableScoped())
    }

    @Test fun deltaCursorDrainsBurstsWithoutSkippingOrRepeatingEntries() {
        val initial = opened()
        var state = initial.receive(initial.request()!!, page(entry(2u), entry(1u), latest = 2u, older = 1u))
        val firstDelta = state.request()!!
        assertEquals(2uL, firstDelta.query.after)
        state = state.receive(firstDelta, page(entry(4u), entry(3u), latest = 4u))
        val secondDelta = state.request()!!
        assertEquals(4uL, secondDelta.query.after)
        state = state.receive(secondDelta, page(entry(6u), entry(5u), entry(4u), latest = 6u))
        assertEquals(listOf(6uL, 5uL, 4uL, 3uL, 2uL, 1uL), state.entries.map { it.sequence })
        assertEquals(1uL, state.nextBefore)
    }

    @Test fun boundedLiveBufferKeepsOlderCursorAndOlderReadsDoNotAdvanceLiveCursor() {
        val initial = opened()
        var state = initial.receive(initial.request()!!, RoundtableDeveloperLogPage((1uL..600uL).map(::entry), 1u, 600u, 1u, false))
        assertEquals(MAX_VISIBLE_DEVELOPER_LOG_ENTRIES, state.entries.size)
        state = state.receive(state.request()!!, page(entry(601u), latest = 601u))
        assertEquals(102uL, state.nextBefore)
        val older = state.request(older = true)!!
        state = state.receive(older, page(entry(101u), entry(100u), latest = 700u, older = 100u))
        assertEquals(601uL, state.latestSequence)
        assertEquals(100uL, state.nextBefore)
        assertEquals(100uL, state.entries.last().sequence)
        assertEquals(MAX_VISIBLE_DEVELOPER_LOG_ENTRIES, state.entries.size)
    }

    @Test fun entriesFromDifferentRunsHaveDistinctIdentities() {
        val first = entry(1u)
        val second = first.copy(runId = "run-b")
        assertNotEquals(first.key, second.key)
    }

    @Test fun readableCopyIncludesUtcTypedLevelCorrelationAndRefusalDetails() {
        val copied = developerLogCopyText(listOf(entry(1u)))
        assertContains(copied, "2026-09-18T18:00:00.000Z WARN [nostr.delivery]")
        assertContains(copied, "table=table-a")
        assertContains(copied, "root=root")
        assertContains(copied, "blocked")
        assertContains(copied, "run=run-a seq=1")
    }

    @Test fun captureLossAndRetentionMetadataAreIndependentOfWalletState() {
        val initial = opened()
        val capture = RoundtableDeveloperLogCapture(RoundtableDeveloperLogLevel.TRACE, "table-a", RoundtableDeveloperLogView.NOSTR.categories, 600_000u)
        val page = RoundtableDeveloperLogPage(emptyList(), null, 0u, null, false, totalMatching = 900u,
            queueDrops = 4u, suppressedRecords = 20u, writeFailures = 2u, invalidRecords = 1u, capture = capture)
        val state = initial.receive(initial.request()!!, page)
        assertFalse(state.persistenceHealthy)
        assertEquals(4uL, state.queueDrops)
        assertEquals(900uL, state.totalMatching)
        assertEquals(capture, state.capture)
        assertTrue(state.initialized && state.visible)
        assertFalse(state.loading)
    }
}
