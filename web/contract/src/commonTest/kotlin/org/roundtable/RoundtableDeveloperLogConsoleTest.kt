/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RoundtableDeveloperLogConsoleTest {
    private fun entries(recorded: List<String>) = recorded.map { Json.decodeFromString<RoundtableDeveloperLogEntry>(it) }
    private val withoutVerbose = RoundtableDeveloperLogLevel.entries.filterNot { it.verbose }.toSet()

    /** A line as one string: source, message, detail, time taken, repeat count. */
    private fun text(line: RoundtableLogLine) = listOf(line.source.label, line.message, line.detail, line.elapsed,
        if (line.count > 1) "×${line.count}" else "").filter(String::isNotEmpty).joinToString(" | ")

    private val session by lazy { developerLogConsole(entries(RECORDED_SESSION), withoutVerbose) }
    private val top get() = session.filterIsInstance<RoundtableLogRow.Line>().map { text(it.line) }
    private val payment get() = session.filterIsInstance<RoundtableLogRow.Group>().single()

    @Test fun aRunBeginsWithItsNetwork() {
        val run = session.first() as RoundtableLogRow.Run
        assertEquals("mutinynet", run.network)
        assertEquals(1, session.count { it is RoundtableLogRow.Run })
        assertEquals("app | log opened | the previous run ended cleanly", top.first())
        assertEquals("app | RoundTable started | mutinynet", top[1])
    }

    @Test fun setupReadsAsItsStagesAndWhoApproved() {
        assertContains(top, "formation | setup is at WaitingParticipants | seats 1/2 | ×2")
        assertContains(top, "formation | WaitingParticipants → WaitingApprovals | seats 2/2 · approvals 1/2")
        assertContains(top, "formation | you approved the setup | 122 ms")
        assertContains(top, "formation | WaitingApprovals → Ready | seats 2/2 · approvals 2/2 · certified")
    }

    @Test fun moneyReadsAsAmountsAndABalanceThatMoves() {
        assertContains(top, "wallet | balance 0 sats | first look | ×2")
        assertContains(top, "wallet | received +10,000 sats | dc9a9a4b…accf · unconfirmed")
        assertContains(top, "wallet | balance 0 → 10,000 sats | pending")
        assertContains(top, "wallet | confirmed +10,000 sats | dc9a9a4b…accf")
        assertContains(top, "wallet | balance 10,000 sats | confirmed")
    }

    @Test fun aRelaysTwoAnswersToOnePublicationAreOneLine() {
        assertContains(top, "relay | published 79b87d61…1c2c | accepted by 2 of 2 relays | ×2")
        assertEquals(0, top.count { it.startsWith("relay | published 79b87d61…1c2c | accepted by 1 of 2") })
    }

    @Test fun aHashedServerKeepsAShortName() {
        // This recording predates readable server names, so the journal holds only a hash.
        assertContains(top, "chain | Electrum ready | server 70730c")
        assertEquals("relay.primal.net", serverName("wss://relay.primal.net/"))
        assertEquals("mutinynet.com", serverName("wss://mutinynet.com/electrum-websocket"))
    }

    @Test fun aPaymentIsOneGroupFromFirstSightToConfirmation() {
        val group = payment
        assertEquals("payment 51db2fc3…e565", group.header.message)
        assertTrue(group.header.detail.startsWith("−3,285 sats · fee 285 · confirmed · "), group.header.detail)
        assertEquals("46.6 s", group.header.elapsed)
        val children = group.children.map(::text)
        assertContains(children, "signing | you approved | signature saved | 825 ms")
        assertContains(children, "signing | MuSig2 round started | must finish within 30 s")
        assertContains(children, "signing | MuSig2 round finished | 11 steps | 2.68 s")
        assertContains(children, "chain | broadcast accepted | server 70730c | 51 ms")
        assertContains(children, "wallet | sent −3,285 sats | 51db2fc3…e565 · fee 285 · unconfirmed")
        assertContains(children, "wallet | balance 10,000 → 6,715 sats | pending")
        assertContains(children, "wallet | confirmed −3,285 sats | 51db2fc3…e565 · fee 285")
        assertEquals("wallet | balance 6,715 sats | confirmed", children.last())
        // Nothing about the payment is left outside its group, and nothing else is pulled in.
        assertFalse(top.any { "51db2fc3" in it || "6,715" in it })
        assertFalse(children.any { "dc9a9a4b" in it })
    }

    @Test fun openingASigningRoundShowsEachStepAndWhenItBegan() {
        val round = payment.children.single { it.message == "MuSig2 round finished" }
        assertEquals("event", round.fields.first().key)
        assertContains(round.fields, RoundtableLogField("asking", "0 ms"))
        assertContains(round.fields, RoundtableLogField("answered", "596 ms"))
        assertContains(round.fields, RoundtableLogField("stopped", "2,675 ms"))
        assertFalse(round.fields.any { it.key == "content_withheld" || it.key == "privacy_policy" })
    }

    @Test fun verboseRepeatsFoldIntoACountAndNameTheirServers() {
        val verbose = developerLogConsole(entries(RECORDED_VERBOSE)).filterIsInstance<RoundtableLogRow.Line>().map { it.line }
        val workers = verbose.filter { it.message == "background worker ran" }
        assertTrue(workers.isNotEmpty() && workers.all { it.count > 1 }, verbose.joinToString("\n", transform = ::text))
        val received = verbose.first { it.message == "EVENT received" && it.count > 1 }
        assertEquals("server 16cf72, server eb176f", received.detail.split(", ").sorted().joinToString(", "))
        assertTrue(verbose.size < RECORDED_VERBOSE.size / 2, "${verbose.size} lines from ${RECORDED_VERBOSE.size} entries")
        val scan = verbose.single { it.message == "wallet scan finished" }
        assertTrue(scan.detail.startsWith("full scan · tip 3,655,"), scan.detail)
        assertEquals("1.21 s", scan.elapsed)
        assertContains(verbose.map(::text), "app | chain worker put off | execution.DEFERRED")
    }

    @Test fun switchingVerboseOffLeavesItOutBeforeAnythingIsCounted() {
        val all = developerLogConsole(entries(RECORDED_VERBOSE))
        val quiet = developerLogConsole(entries(RECORDED_VERBOSE), withoutVerbose)
        assertTrue(quiet.size < all.size)
        assertTrue(quiet.filterIsInstance<RoundtableLogRow.Line>().none { it.line.level.verbose })
    }

    private fun one(event: String, fields: String, category: RoundtableDeveloperLogCategory,
        level: RoundtableDeveloperLogLevel = RoundtableDeveloperLogLevel.INFO, endpoint: String? = null) =
        text(developerLogConsole(listOf(RoundtableDeveloperLogEntry(1u, 1u, RoundtableDeveloperLogChannel.NOSTR, "table", endpoint, "local",
            event, "observed", event, fields, runId = "", category = category, level = level, event = event)))
            .filterIsInstance<RoundtableLogRow.Line>().single().line)

    @Test fun theJournalsOwnServerNameIsUsedBeforeItsOpaqueReference() {
        val reference = "opaque:endpoint:16cf72a1897ad3247cb235bca7d8e4e9ece8d3e64ce21336e4684c3763736155"
        assertEquals("relay | connected | relay.primal.net", one("connection.connected", """{"server":"relay.primal.net"}""",
            RoundtableDeveloperLogCategory.NOSTR_CONNECTION, endpoint = reference))
        assertEquals("relay | connection dropped | nos.lol · read failed", one("connection.read_failed",
            """{"server":"nos.lol","failure_kind":"read"}""", RoundtableDeveloperLogCategory.NOSTR_CONNECTION,
            RoundtableDeveloperLogLevel.WARN, reference))
        assertEquals("relay | connected | server 16cf72", one("connection.connected", "{}",
            RoundtableDeveloperLogCategory.NOSTR_CONNECTION, endpoint = reference))
    }

    @Test fun hostEventsSayWhatHappened() {
        val app = RoundtableDeveloperLogCategory.APP_RUNTIME
        assertEquals("app | RoundTable started | build c2a381aa944eb470 · mutinynet",
            one("app.started", """{"network":"mutinynet","build":"c2a381aa944eb470"}""", app))
        assertEquals("app | asked the Mutinynet faucet for 10,000 sats | accepted by 1 of 2 relays",
            one("faucet.requested", """{"amount_sat":10000,"relays_accepted":1,"relays_total":2}""", app))
        assertEquals("app | the Mutinynet faucet was not asked | no relay accepted the request",
            one("faucet.unsent", """{"amount_sat":10000,"relays_accepted":0,"relays_total":2}""", app, RoundtableDeveloperLogLevel.WARN))
        // A line written since the relays' answers were told apart says which it was.
        assertEquals("app | asked the Mutinynet faucet for 10,000 sats | no relay answered in time · asks again at the next start if no coins arrive",
            one("faucet.unanswered", """{"amount_sat":10000,"relays_accepted":0,"relays_refused":0,"relays_unanswered":2,"relays_total":2}""", app))
        assertEquals("app | asked the Mutinynet faucet for 10,000 sats | no relay answered in time · 1 refused · asks again at the next start if no coins arrive",
            one("faucet.unanswered", """{"amount_sat":10000,"relays_accepted":0,"relays_refused":1,"relays_unanswered":1,"relays_total":2}""", app))
        assertEquals("app | the Mutinynet faucet was not asked | refused by every relay",
            one("faucet.unsent", """{"amount_sat":10000,"relays_accepted":0,"relays_refused":2,"relays_unanswered":0,"relays_total":2}""", app, RoundtableDeveloperLogLevel.WARN))
        assertEquals("app | the Mutinynet faucet was not asked | refused by 1 of 2 relays, the others could not be reached",
            one("faucet.unsent", """{"amount_sat":10000,"relays_accepted":0,"relays_refused":1,"relays_unanswered":0,"relays_total":2}""", app, RoundtableDeveloperLogLevel.WARN))
        assertEquals("app | the Mutinynet faucet was not asked | no relay could be reached",
            one("faucet.unsent", """{"amount_sat":10000,"relays_accepted":0,"relays_refused":0,"relays_unanswered":0,"relays_total":2}""", app, RoundtableDeveloperLogLevel.WARN))
        assertEquals("app | relay worker started", one("worker.started", """{"worker_loop":"relay-work"}""", app, RoundtableDeveloperLogLevel.DEBUG))
        assertEquals("app | tab went to the background", one("app.background", "{}", app, RoundtableDeveloperLogLevel.DEBUG))
        // An event this file has no words for still reads as words, not as a code.
        assertEquals("wallet | wallet sync failed | timeout", one("wallet.sync.failed", """{"operation":"wallet.sync","reason_code":"timeout"}""",
            RoundtableDeveloperLogCategory.BITCOIN_WALLET, RoundtableDeveloperLogLevel.WARN))
    }

    @Test fun aRunThatEndedWithItsTabIsANoteAndNotAFault() {
        val app = RoundtableDeveloperLogCategory.APP_RUNTIME
        assertEquals("app | the previous run ended without shutting down | as a reloaded or closed tab does · its last lines may be missing",
            one("journal.unclean_end", """{"queued_records_may_be_missing":true}""", app))
        assertEquals("app | the previous run ended without shutting down | as a reloaded or closed tab does",
            one("journal.unclean_end", "{}", app))
    }

    @Test fun aScanANewerOneReplacedIsCancelledAndAScanThatCouldNotFinishFailed() {
        val wallet = RoundtableDeveloperLogCategory.BITCOIN_WALLET
        assertEquals("wallet | wallet scan cancelled", one("wallet.scan.canceled",
            """{"operation":"wallet.scan","error_category":"execution","execution_status":"Canceled"}""", wallet))
        assertEquals("wallet | wallet refresh cancelled", one("wallet.refresh.canceled",
            """{"operation":"wallet.refresh","error_category":"execution","execution_status":"Canceled"}""", wallet))
        assertEquals("wallet | wallet scan failed | timeout", one("wallet.scan.failed",
            """{"operation":"wallet.scan","error_category":"electrum","failure_kind":"timeout"}""", wallet, RoundtableDeveloperLogLevel.WARN))
    }

    @Test fun aMessageSavedBeforeTheReloadSaysSoWhereItsKindIsNotKnown() {
        val saved = "9f16084cc2dc0c81a3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6a7b8c9d0"
        fun prepared(sequence: ULong, fields: String) = RoundtableDeveloperLogEntry(sequence, sequence, RoundtableDeveloperLogChannel.NOSTR,
            "table", null, "local", "envelope.prepared", "observed", "envelope.prepared", fields, runId = "",
            category = RoundtableDeveloperLogCategory.NOSTR_DELIVERY, event = "envelope.prepared", nostrEventId = saved)
        val replay = """{"protocol":{"reason":"durable_outbox_replay","subject_id":"f3c16bea00000000000000000000000000000000000000000000000000000000"}}"""
        val alone = developerLogConsole(listOf(prepared(1u, replay))).filterIsInstance<RoundtableLogRow.Line>().single().line
        assertEquals("relay | sending a message saved before this run | 9f16084c…c9d0", text(alone))
        // Where the line written when the message was built is in view, that line names it and
        // the replay adds nothing.
        val both = developerLogConsole(listOf(
            prepared(1u, """{"protocol":{"payload":"nonce_offer","reason":"local_envelope_prepared","nonces":4}}"""), prepared(2u, replay),
        )).filterIsInstance<RoundtableLogRow.Line>().single().line
        assertEquals("relay | sending nonce offer | 4 nonces · 9f16084c…c9d0", text(both))
    }

    @Test fun aMessageSentOnAgainInANewEnvelopeSaysSo() {
        val envelope = "9f77941f6f2b0c81a3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6a7b8c9d0"
        val line = developerLogConsole(listOf(
            RoundtableDeveloperLogEntry(1u, 1u, RoundtableDeveloperLogChannel.NOSTR, "table", null, "local", "envelope.prepared",
                "observed", "envelope.prepared",
                """{"protocol":{"payload":"checkpoint","reason":"envelope_sent_again","subject_id":"f3c16bea00000000000000000000000000000000000000000000000000000000"}}""",
                runId = "", category = RoundtableDeveloperLogCategory.NOSTR_DELIVERY, event = "envelope.prepared", nostrEventId = envelope),
        )).filterIsInstance<RoundtableLogRow.Line>().single().line
        assertEquals("relay | re-sending Tally checkpoint | 9f77941f…c9d0", text(line))
        // A relay's answer about a message whose sending line is not in view still names it.
        val answer = developerLogConsole(listOf(
            RoundtableDeveloperLogEntry(2u, 2u, RoundtableDeveloperLogChannel.NOSTR, "table", null, "local", "publication.ack_applied",
                "observed", "publication.ack_applied",
                """{"protocol":{"payload":"proposal_update","accepted":true,"delivery":{"accepted":2,"total":2}}}""",
                runId = "", category = RoundtableDeveloperLogCategory.NOSTR_DELIVERY, event = "publication.ack_applied",
                outcome = "accepted", nostrEventId = envelope),
        )).filterIsInstance<RoundtableLogRow.Line>().single().line
        assertEquals("relay | published proposal update 9f77941f…c9d0 | accepted by 2 of 2 relays", text(answer))
    }

    @Test fun aTableMessageIsNamedWithItsFactsAndItsPublicationCarriesTheName() {
        fun entry(sequence: ULong, event: String, fields: String, id: String, outcome: String? = null) =
            RoundtableDeveloperLogEntry(sequence, sequence, RoundtableDeveloperLogChannel.NOSTR, "table", null, "local", event,
                "observed", event, fields, runId = "", category = RoundtableDeveloperLogCategory.NOSTR_DELIVERY, event = event,
                outcome = outcome, nostrEventId = id)
        val ours = "8313dda8dbfb20d59b1a0c7e4f25a39d6c0b7e88a1f4c2d3e5b6a7980c1d1825"
        val theirs = "20d9a42528f98f0852506cd9929a42b815e70d3480b77ecd9ae4019cec3fc1f2"
        val lines = developerLogConsole(listOf(
            entry(1u, "envelope.prepared", """{"protocol":{"payload":"proposal","author_seat":1,"psbt_bytes":412,"memo_bytes":14}}""", ours),
            entry(2u, "publication.ack_applied", """{"protocol":{"accepted":true,"delivery":{"accepted":2,"total":2}}}""", ours, "accepted"),
            entry(3u, "envelope.authenticated", """{"protocol":{"payload":"approval","author_seat":2,"signature_groups":1}}""", theirs),
            entry(4u, "envelope.authenticated", """{"protocol":{}}""", theirs),
        )).filterIsInstance<RoundtableLogRow.Line>().map { it.line }
        assertEquals(listOf(
            "relay | sending proposal | seat 1 · PSBT 412 bytes · memo 14 bytes · 8313dda8…1825",
            "relay | published proposal 8313dda8…1825 | accepted by 2 of 2 relays",
            "relay | received approval | from seat 2 · 1 signature group · 20d9a425…c1f2",
            // A record written before messages were named still reads as a message.
            "relay | message received | 20d9a425…c1f2",
        ), lines.map(::text))
        // Every one of these lines can show its relay event.
        assertEquals(listOf(ours, ours, theirs, theirs), lines.map { it.nostrEventId })
    }

    @Test fun aRawEventIsLaidOutForReadingAndOtherTextIsLeftAlone() {
        assertEquals("{\n    \"id\": \"ab\",\n    \"kind\": 9389\n}", developerLogReadableJson("""{"id":"ab","kind":9389}"""))
        assertEquals("not json", developerLogReadableJson("not json"))
    }

    @Test fun numbersAndTimesAreWrittenForReading() {
        assertEquals("10,000", plainNumber(10_000))
        assertEquals("−3,285", plainNumber(-3_285))
        assertEquals("999 ms", duration(999))
        assertEquals("2.68 s", duration(2_675))
        assertEquals("46.6 s", duration(46_610))
        assertEquals("30 s", duration(30_000))
        assertEquals("2 min 5 s", duration(125_000))
        assertEquals("51db2fc3…e565", shortId("51db2fc3ae825843c77a08b8192914524774d83b84581674c9e413e313fae565"))
    }
}
