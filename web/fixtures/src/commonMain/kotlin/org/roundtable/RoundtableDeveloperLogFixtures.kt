/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/**
 * A developer log for the preview fixtures: a 2-of-2 MuSig2 table forming on Mutinynet, the faucet
 * paying it and one payment out. It follows a session recorded on 8 December 2026, with the
 * servers named, and adds a dropped relay connection and a failed refresh so a warning and an
 * error are on screen. `dev_log_verbose` adds the worker and relay chatter a verbose log carries.
 */
internal object RoundtableDeveloperLogFixtures {
    val names = listOf("dev_log", "dev_log_verbose", "dev_log_raw")

    private const val START = 1_796_691_673_856uL
    private const val TABLE = "cf230076587603e681bc69f2590c40a1e512dd66d0c32a8cbe8d496e3225b37b"
    private const val RUN = "fb940f5d-3382-4c1e-9a0b-2f6d1c7e55a1"
    // A server's host, as the journal keeps it beside an opaque reference to its exact address.
    private const val NOS = "nos.lol"
    private const val PRIMAL = "relay.primal.net"
    private const val ELECTRUM = "mutinynet.com"
    private const val IN = "dc9a9a4be9bfc53743614ef3a57eddca9a09ab4b151c4864740d809d75c3accf"
    private const val OUT = "51db2fc3ae825843c77a08b8192914524774d83b84581674c9e413e313fae565"
    private const val NOTE = "79b87d612519afa132e021c6a70cfd8bebe44b0f31ecce639ee6ae4c64471c2c"
    private const val APPROVAL = "8313dda8dbfb20d59b1a0c7e4f25a39d6c0b7e88a1f4c2d3e5b6a7980c1d1825"
    private const val THEIRS = "20d9a42528f98f0852506cd9929a42b815e70d3480b77ecd9ae4019cec3fc1f2"

    private val APP = RoundtableDeveloperLogCategory.APP_RUNTIME
    private val RELAY = RoundtableDeveloperLogCategory.NOSTR_CONNECTION
    private val DELIVERY = RoundtableDeveloperLogCategory.NOSTR_DELIVERY
    private val SUBSCRIPTION = RoundtableDeveloperLogCategory.NOSTR_SUBSCRIPTION
    private val WALLET = RoundtableDeveloperLogCategory.BITCOIN_WALLET
    private val CHAIN = RoundtableDeveloperLogCategory.BITCOIN_BACKEND
    private val FORMATION = RoundtableDeveloperLogCategory.ROUNDTABLE_FORMATION
    private val SIGNING = RoundtableDeveloperLogCategory.ROUNDTABLE_SIGNING
    private val INFO = RoundtableDeveloperLogLevel.INFO
    private val DEBUG = RoundtableDeveloperLogLevel.DEBUG

    private class Row(val at: Long, val category: RoundtableDeveloperLogCategory, val event: String, val fields: String = "{}",
        val level: RoundtableDeveloperLogLevel = INFO, val outcome: String? = null, val server: String? = null,
        val txid: String? = null, val operation: String? = null, val note: String? = null, val table: String? = TABLE)

    private fun formation(stage: String, seats: Int, approvals: Int? = null, certified: Boolean = false) =
        """{"stage":"$stage","claimed_seats":$seats,"required_seats":2""" + (approvals?.let { ""","approvals":$it""" } ?: "") + ""","certified":$certified}"""

    private fun signing(phase: String, signatures: Int, step: String) =
        """{"phase":"$phase","signatures":$signatures,"threshold":2,"musig2":{"state":"$step"}}"""

    private val session = listOf(
        Row(0, APP, "journal.started", """{"previous_unclean_end":false,"schema_version":2}""", table = null),
        Row(7, APP, "app.started", """{"network":"mutinynet","build":"c2a381aa944eb470"}""", table = null),
        Row(7_554, RELAY, "connection.connected", outcome = "connected", server = NOS),
        Row(7_656, RELAY, "connection.connected", outcome = "connected", server = PRIMAL),
        Row(9_049, FORMATION, "formation.state_observed", """{"state":${formation("WaitingParticipants", 1)}}"""),
        Row(9_049, WALLET, "balance.observed", """{"confirmed_sat":0,"pending_sat":0,"initial_observation":true,"revision":0}""", outcome = "observed"),
        Row(25_520, FORMATION, "formation.state_changed", """{"previous":${formation("WaitingParticipants", 1)},"state":${formation("WaitingApprovals", 2, 1)}}"""),
        Row(26_020, FORMATION, "formation.approve.completed", """{"elapsed_ms":122,"operation":"formation.approve","revision":59}""", outcome = "completed"),
        Row(26_140, FORMATION, "formation.state_changed", """{"previous":${formation("WaitingApprovals", 2, 1)},"state":${formation("Ready", 2, 2, true)}}"""),
        Row(26_774, CHAIN, "backend.health.completed", """{"operation":"backend.health","state":"ready"}""", outcome = "completed", server = ELECTRUM),
        Row(27_348, APP, "faucet.requested", """{"amount_sat":10000,"relays_accepted":1,"relays_total":2}"""),
        Row(38_454, WALLET, "wallet.scan.completed", """{"elapsed_ms":1210,"mode":"full_scan","operation":"wallet.scan","stop_gap":20,"sync":{"tip_height":3655104,"wallet_transactions":1}}""",
            level = DEBUG, outcome = "completed", server = ELECTRUM),
        Row(39_748, WALLET, "transaction.unconfirmed", """{"balance_change_sat":10000,"revision":145}""", outcome = "unconfirmed", txid = IN, operation = "26205b82a48fe5"),
        Row(39_748, WALLET, "balance.observed", """{"confirmed_sat":0,"pending_sat":10000,"initial_observation":false,"revision":145}""", outcome = "observed", operation = "26205b82a48fe5"),
        Row(48_232, DELIVERY, "publication.ack_applied", """{"message":"OK","protocol":{"accepted":true,"delivery":{"accepted":1,"pending":1,"refused":0,"total":2}}}""",
            outcome = "accepted", server = NOS, note = NOTE),
        Row(48_233, DELIVERY, "publication.ack_applied", """{"message":"OK","protocol":{"accepted":true,"delivery":{"accepted":2,"pending":0,"refused":0,"total":2}}}""",
            outcome = "accepted", server = PRIMAL, note = NOTE),
        Row(51_019, WALLET, "transaction.confirmed", """{"balance_change_sat":10000,"revision":197}""", outcome = "confirmed", txid = IN, operation = "c42703e9dc5301"),
        Row(51_019, WALLET, "balance.observed", """{"confirmed_sat":10000,"pending_sat":0,"initial_observation":false,"revision":197}""", outcome = "observed", operation = "c42703e9dc5301"),
        Row(51_556, WALLET, "payment.prepare.completed", """{"elapsed_ms":310,"operation":"payment.prepare"}""", outcome = "completed", txid = OUT),
        Row(60_445, SIGNING, "payment.approve.completed", """{"approval_saved":true,"elapsed_ms":825,"operation":"payment.approve","persisted":true}""", outcome = "completed", txid = OUT),
        Row(60_610, DELIVERY, "envelope.prepared", """{"protocol":{"payload":"approval","author_seat":1,"signature_groups":1}}""", txid = OUT, note = APPROVAL),
        Row(61_902, DELIVERY, "publication.ack_applied", """{"message":"OK","protocol":{"accepted":true,"delivery":{"accepted":1,"pending":1,"refused":0,"total":2}}}""",
            outcome = "accepted", server = NOS, txid = OUT, note = APPROVAL),
        Row(61_903, DELIVERY, "publication.ack_applied", """{"message":"OK","protocol":{"accepted":true,"delivery":{"accepted":2,"pending":0,"refused":0,"total":2}}}""",
            outcome = "accepted", server = PRIMAL, txid = OUT, note = APPROVAL),
        Row(64_120, DELIVERY, "envelope.authenticated", """{"protocol":{"payload":"approval","author_seat":2,"signature_groups":1}}""", txid = OUT, note = THEIRS),
        Row(65_996, SIGNING, "signing.state_changed", """{"previous":${signing("ReviewRequired", 1, "needs_approval")},"state":${signing("WaitingForOthers", 1, "preparing")}}""", txid = OUT),
        Row(73_439, SIGNING, "musig2.attempt.pending", """{"attempt_step":"start","limit_ms":30000,"operation":"musig2.attempt","session_proposer_seat":1}""", outcome = "pending", txid = OUT),
        Row(76_161, SIGNING, "musig2.attempt.completed", """{"attempt_ending":"finished","attempt_steps":"asking@0 answered@596 saving_record@1329 publishing@1473 reading_back@1642 confirmed@2285 recording@2340 ready@2644 entering@2658 saving@2674 stopped@2675","elapsed_ms":2675,"limit_ms":30000,"operation":"musig2.attempt"}""",
            outcome = "completed", txid = OUT),
        Row(76_543, SIGNING, "signing.state_changed", """{"previous":${signing("WaitingForOthers", 1, "waiting_for_signatures")},"state":${signing("Finalizing", 2, "complete")}}""", txid = OUT),
        Row(78_019, CHAIN, "transaction.submission_acknowledged", """{"elapsed_ms":51,"operation":"transaction.broadcast","reason":"accepted"}""", outcome = "completed", server = ELECTRUM, txid = OUT),
        Row(80_267, WALLET, "transaction.unconfirmed", """{"balance_change_sat":-3285,"fee_sat":285,"revision":616}""", outcome = "unconfirmed", txid = OUT, operation = "c30e9c5d57f26a"),
        Row(80_267, WALLET, "balance.observed", """{"confirmed_sat":0,"pending_sat":6715,"initial_observation":false,"revision":616}""", outcome = "observed", operation = "c30e9c5d57f26a"),
        Row(111_975, WALLET, "transaction.confirmed", """{"balance_change_sat":-3285,"fee_sat":285,"revision":811}""", outcome = "confirmed", txid = OUT, operation = "9c6ec98dc85dac"),
        Row(111_975, WALLET, "balance.observed", """{"confirmed_sat":6715,"pending_sat":0,"initial_observation":false,"revision":811}""", outcome = "observed", operation = "9c6ec98dc85dac"),
        Row(118_592, RELAY, "connection.read_failed", """{"failure_kind":"read"}""", level = RoundtableDeveloperLogLevel.WARN, outcome = "failed", server = NOS),
        Row(121_046, RELAY, "connection.connected", outcome = "connected", server = NOS),
        Row(137_261, WALLET, "wallet.refresh.failed", """{"operation":"wallet.refresh","reason_code":"storage"}""", level = RoundtableDeveloperLogLevel.ERROR, outcome = "failed"),
    )

    /** What a verbose log adds between the payment's broadcast and its confirmation. */
    private val chatter = (0 until 12).flatMap { run ->
        val at = 81_000L + run * 320
        listOf(
            Row(at, APP, "worker.queued", level = DEBUG),
            Row(at + 1, APP, "worker.started", level = DEBUG),
            Row(at + 7, SUBSCRIPTION, "nostr.message_validated", """{"bytes":47,"message":"EOSE","protocol":{"parser_valid":true}}""",
                level = DEBUG, server = if (run % 2 == 0) NOS else PRIMAL),
            Row(at + 9, APP, "worker.completed", level = DEBUG),
        )
    } + Row(84_900, CHAIN, "chain.refresh.deferred", """{"chain_step":"acquire_owner","execution_boundary":"wallet_scan_acquisition","operation":"chain.refresh"}""",
        level = DEBUG, outcome = "deferred", server = ELECTRUM)

    fun uiState(name: String): RoundtableDeveloperLogUiState {
        if (name !in names) return RoundtableDeveloperLogUiState()
        val verbose = name == "dev_log_verbose"
        val rows = (if (verbose) session + chatter else session.filter { it.level != DEBUG }).sortedBy { it.at }
        val entries = rows.mapIndexed { index, row ->
            RoundtableDeveloperLogEntry(
                sequence = (index + 1).toULong(), timestampUnixMs = START + row.at.toULong(),
                channel = if (row.category.code.startsWith("nostr")) RoundtableDeveloperLogChannel.NOSTR else RoundtableDeveloperLogChannel.BITCOIN,
                tableContext = row.table, endpoint = row.server?.let { "opaque:endpoint:" + it.hashCode().toUInt().toString(16).padStart(64, '0') },
                direction = "local", operation = row.event, status = row.outcome ?: "observed", summary = row.event,
                fieldsJson = row.server?.let { """{"server":"$it"""" + (if (row.fields == "{}") "}" else "," + row.fields.drop(1)) } ?: row.fields,
                runId = RUN, category = row.category,
                level = row.level, event = row.event, outcome = row.outcome, operationId = row.operation, txid = row.txid,
                nostrEventId = row.note, scheme = row.table?.let { "musig2" },
            )
        }.reversed()
        // `dev_log_raw` has the received approval's contents open, as the engine hands them over.
        val raw = if (name != "dev_log_raw") null else entries.first { it.nostrEventId == THEIRS }.let { entry ->
            RoundtableDeveloperLogRawEvent(entry.key, THEIRS, developerLogReadableJson(
                """{"author_seat":2,"contributions":[{"group":0,"partial_signatures":["7d1c9a04e6b25f8830a1c47e9d52b6f0a3e81c75d94f2b60c8a17e35f9d04b62"]}],"manifest":"36a1f09c5d2e7b84c019e6a35f7d2b48e0c91a67d3f5b2840a6c1e97f3d5b208","message":"approval","message_id":"c4e07a19b35d82f6a0c1e94d7b3f5a2860d9c1e7a4b3f5d2806c9a1e7b4d3f52","txid":"$OUT","wallet_id":"$TABLE"}"""))
        }
        return RoundtableDeveloperLogUiState(
            visible = true, initialized = true, entries = entries, rawEvent = raw,
            filter = if (verbose) RoundtableDeveloperLogQuery() else DEFAULT_DEVELOPER_LOG_QUERY,
            latestSequence = entries.size.toULong(), totalMatching = entries.size.toULong(),
            oldestTimestampUnixMs = START, latestTimestampUnixMs = START + 137_261uL,
            tables = listOf(TABLE), endpoints = entries.mapNotNull { it.endpoint }.distinct(),
        )
    }
}
