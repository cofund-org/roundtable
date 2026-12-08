/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

// The developer log as a console reads: one sentence per event, written from the fields the
// journal already keeps, with a payment's lines gathered under its transaction and repeated
// lines folded into a count. This file only reads entries. It never filters retained history
// (the journal does that) and nothing here is wallet authority.

/** Where a line comes from, as the screen names it. */
enum class RoundtableLogSource(val label: String) {
    RELAY("relay"), WALLET("wallet"), CHAIN("chain"), FORMATION("formation"), SIGNING("signing"), APP("app"),
}

val RoundtableDeveloperLogCategory.source: RoundtableLogSource get() = when (this) {
    RoundtableDeveloperLogCategory.NOSTR_CONNECTION, RoundtableDeveloperLogCategory.NOSTR_SUBSCRIPTION,
    RoundtableDeveloperLogCategory.NOSTR_DELIVERY -> RoundtableLogSource.RELAY
    RoundtableDeveloperLogCategory.BITCOIN_WALLET -> RoundtableLogSource.WALLET
    RoundtableDeveloperLogCategory.BITCOIN_BACKEND -> RoundtableLogSource.CHAIN
    RoundtableDeveloperLogCategory.ROUNDTABLE_FORMATION -> RoundtableLogSource.FORMATION
    RoundtableDeveloperLogCategory.ROUNDTABLE_SIGNING -> RoundtableLogSource.SIGNING
    RoundtableDeveloperLogCategory.APP_RUNTIME -> RoundtableLogSource.APP
}

/** The levels a console shows as one: DEBUG and TRACE are both "verbose". */
val RoundtableDeveloperLogLevel.verbose: Boolean
    get() = this == RoundtableDeveloperLogLevel.DEBUG || this == RoundtableDeveloperLogLevel.TRACE

data class RoundtableLogField(val key: String, val value: String)

/** One line on the screen. It may stand for several journal entries ([count], [entryKeys]). */
data class RoundtableLogLine(
    /** The newest entry this line stands for. */
    val key: String,
    val timestampUnixMs: ULong,
    /** UTC, as the journal wrote it. The screen shows the reader's own clock instead. */
    val timestamp: String = "",
    val source: RoundtableLogSource,
    val level: RoundtableDeveloperLogLevel,
    val message: String,
    val detail: String = "",
    /** How long the work took, when the journal says. */
    val elapsed: String = "",
    /** How many times it happened, when repeats were folded together. */
    val count: Int = 1,
    val fields: List<RoundtableLogField> = emptyList(),
    val entryKeys: List<String> = listOf(key),
    /** The relay event this line is about, when it is about one. */
    val nostrEventId: String? = null,
)

sealed interface RoundtableLogRow {
    val key: String
    /** A new run of the app begins here. */
    data class Run(override val key: String, val runId: String, val build: String?, val network: String?,
        val timestampUnixMs: ULong) : RoundtableLogRow
    data class Line(val line: RoundtableLogLine) : RoundtableLogRow { override val key get() = line.key }
    /** Everything the journal holds about one payment, under one heading. */
    data class Group(override val key: String, val header: RoundtableLogLine, val children: List<RoundtableLogLine>) : RoundtableLogRow
}

/**
 * The rows a console shows for [entries], oldest first. [levels] are the levels switched on;
 * an entry of any other level is left out before lines are gathered or folded.
 */
fun developerLogConsole(
    entries: List<RoundtableDeveloperLogEntry>,
    levels: Set<RoundtableDeveloperLogLevel> = RoundtableDeveloperLogLevel.entries.toSet(),
): List<RoundtableLogRow> {
    // A wallet update writes its new balance and the transaction that moved it in the same
    // millisecond, balance first. Read the other way round, the cause comes before its effect.
    val ordered = entries.filter { it.level in levels }
        .sortedWith(compareBy({ it.timestampUnixMs }, { it.event == "balance.observed" }, { it.sequence }))
    val parsed = ordered.map { it to it.fieldsObject() }
    // A payment is a transaction the journal saw being signed. Its lines are gathered, and so are
    // the balance lines written by the same wallet update.
    val payments = parsed.filter { (entry, _) -> entry.txid != null && entry.signsPayment() }.mapNotNull { it.first.txid }.toSet()
    val operationPayment = parsed.mapNotNull { (entry, _) ->
        val txid = entry.txid?.takeIf { it in payments } ?: return@mapNotNull null
        entry.operationId?.let { it to txid }
    }.toMap()
    // What each event the table sent carries, as its "sending" line says, so the relays'
    // answers to it can name it too.
    val sent = parsed.filter { it.first.event == "envelope.prepared" }
        .mapNotNull { (entry, fields) -> entry.nostrEventId?.let { id -> fields.child("protocol")?.messageName()?.let { id to it } } }.toMap()
    val balances = mutableMapOf<String, Long>()
    val top = mutableListOf<Any>() // Draft, PaymentDrafts or RoundtableLogRow.Run
    val groups = mutableMapOf<String, PaymentDrafts>()
    var run: String? = null
    for ((entry, fields) in parsed) {
        if (entry.runId != run && entry.runId.isNotEmpty()) {
            run = entry.runId
            val started = parsed.firstOrNull { it.first.runId == run && it.first.event == "app.started" }?.second
            top += RoundtableLogRow.Run("run:$run", entry.runId, started?.text("build"), started?.text("network"), entry.timestampUnixMs)
        }
        // The courier's own note that it queued an event says less than the line written when
        // the message was built. Where that line is here, the note is left out.
        if (entry.event == "envelope.prepared" && entry.nostrEventId in sent && fields.child("protocol")?.messageName() == null) continue
        val table = entry.tableContext.orEmpty()
        val draft = entry.draft(fields, balances[table], sent[entry.nostrEventId])
        if (entry.event == "balance.observed") balances[table] = (fields.long("confirmed_sat") ?: 0) + (fields.long("pending_sat") ?: 0)
        val payment = entry.txid?.takeIf { it in payments }
            ?: entry.operationId?.takeIf { entry.event == "balance.observed" }?.let(operationPayment::get)
        if (payment == null) fold(top, draft)
        else fold(groups.getOrPut(payment) { PaymentDrafts(payment).also(top::add) }.rows, draft)
    }
    return top.map { row ->
        when (row) {
            is Draft -> RoundtableLogRow.Line(row.line())
            is PaymentDrafts -> row.group()
            else -> row as RoundtableLogRow
        }
    }
}

/** How many rows back a repeat may reach. A repeating line stays at the bottom, as in a console. */
private const val FOLD_WINDOW = 6

private fun fold(rows: MutableList<Any>, next: Draft) {
    val key = next.foldKey
    if (key != null) {
        for (index in rows.lastIndex downTo maxOf(0, rows.size - FOLD_WINDOW)) {
            val earlier = rows[index] as? Draft ?: continue
            if (earlier.foldKey != key) continue
            rows.removeAt(index)
            rows += next.copy(weight = earlier.weight + next.weight, keys = earlier.keys + next.keys,
                level = maxOf(earlier.level, next.level), places = (earlier.places + next.places).distinct())
            return
        }
    }
    rows += next
}

private class PaymentDrafts(val txid: String) { val rows = mutableListOf<Any>() }

private fun PaymentDrafts.group(): RoundtableLogRow.Group {
    val children = rows.map { it as Draft }
    val lines = children.map(Draft::line)
    val first = children.first()
    val last = children.last()
    val settled = children.lastOrNull { it.entry.event.startsWith("transaction.") && it.entry.event != "transaction.broadcast.started" && it.entry.event != "transaction.submission_acknowledged" }
    val state = children.lastOrNull { it.entry.event.startsWith("signing.state") }
    val summary = settled?.let { draft ->
        val change = draft.fields.long("balance_change_sat")
        val fee = draft.fields.long("fee_sat")
        listOfNotNull(change?.let(::signedSats), fee?.let { "fee ${plainNumber(it)}" },
            if (draft.entry.event == "transaction.confirmed") "confirmed" else "unconfirmed").joinToString(" · ")
    } ?: state?.line()?.detail.orEmpty()
    val span = last.entry.timestampUnixMs - first.entry.timestampUnixMs
    val header = RoundtableLogLine(
        key = "payment:$txid", timestampUnixMs = first.entry.timestampUnixMs, timestamp = first.entry.timestamp,
        source = RoundtableLogSource.SIGNING,
        level = children.maxOf { it.level }, message = "payment ${shortId(txid)}",
        detail = listOf(summary, if (lines.size == 1) "1 line" else "${lines.size} lines").filter(String::isNotEmpty).joinToString(" · "),
        elapsed = if (children.size > 1) duration(span.toLong()) else "",
        fields = listOfNotNull(RoundtableLogField("txid", txid), first.entry.scheme?.let { RoundtableLogField("scheme", it) },
            first.entry.tableContext?.let { RoundtableLogField("table", it) }),
        entryKeys = children.flatMap { it.keys },
    )
    return RoundtableLogRow.Group("payment:$txid", header, lines)
}

/** A line before folding: what one entry says, and what it may be folded with. */
private data class Draft(
    val entry: RoundtableDeveloperLogEntry,
    val fields: JsonObject,
    val level: RoundtableDeveloperLogLevel,
    val message: String,
    val detail: String = "",
    val elapsed: String = "",
    /** Lines with the same key fold together. Null: this line always stands alone. */
    val foldKey: String? = null,
    /** What this entry adds to the folded count. */
    val weight: Int = 1,
    /** What the folded line says in place of [message]. */
    val foldedMessage: String? = null,
    /** Servers named by the entries folded in, for the folded line's detail. */
    val places: List<String> = emptyList(),
    val keys: List<String> = listOf(entry.key),
) {
    fun line(): RoundtableLogLine {
        val folded = keys.size > 1
        return RoundtableLogLine(
            key = entry.key, timestampUnixMs = entry.timestampUnixMs, timestamp = entry.timestamp,
            source = entry.category.source, level = level,
            message = if (folded) foldedMessage ?: message else message,
            detail = if (folded && places.size > 1) places.joinToString(", ") else detail,
            elapsed = elapsed, count = if (folded) maxOf(weight, 1) else 1,
            fields = entry.consoleFields(fields), entryKeys = keys, nostrEventId = entry.nostrEventId,
        )
    }
}

private fun RoundtableDeveloperLogEntry.signsPayment(): Boolean =
    category == RoundtableDeveloperLogCategory.ROUNDTABLE_SIGNING || event.startsWith("payment.") ||
        event.startsWith("musig2.") || event.startsWith("frost.")

private fun RoundtableDeveloperLogEntry.fieldsObject(): JsonObject =
    runCatching { Json.parseToJsonElement(fieldsJson) as? JsonObject }.getOrNull() ?: JsonObject(emptyMap())

private fun JsonObject.text(key: String): String? = (this[key] as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content
private fun JsonObject.long(key: String): Long? = text(key)?.toLongOrNull()
private fun JsonObject.flag(key: String): Boolean? = text(key)?.toBooleanStrictOrNull()
private fun JsonObject.child(key: String): JsonObject? = this[key] as? JsonObject

/** `12345` as `12,345`. */
internal fun plainNumber(value: Long): String {
    val digits = (if (value < 0) -value else value).toString().reversed().chunked(3).joinToString(",").reversed()
    return if (value < 0) "−$digits" else digits
}

private fun signedSats(value: Long): String = (if (value > 0) "+" else "") + plainNumber(value) + " sats"

/** The start and end of a long identifier, enough to recognise it. */
internal fun shortId(value: String): String = if (value.length > 16) value.take(8) + "…" + value.takeLast(4) else value

internal fun duration(milliseconds: Long): String = when {
    milliseconds < 1_000 -> "$milliseconds ms"
    milliseconds < 120_000 -> {
        val hundredths = (milliseconds + 5) / 10
        val fraction = (hundredths % 100).toString().padStart(2, '0')
        when {
            milliseconds < 10_000 -> "${hundredths / 100}.$fraction s"
            fraction[0] == '0' -> "${hundredths / 100} s"
            else -> "${hundredths / 100}.${fraction.take(1)} s"
        }
    }
    else -> "${milliseconds / 60_000} min ${(milliseconds % 60_000) / 1_000} s"
}

/** A server as a person names it: its host. A hashed endpoint keeps the start of its hash. */
fun serverName(endpoint: String?): String? {
    if (endpoint.isNullOrBlank()) return null
    if (endpoint.startsWith("opaque:")) return "server " + endpoint.substringAfterLast(':').take(6)
    return endpoint.substringAfter("://").substringBefore('/').substringBefore('?').ifEmpty { endpoint }
}

private val WORDS = mapOf(
    "formation.approve" to "setup approval", "formation.reject" to "setup rejection", "formation.retry" to "setup retry",
    "payment.prepare" to "payment preparation", "payment.prepare_replacement" to "replacement preparation",
    "payment.approve" to "approval", "payment.review" to "payment review", "payment.open" to "payment open",
    "payment.decline" to "decline", "wallet.scan" to "wallet scan", "wallet.refresh" to "wallet refresh",
    "wallet.sync" to "wallet sync", "wallet.recovery_scan" to "recovery scan", "wallet.record_broadcast" to "wallet listing",
    "chain.refresh" to "chain refresh", "backend.health" to "Electrum check", "backend.connect" to "Electrum connection",
    "backend.request" to "Electrum request", "transaction.broadcast" to "broadcast", "broadcast.review" to "broadcast check",
    "command.execute" to "command", "command.preflight" to "command check", "musig2.attempt" to "MuSig2 round",
    "frost.attempt" to "FROST round", "signing_data.record" to "signing record", "execution.refresh" to "refresh",
)
private val OUTCOMES = mapOf("started" to "started", "completed" to "finished", "failed" to "failed", "refused" to "refused",
    "canceled" to "cancelled",
    "deferred" to "put off", "pending" to "started", "observed" to "seen", "unavailable" to "unavailable", "unknown" to "outcome unknown")
/** What a finished operation reads as, when a plain "… finished" would say less. */
private val DONE = mapOf(
    "formation.approve" to "you approved the setup", "formation.reject" to "you rejected the setup",
    "payment.prepare" to "payment prepared", "payment.prepare_replacement" to "replacement prepared",
    "payment.approve" to "you approved", "payment.decline" to "you declined", "payment.open" to "payment opened",
    "payment.review" to "payment reviewed", "wallet.record_broadcast" to "payment listed in the wallet",
    "backend.health" to "Electrum ready", "backend.connect" to "Electrum connected",
)

/** A table message's kind as a person says it. */
private fun JsonObject.messageName(): String? = when (text("payload")) {
    "proposal" -> "proposal"
    "proposal_update" -> "proposal update"
    "approval" -> "approval"
    "manifest_fragment" -> "manifest part"
    "nonce_offer" -> "nonce offer"
    "checkpoint" -> "Tally checkpoint"
    "signing" -> "signing message"
    else -> null
}

/** The public facts recorded about a table message: who wrote it, and its sizes and counts. */
private fun JsonObject.messageFacts(from: Boolean): String = listOfNotNull(
    long("author_seat")?.let { if (from) "from seat $it" else "seat $it" },
    long("psbt_bytes")?.let { "PSBT ${plainNumber(it)} bytes" },
    long("memo_bytes")?.takeIf { it > 0 }?.let { "memo ${plainNumber(it)} bytes" },
    text("replaces_txid")?.let { "replaces ${shortId(it)}" },
    long("declines")?.let { if (it == 1L) "1 decline" else "$it declines" },
    long("signature_groups")?.let { if (it == 1L) "1 signature group" else "$it signature groups" },
    long("nonces")?.let { if (it == 1L) "1 nonce" else "${plainNumber(it)} nonces" },
    long("fragment_index")?.let { "part $it" },
    long("object_bytes")?.let { "of ${plainNumber(it)} bytes" },
).joinToString(" · ")

private fun RoundtableDeveloperLogEntry.draft(fields: JsonObject, previousBalance: Long?, sentName: String? = null): Draft {
    // The journal keeps a server's host beside the opaque reference to its exact address.
    val server = fields.text("server") ?: serverName(endpoint)
    val reason = fields.text("reason_code") ?: fields.text("failure_code") ?: fields.text("failure_kind")
    val took = fields.long("elapsed_ms")?.let(::duration).orEmpty()
    fun say(message: String, detail: String? = null, elapsed: String = took, foldKey: String? = null, weight: Int = 1,
        folded: String? = null) = Draft(this, fields, level, message, detail.orEmpty(), elapsed, foldKey, weight, folded,
        listOfNotNull(server))
    fun parts(vararg values: String?) = values.filterNot { it.isNullOrEmpty() }.joinToString(" · ")
    return when (event) {
        "journal.started" -> say("log opened",
            if (fields.flag("previous_unclean_end") == true) "the previous run did not shut down cleanly" else "the previous run ended cleanly")
        // How a run ends whenever its tab is reloaded or closed: a note, not a fault.
        "journal.unclean_end" -> say("the previous run ended without shutting down", parts("as a reloaded or closed tab does",
            "its last lines may be missing".takeIf { fields.flag("queued_records_may_be_missing") == true }))
        "journal.stopped" -> say("log closed")
        "journal.loss" -> say("log lines were lost", fields.long("queue_drops")?.let { "${plainNumber(it)} dropped" })
        "journal.persistence_recovered" -> say("log saving recovered")
        "capture.changed" -> say("socket traffic recording changed")
        "capture.expired" -> say("socket traffic recording ended")
        "diagnostic.repeated" -> say("the same failure repeated", parts(fields.long("count")?.let { "${plainNumber(it)} times" }, reason))
        "diagnostic.recovered" -> say("recovered after repeated failures")
        "app.started" -> say("RoundTable started", parts(fields.text("build")?.let { "build $it" }, fields.text("network")))
        "app.foreground" -> say("tab came to the front")
        "app.background" -> say("tab went to the background")
        "app.shutdown" -> say("RoundTable stopped")
        "faucet.requested" -> say("asked the Mutinynet faucet" + (fields.long("amount_sat")?.let { " for ${plainNumber(it)} sats" } ?: ""),
            fields.long("relays_accepted")?.let { accepted -> "accepted by $accepted of ${fields.long("relays_total") ?: accepted} relays" })
        // The request went out and no relay said it had it in time. Relays answer late, and the
        // coins arriving is the faucet's only reply, so this is not a request that failed.
        "faucet.unanswered" -> say("asked the Mutinynet faucet" + (fields.long("amount_sat")?.let { " for ${plainNumber(it)} sats" } ?: ""),
            parts("no relay answered in time", fields.long("relays_refused")?.takeIf { it > 0 }?.let { "$it refused" },
                "asks again at the next start if no coins arrive"))
        "faucet.unsent" -> say("the Mutinynet faucet was not asked", fields.long("relays_refused").let { refused ->
            val total = fields.long("relays_total")
            when {
                // A line written before the relays' answers were told apart.
                refused == null -> "no relay accepted the request"
                refused == 0L -> "no relay could be reached"
                refused == total -> "refused by every relay"
                else -> "refused by $refused of ${total ?: refused} relays, the others could not be reached"
            }
        })
        "worker.queued", "worker.started", "worker.completed", "worker.deferred", "worker.failed" -> {
            val worker = (fields.text("worker_loop")?.removeSuffix("-work")
                ?: summary.substringAfter(" · ", "").removeSuffix(" work").removeSuffix(" loop").lowercase()).ifEmpty { "background" }
            val step = event.substringAfter('.')
            when (step) {
                "failed" -> say("$worker worker failed", reason)
                "deferred" -> say("$worker worker put off", reason)
                else -> say("$worker worker ${if (step == "completed") "finished" else step}", foldKey = "worker:$tableContext:$worker",
                    weight = if (step == "started") 1 else 0, folded = "$worker worker ran")
            }
        }
        "connection.started" -> say("connecting", server)
        "connection.connected" -> say("connected", server)
        "connection.failed" -> say("connection failed", parts(server, reason))
        "connection.read_failed" -> say("connection dropped", parts(server, "read failed", reason.takeUnless { it == "read" }))
        "nostr.socket_written" -> say("${fields.text("message") ?: "message"} sent", parts(server, fields.long("bytes")?.let { "${plainNumber(it)} bytes" }),
            foldKey = "sent:${fields.text("message")}")
        "nostr.reply_observed" -> say("${fields.text("message") ?: "reply"} reply", server, foldKey = "reply:${fields.text("message")}")
        "nostr.message_validated" -> say("${fields.text("message") ?: "message"} received", server, foldKey = "received:${fields.text("message")}")
        "nostr.message_rejected" -> say("relay message rejected", parts(server, reason))
        "nostr.socket_write_failed" -> say("send failed", parts(server, reason))
        "envelope.prepared", "envelope.authenticated" -> {
            val protocol = fields.child("protocol")
            val name = protocol?.messageName()
            val incoming = event == "envelope.authenticated"
            val id = nostrEventId?.let(::shortId)
            when {
                // A post saved before this run and still owed to a relay. Only its encrypted bytes
                // were saved, so the engine cannot say what kind of message it carries.
                name == null && !incoming && protocol?.text("reason") == "durable_outbox_replay" ->
                    say("sending a message saved before this run", id, foldKey = "replayed")
                name == null -> say(if (incoming) "message received" else "message prepared", id,
                    foldKey = if (incoming) "authenticated" else "prepared")
                incoming -> say("received $name", parts(protocol.messageFacts(from = true), id))
                // A message that has already gone out or come in under another envelope.
                protocol?.text("reason") == "envelope_sent_again" -> say("re-sending $name", parts(protocol.messageFacts(from = false), id))
                else -> say("sending $name", parts(protocol.messageFacts(from = false), id))
            }
        }
        "delivery.batch_committed" -> say("received messages saved", foldKey = "committed")
        "publication.attempted" -> say("publishing ${shortId(nostrEventId.orEmpty())}", server, foldKey = "publishing:$nostrEventId")
        "publication.ack_ignored" -> say("relay reply ignored", parts(server, reason))
        "authentication.ack_applied" -> say("relay sign-in accepted", server)
        "publication.ack_applied" -> {
            val delivery = fields.child("protocol")?.child("delivery")
            val accepted = delivery?.long("accepted")
            val total = delivery?.long("total")
            val relays = if (accepted != null && total != null) "$accepted of $total relays" else null
            if (outcome == "refused" || fields.child("protocol")?.flag("accepted") == false)
                say("relay refused ${shortId(nostrEventId.orEmpty())}", parts(server, reason, relays?.let { "accepted by $it" }))
            else say(listOfNotNull("published", sentName ?: fields.child("protocol")?.messageName(), shortId(nostrEventId.orEmpty())).joinToString(" "),
                relays?.let { "accepted by $it" } ?: server, foldKey = "published:$nostrEventId").let { it.copy(places = emptyList()) }
        }
        "balance.observed" -> {
            val confirmed = fields.long("confirmed_sat") ?: 0
            val pending = fields.long("pending_sat") ?: 0
            val total = confirmed + pending
            val where = when {
                pending != 0L && confirmed != 0L -> "${plainNumber(confirmed)} confirmed · ${plainNumber(pending)} pending"
                pending != 0L -> "pending"
                fields.flag("initial_observation") == true -> "first look"
                else -> "confirmed"
            }
            val text = if (previousBalance != null && previousBalance != total) "balance ${plainNumber(previousBalance)} → ${plainNumber(total)} sats"
                else "balance ${plainNumber(total)} sats"
            say(text, where, foldKey = "balance:$tableContext:$total:$where")
        }
        "transaction.unconfirmed", "transaction.confirmed" -> {
            val change = fields.long("balance_change_sat") ?: 0
            val confirmed = event == "transaction.confirmed"
            val verb = when {
                confirmed -> "confirmed"
                change >= 0 -> "received"
                else -> "sent"
            }
            say("$verb ${signedSats(change)}", parts(txid?.let(::shortId), fields.long("fee_sat")?.let { "fee ${plainNumber(it)}" },
                "unconfirmed".takeUnless { confirmed }))
        }
        "formation.state_observed", "formation.state_changed" -> {
            val state = fields.child("state")
            val before = fields.child("previous")?.text("stage")
            val stage = state?.text("stage") ?: "state unknown"
            val seats = state?.long("claimed_seats")?.let { "seats $it/${state.long("required_seats") ?: "?"}" }
            val approvals = state?.long("approvals")?.let { "approvals $it/${state.long("required_seats") ?: "?"}" }
            val detail = parts(seats, approvals, "certified".takeIf { state?.flag("certified") == true })
            when {
                event == "formation.state_observed" -> say("setup is at $stage", detail, foldKey = "formation:$tableContext:$stage:$detail")
                before != null && before != stage -> say("$before → $stage", detail)
                else -> say(stage, detail, foldKey = "formation:$tableContext:$stage:$detail")
            }
        }
        "signing.state_observed", "signing.state_changed" -> {
            val state = fields.child("state")
            val before = fields.child("previous")
            // "Unknown" is the engine's name for a payment it has not placed yet. It is not a stage to read.
            val phase = state?.text("phase")?.takeUnless { it == "Unknown" }
            val earlier = before?.text("phase")?.takeUnless { it == "Unknown" }
            fun scheme(of: JsonObject?) = (of?.child("musig2") ?: of?.child("frost"))?.text("state")?.replace('_', ' ')
            fun signatures(of: JsonObject?) = of?.long("signatures")?.let { "$it/${of.long("threshold") ?: "?"}" }
            val standing = parts(signatures(state)?.let { "signatures $it" }, scheme(state))
            when {
                event == "signing.state_observed" -> say(if (phase == null) "payment seen" else "payment is at $phase", standing)
                phase != null && earlier != null && phase != earlier -> say("$earlier → $phase", standing)
                else -> {
                    // The stage did not move. Say what did, or fold the line into the one before it.
                    fun moved(name: String, from: String?, to: String?) = if (from != null && to != null && from != to) "$name $from → $to" else null
                    val changes = parts(
                        moved("signatures", signatures(before), signatures(state)),
                        scheme(state)?.takeIf { it != scheme(before) && scheme(before) != null }?.let { "${scheme(before)} → $it" },
                        moved("nonces", before?.text("nonce_seats"), state?.text("nonce_seats")),
                        moved("partial signatures", before?.text("partial_seats"), state?.text("partial_seats")))
                    val name = phase ?: earlier ?: "payment"
                    if (changes.isNotEmpty()) say(name, changes) else say(name, standing, foldKey = "signing:$txid:$name:$standing")
                }
            }
        }
        "transaction.submission_acknowledged" -> say("broadcast accepted", parts(server, reason.takeUnless { it == "accepted" }))
        "signing_data.record_refused" -> say("signing record refused", reason)
        else -> {
            val result = outcome ?: event.substringAfterLast('.')
            val work = fields.text("operation") ?: event.removeSuffix(".$result")
            val name = WORDS[work] ?: work.replace('.', ' ').replace('_', ' ')
            val note = reason ?: fields.text("reason")?.takeUnless { it == "accepted" || it == "listed" }
            when {
                work.endsWith(".attempt") && result == "pending" -> say("$name started",
                    fields.long("limit_ms")?.let { "must finish within ${duration(it)}" }, elapsed = "")
                work.endsWith(".attempt") && result == "completed" -> say("$name finished",
                    parts(fields.text("attempt_steps")?.let { "${it.trim().split(' ').size} steps" }, fields.text("attempt_ending")?.takeUnless { it == "finished" }))
                work == "payment.approve" && result == "completed" -> say(DONE.getValue(work),
                    "signature saved".takeIf { fields.flag("approval_saved") == true })
                work == "wallet.scan" && result == "completed" -> say("wallet scan finished", parts(
                    fields.text("mode")?.replace('_', ' '), fields.child("sync")?.long("tip_height")?.let { "tip ${plainNumber(it)}" },
                    fields.child("sync")?.long("wallet_transactions")?.let { if (it == 1L) "1 transaction" else "${plainNumber(it)} transactions" }))
                result == "completed" && work in DONE -> say(DONE.getValue(work), parts(server.takeIf { work.startsWith("backend.") }, note))
                else -> say("$name ${OUTCOMES[result] ?: result}", parts(server.takeIf { category == RoundtableDeveloperLogCategory.BITCOIN_BACKEND }, note),
                    foldKey = "$work:$result:$tableContext".takeIf { level.verbose })
            }
        }
    }
}

private val HIDDEN_FIELDS = setOf("content_withheld", "privacy_policy")

/** What opening a line shows: the event's own name, what it recorded, then what it belongs to. */
private fun RoundtableDeveloperLogEntry.consoleFields(fields: JsonObject): List<RoundtableLogField> = buildList {
    add(RoundtableLogField("event", event))
    fun walk(prefix: String, element: JsonElement, depth: Int) {
        when (element) {
            // What the protocol owner recorded is listed under its own names, without a "protocol." in front of each.
            is JsonObject -> if (depth < 3) element.forEach { (key, value) ->
                if (key !in HIDDEN_FIELDS) walk(if (prefix.isEmpty() || prefix == "protocol") key else "$prefix.$key", value, depth + 1)
            }
                else add(RoundtableLogField(prefix, element.toString()))
            is JsonArray -> add(RoundtableLogField(prefix, element.joinToString(", ") { (it as? JsonPrimitive)?.content ?: it.toString() }))
            is JsonNull -> Unit
            is JsonPrimitive -> when (prefix) {
                // The steps of a signing round, each with the millisecond it began.
                "attempt_steps" -> element.content.trim().split(' ').forEach { step ->
                    add(RoundtableLogField(step.substringBefore('@'), step.substringAfter('@', "").toLongOrNull()?.let { "${plainNumber(it)} ms" } ?: step))
                }
                "operation", "txid", "endpoint", "server" -> Unit
                else -> add(RoundtableLogField(prefix, element.content))
            }
        }
    }
    walk("", fields, 0)
    tableContext?.let { add(RoundtableLogField("table", it)) }
    txid?.let { add(RoundtableLogField("txid", it)) }
    nostrEventId?.let { add(RoundtableLogField("nostr event", it)) }
    signingSessionId?.let { add(RoundtableLogField("signing session", it)) }
    formationCandidateId?.let { add(RoundtableLogField("setup candidate", it)) }
    (fields.text("server") ?: endpoint)?.let { add(RoundtableLogField("server", it)) }
    scheme?.let { add(RoundtableLogField("scheme", it)) }
    operationId?.let { add(RoundtableLogField("operation", it)) }
    rootOperationId?.takeIf { it != operationId }?.let { add(RoundtableLogField("root operation", it)) }
    evidence?.let { add(RoundtableLogField("evidence", it)) }
    add(RoundtableLogField("level", level.label))
    add(RoundtableLogField("run · sequence", "$runId · $sequence"))
    if (truncatedFields.isNotEmpty()) add(RoundtableLogField("shortened", truncatedFields.joinToString()))
}

private fun RoundtableLogLine.text(): String = listOf(timestamp.ifEmpty { timestampUnixMs.toString() }, level.label.padEnd(5),
    source.label.padEnd(9), listOf(message, detail).filter(String::isNotEmpty).joinToString("  "), elapsed,
    if (count > 1) "×$count" else "").filter(String::isNotEmpty).joinToString(" ")

/** The console as text for pasting: one line each, a payment's lines indented under it. Times are UTC. */
fun developerLogConsoleText(
    entries: List<RoundtableDeveloperLogEntry>,
    levels: Set<RoundtableDeveloperLogLevel> = RoundtableDeveloperLogLevel.entries.toSet(),
): String = developerLogConsole(entries, levels).flatMap { row ->
    when (row) {
        is RoundtableLogRow.Run -> listOf(listOfNotNull("--- RoundTable", row.build, row.network, "run ${row.runId}", "---").joinToString(" "))
        is RoundtableLogRow.Line -> listOf(row.line.text())
        is RoundtableLogRow.Group -> listOf(row.header.text()) + row.children.map { "  " + it.text() }
    }
}.joinToString("\n")

/** One entry as its line reads, without the run heading. */
fun developerLogLineText(entry: RoundtableDeveloperLogEntry): String =
    developerLogConsole(listOf(entry)).filterIsInstance<RoundtableLogRow.Line>().joinToString("\n") { it.line.text() }

private val PRETTY = Json { prettyPrint = true }

/** One entry as the journal holds it, with its recorded fields as JSON and not as a string of JSON. */
fun developerLogEntryJson(entry: RoundtableDeveloperLogEntry): String {
    val values = linkedMapOf<String, JsonElement>()
    fun put(key: String, value: String?) { if (!value.isNullOrEmpty()) values[key] = JsonPrimitive(value) }
    put("time", entry.timestamp.ifEmpty { entry.timestampUnixMs.toString() })
    put("level", entry.level.label)
    put("category", entry.category.code)
    put("event", entry.event)
    put("outcome", entry.outcome)
    put("evidence", entry.evidence)
    put("table", entry.tableContext)
    put("txid", entry.txid)
    put("nostr_event", entry.nostrEventId)
    put("signing_session", entry.signingSessionId)
    put("formation_candidate", entry.formationCandidateId)
    put("server", entry.endpoint)
    put("scheme", entry.scheme)
    put("operation", entry.operationId)
    put("parent_operation", entry.parentOperationId)
    put("root_operation", entry.rootOperationId)
    put("run", entry.runId)
    values["sequence"] = JsonPrimitive(entry.sequence.toLong())
    values["fields"] = entry.fieldsObject()
    return PRETTY.encodeToString(JsonElement.serializer(), JsonObject(values))
}


/** JSON laid out one field to a line, for reading; text that is not JSON is returned as it is. */
fun developerLogReadableJson(text: String): String =
    runCatching { PRETTY.encodeToString(JsonElement.serializer(), Json.parseToJsonElement(text)) }.getOrDefault(text)
