/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import kotlin.coroutines.resume
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import org.roundtable.engine.browserMutinynetAirdropRequest

// A new Mutinynet table's first coins. The Mutinynet faucet pays an address it is sent in an
// encrypted Nostr direct message, with no account (web/engine/src/faucet.rs builds the message).
// The founder's device sends one when the table's wallet first opens empty, so a new table has
// something to spend without anyone visiting the faucet. The faucet never answers: the coins
// arriving in the wallet is the only reply, and if none arrive the wallet is as it was.

/** One empty file per table this device has asked for, under `mutinynet-airdrop/`. */
internal class MutinynetAirdropStore(private val root: File) {
    fun asked(tableId: String): Boolean = Files.exists(file(tableId).toPath(), LinkOption.NOFOLLOW_LINKS)

    fun markAsked(tableId: String) {
        val path = file(tableId).toPath()
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return
        Files.write(path, "asked\n".toByteArray(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        Files.setPosixFilePermissions(path, PRIVATE)
    }

    private fun file(tableId: String): File {
        RecoveryKitStore.checkId(tableId)
        return File(root, tableId)
    }

    private companion object {
        private val PRIVATE = PosixFilePermissions.fromString("rw-------")
    }
}

/**
 * Send one frame to one relay and report what the relay did with it, as a word
 * [MutinynetAirdropAnswer.of] reads: `accepted` or `refused` for its `["OK", id, …]`,
 * `unanswered` when the frame was written and no answer came within [waitMs] or before the
 * socket closed, `unreached` when the socket never opened. The socket is closed either way.
 */
private fun jsSendToRelay(relay: String, frame: String, waitMs: Int, done: (String) -> Unit): Unit = js("{ let socket; let settled = false; let sent = false; const finish = (answer) => { if (settled) return; settled = true; clearTimeout(timer); try { socket.close(); } catch (_) {} done(answer); }; const silent = () => finish(sent ? 'unanswered' : 'unreached'); const timer = setTimeout(silent, waitMs); try { socket = new WebSocket(relay); } catch (_) { finish('unreached'); return; } socket.onopen = () => { try { socket.send(frame); sent = true; } catch (_) { finish('unreached'); } }; socket.onmessage = (message) => { try { const reply = JSON.parse(message.data); if (reply[0] === 'OK') finish(reply[2] === true ? 'accepted' : 'refused'); } catch (_) {} }; socket.onerror = silent; socket.onclose = silent; }")

private suspend fun sendToRelay(relay: String, frame: String): MutinynetAirdropAnswer = suspendCancellableCoroutine { waiting ->
    jsSendToRelay(relay, frame, MUTINYNET_AIRDROP_ANSWER_WAIT_MS) { answer ->
        if (waiting.isActive) waiting.resume(MutinynetAirdropAnswer.of(answer))
    }
}

/**
 * [store] is null on every network but Mutinynet, where this does nothing. [record] writes the
 * developer log's line: the table, the sats asked for, and what each of the relays did with the request.
 */
internal class MutinynetAirdrop(private val store: MutinynetAirdropStore?, private val scope: CoroutineScope,
    private val record: suspend (tableId: String, amountSats: Long, outcome: MutinynetAirdropOutcome) -> Unit = { _, _, _ -> }) {
    /** Tables already tried since the app started. A table whose request no relay is known to have is tried again at the next start. */
    private val tried = mutableSetOf<String>()

    /** Called with every table's state as it changes; asks at most once for a table. */
    fun consider(tableId: String, snapshot: RoundtableSnapshot) {
        val store = store ?: return
        val address = snapshot.mutinynetAirdropAddress(mutinynet = true) ?: return
        if (!tried.add(tableId)) return
        scope.launch {
            try {
                if (store.asked(tableId)) return@launch
                val request = browserMutinynetAirdropRequest(address)
                val answers = request.relays.map { relay ->
                    async {
                        // The note is kept as soon as any relay has the request, without waiting
                        // out a slower relay: the faucet reads it from there, and a page reloaded
                        // meanwhile must not ask a second time. A note that cannot be written
                        // here is written, or reported, below.
                        sendToRelay(relay, request.frame).also { answer ->
                            if (answer == MutinynetAirdropAnswer.ACCEPTED) runCatching { store.markAsked(tableId) }
                        }
                    }
                }.awaitAll()
                val outcome = MutinynetAirdropOutcome(answers)
                runCatching { record(tableId, request.amountSats, outcome) }
                if (outcome.asked) store.markAsked(tableId)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Throwable) {
                println("RoundTable host: the Mutinynet faucet was not asked (${failure::class.simpleName})")
            }
        }
    }
}
