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
 * Send one frame to one relay and report whether the relay accepted it (`["OK", id, true]`).
 * Anything else within ten seconds, or nothing, is a refusal. The socket is closed either way.
 */
private fun jsSendToRelay(relay: String, frame: String, done: (Boolean) -> Unit): Unit = js("{ let socket; let settled = false; const finish = (ok) => { if (settled) return; settled = true; clearTimeout(timer); try { socket.close(); } catch (_) {} done(ok); }; const timer = setTimeout(() => finish(false), 10000); try { socket = new WebSocket(relay); } catch (_) { finish(false); return; } socket.onopen = () => socket.send(frame); socket.onmessage = (message) => { try { const reply = JSON.parse(message.data); if (reply[0] === 'OK') finish(reply[2] === true); } catch (_) {} }; socket.onerror = () => finish(false); socket.onclose = () => finish(false); }")

private suspend fun sendToRelay(relay: String, frame: String): Boolean = suspendCancellableCoroutine { waiting ->
    jsSendToRelay(relay, frame) { accepted -> if (waiting.isActive) waiting.resume(accepted) }
}

/**
 * [store] is null on every network but Mutinynet, where this does nothing. [record] writes the
 * developer log's line: the table, the sats asked for, and how many of the relays took the request.
 */
internal class MutinynetAirdrop(private val store: MutinynetAirdropStore?, private val scope: CoroutineScope,
    private val record: suspend (tableId: String, amountSats: Long, accepted: Int, total: Int) -> Unit = { _, _, _, _ -> }) {
    /** Tables already tried since the app started. A table whose request no relay took is tried again at the next start. */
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
                val accepted = request.relays.map { relay -> async { sendToRelay(relay, request.frame) } }.awaitAll()
                // The note is kept once any relay has the request: the faucet reads it from there.
                if (accepted.any { it }) store.markAsked(tableId)
                runCatching { record(tableId, request.amountSats, accepted.count { it }, accepted.size) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Throwable) {
                println("RoundTable host: the Mutinynet faucet was not asked (${failure::class.simpleName})")
            }
        }
    }
}
