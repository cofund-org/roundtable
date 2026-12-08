/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.engine

// The binding's plain functions that the shared host calls by name, for the browser: direct,
// blocking calls to the engine in the same worker. The worker script puts the engine's calls on
// `globalThis.roundtableEngine`. A refusal arrives as "Category|detail" and is raised as the binding's
// own failure type.

private fun jsRecognizeTableHome(home: String): Int = js("globalThis.roundtableEngine.recognizeTableHome(home)")
private fun jsRecoveryWalletId(custody: Int, file: Int, network: String): String = js("globalThis.roundtableEngine.recoveryWalletId(custody, file, network)")
private fun jsBindWalletRegistry(home: String, registry: String): Unit = js("globalThis.roundtableEngine.bindWalletRegistry(home, registry)")
private fun jsNetworkChanged(): Unit = js("globalThis.roundtableEngine.networkChanged()")
private fun jsFrostAvailable(): Boolean = js("globalThis.roundtableEngine.frostAvailable()")
private fun jsTallyPreview(): Boolean = js("globalThis.roundtableEngine.tallyPreview()")
private fun jsMintCustodyWithWords(): JsAny = js("globalThis.roundtableEngine.mintCustodyWithWords()")
private fun jsCustodyFromWords(words: JsAny): JsAny = js("globalThis.roundtableEngine.custodyFromWords(words)")
private fun jsSpoolInvitation(source: Int, destination: Int): Double = js("globalThis.roundtableEngine.spoolInvitation(source, destination)")
private fun jsMutinynetAirdropRequest(address: String): JsAny = js("globalThis.roundtableEngine.mutinynetAirdropRequest(address)")
private fun jsRecentRelayMessage(id: String): String? = js("globalThis.roundtableEngine.recentRelayMessage(id) ?? null")
private fun jsDepositCustody(bytes: JsAny): Int = js("globalThis.roundtableEngine.depositCustody(bytes)")
private fun jsDepositFile(bytes: JsAny): Int = js("globalThis.roundtableEngine.depositFile(bytes)")
private fun jsCreateFile(): Int = js("globalThis.roundtableEngine.createFile()")
private fun jsTakeFile(handle: Int): JsAny = js("globalThis.roundtableEngine.takeFile(handle)")
private fun jsRelease(handle: Int): Unit = js("globalThis.roundtableEngine.release(handle)")
private fun jsString(text: String): JsAny = js("text")
private fun valueAt(array: JsAny, index: Int): JsAny = js("array[index]")

private fun newArray(): JsAny = js("[]")
private fun push(array: JsAny, value: JsAny): Unit = js("{ array.push(value); }")
private fun newBytes(size: Int): JsAny = js("new Uint8Array(size)")
private fun setByte(array: JsAny, index: Int, value: Int): Unit = js("{ array[index] = value; }")
private fun byteAt(array: JsAny, index: Int): Int = js("array[index]")
internal fun stringAt(array: JsAny, index: Int): String = js("array[index]")
private fun numberAt(array: JsAny, index: Int): Double = js("array[index]")
internal fun lengthOf(array: JsAny): Int = js("array.length")

internal fun ByteArray.toJsBytes(): JsAny = newBytes(size).also { array -> forEachIndexed { index, byte -> setByte(array, index, byte.toInt() and 0xff) } }
internal fun JsAny.toKotlinBytes(): ByteArray = ByteArray(lengthOf(this)) { byteAt(this, it).toByte() }

private inline fun <T> engine(call: () -> T): T = engineCall(call)

/** What a table's engine folder holds, as the engine itself recognises it. */
fun browserTableRecognizeTableHome(homeDirectory: String): BrowserTableTableHome =
    when (engine { jsRecognizeTableHome(homeDirectory) }) { 0 -> BrowserTableTableHome.EMPTY; 1 -> BrowserTableTableHome.UNCOMMITTED; else -> BrowserTableTableHome.TABLE }

fun browserRecoveryWalletId(custody: Int, file: Int, expectedNetwork: BrowserNetwork): String = engine { jsRecoveryWalletId(custody, file, expectedNetwork.name) }

fun browserTableBindWalletRegistry(homeDirectory: String, registryDirectory: String) = engine { jsBindWalletRegistry(homeDirectory, registryDirectory) }

/** The network changed under the engine's connections. */
fun browserNetworkChanged() = jsNetworkChanged()

/** Whether this engine creates Tally research-preview signing profiles. */
fun browserTableTallyPreview(): Boolean = jsTallyPreview()

/** Whether this engine was built with FROST tables. */
fun browserTableFrostAvailable(): Boolean = jsFrostAvailable()

class BrowserTableSoftwareCustodyMint internal constructor(val blob: ByteArray, val words: List<String>)

/** New software custody and the words that restore it. */
fun browserTableMintSoftwareCustody(): BrowserTableSoftwareCustodyMint {
    val minted = engine { jsMintCustodyWithWords() }
    return BrowserTableSoftwareCustodyMint(valueAt(minted, 0).toKotlinBytes(), List(lengthOf(minted) - 1) { stringAt(minted, it + 1) })
}

/** The custody a set of words restores. */
fun browserTableSoftwareCustodyFromWords(words: List<String>): ByteArray {
    val given = newArray().also { array -> words.forEach { push(array, jsString(it)) } }
    return engine { jsCustodyFromWords(given) }.toKotlinBytes()
}

/** A request to the Mutinynet faucet: the relay frame to send, what it asks for, and the relays the faucet listens on. */
class BrowserMutinynetAirdropRequest internal constructor(val frame: String, val amountSats: Long, val relays: List<String>)

/** A new request for the faucet to pay [address]. Its sender is made here and never kept. */
fun browserMutinynetAirdropRequest(address: String): BrowserMutinynetAirdropRequest {
    val built = engine { jsMutinynetAirdropRequest(address) }
    return BrowserMutinynetAirdropRequest(stringAt(built, 0), numberAt(built, 1).toLong(), List(lengthOf(built) - 2) { stringAt(built, it + 2) })
}

/** The decrypted contents of the table message a relay event carried, if the engine still holds them in memory. */
fun browserRecentRelayMessage(eventId: String): String? = engine { jsRecentRelayMessage(eventId) }

/** Copy an invitation from one file handle into another, within the engine's bound. */
fun browserRoundtableSpoolInvitationAttachment(source: Int, destination: Int): ULong =
    engine { jsSpoolInvitation(source, destination) }.toULong()

// Host handles: what the browser passes where the native apps pass a file descriptor
// (`bitcoin_mdk_mobile::host_handles`). The host deposits bytes and gets a handle; the engine
// reads custody once, reads a deposited file, or writes once into an empty one.

/** Deposit custody for the one engine call that takes it. */
internal fun engineDepositCustody(bytes: ByteArray): Int = engine { jsDepositCustody(bytes.toJsBytes()) }
/** Deposit a file's bytes for the engine to read. */
internal fun engineDepositFile(bytes: ByteArray): Int = engine { jsDepositFile(bytes.toJsBytes()) }
/** An empty file for the engine to write once. */
internal fun engineCreateFile(): Int = engine { jsCreateFile() }
/** What the engine wrote into a file handle. */
internal fun engineTakeFile(handle: Int): ByteArray = engine { jsTakeFile(handle) }.toKotlinBytes()
/** Drop a handle and whatever it still holds. */
internal fun engineRelease(handle: Int) = jsRelease(handle)
