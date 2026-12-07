/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable

import java.io.IOException
import java.nio.file.DirectoryNotEmptyException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.NoSuchFileException
import kotlin.js.JsException

private fun jsStat(path: String): JsAny? = js("globalThis.roundtableHostFs.stat(path) ?? null")
private fun jsOpen(path: String, create: Boolean, createNew: Boolean, truncate: Boolean): Int =
    js("globalThis.roundtableHostFs.open(path, create, createNew, truncate)")
private fun jsClose(handle: Int): Unit = js("globalThis.roundtableHostFs.close(handle)")
private fun jsRead(handle: Int, length: Int, offset: Double): JsAny = js("globalThis.roundtableHostFs.read(handle, length, offset)")
private fun jsWrite(handle: Int, bytes: JsAny, offset: Double): Int = js("globalThis.roundtableHostFs.write(handle, bytes, offset)")
private fun jsSize(handle: Int): Double = js("globalThis.roundtableHostFs.size(handle)")
private fun jsFlush(handle: Int): Unit = js("globalThis.roundtableHostFs.flush(handle)")
private fun jsMkdir(path: String): Unit = js("globalThis.roundtableHostFs.mkdir(path)")
private fun jsRemove(path: String): Unit = js("globalThis.roundtableHostFs.remove(path)")
private fun jsRename(from: String, to: String, noReplace: Boolean): Unit = js("globalThis.roundtableHostFs.rename(from, to, noReplace)")
private fun jsList(path: String): JsAny = js("globalThis.roundtableHostFs.list(path)")
private fun jsLock(path: String): Int = js("globalThis.roundtableHostFs.lock(path)")
private fun jsUnlock(lock: Int): Unit = js("globalThis.roundtableHostFs.unlock(lock)")

private fun numberAt(values: JsAny, index: Int): Double = js("values[index]")
private fun stringAt(values: JsAny, index: Int): String = js("values[index]")
private fun lengthOf(values: JsAny): Int = js("values.length")
private fun newBytes(size: Int): JsAny = js("new Uint8Array(size)")
private fun setByte(array: JsAny, index: Int, value: Int): Unit = js("{ array[index] = value; }")
private fun byteAt(array: JsAny, index: Int): Int = js("array[index]")

/**
 * The host's files in the browser: the engine's file helper, reached by direct, blocking calls
 * in the engine's worker. The worker script puts the engine's calls on `globalThis.roundtableHostFs`.
 * The JVM file classes the shared host uses (`src/browser/kotlin/java`) are built on this.
 */
internal object HostFs {
    /** [id] is the entry's identity while this worker runs: it survives a rename and is never reused. */
    class Stat(val directory: Boolean, val size: Long, val modifiedMillis: Long, val id: Long)

    /** The helper's closed refusal, as the exception the JVM's file calls raise for it. */
    private inline fun <T> call(path: String, block: () -> T): T = try { block() } catch (refusal: JsException) {
        throw when (val reason = refusal.thrownValue?.toString()) {
            "NotFound" -> NoSuchFileException(path)
            "Exists" -> FileAlreadyExistsException(path)
            "NotEmpty" -> DirectoryNotEmptyException(path)
            else -> IOException("$path: ${reason ?: "file call failed"}")
        }
    }

    fun stat(path: String): Stat? = call(path) { jsStat(path) }?.let {
        Stat(numberAt(it, 0) == 1.0, numberAt(it, 1).toLong(), numberAt(it, 2).toLong(), numberAt(it, 3).toLong())
    }
    fun open(path: String, create: Boolean, createNew: Boolean, truncate: Boolean): Int =
        call(path) { jsOpen(path, create, createNew, truncate) }
    fun close(handle: Int) = jsClose(handle)
    fun read(handle: Int, length: Int, offset: Long): ByteArray {
        val bytes = call("open file") { jsRead(handle, length, offset.toDouble()) }
        return ByteArray(lengthOf(bytes)) { byteAt(bytes, it).toByte() }
    }
    fun write(handle: Int, bytes: ByteArray, from: Int, length: Int, offset: Long): Int {
        val array = newBytes(length)
        for (i in 0 until length) setByte(array, i, bytes[from + i].toInt() and 0xff)
        return call("open file") { jsWrite(handle, array, offset.toDouble()) }
    }
    fun size(handle: Int): Long = call("open file") { jsSize(handle) }.toLong()
    fun flush(handle: Int) = call("open file") { jsFlush(handle) }
    fun mkdir(path: String) = call(path) { jsMkdir(path) }
    fun remove(path: String) = call(path) { jsRemove(path) }
    fun rename(from: String, to: String, noReplace: Boolean) = call(if (noReplace) to else from) { jsRename(from, to, noReplace) }
    /** Names in the folder with whether each is a folder, sorted by name. */
    fun list(path: String): List<Pair<String, Boolean>> {
        val entries = call(path) { jsList(path) }
        return List(lengthOf(entries)) { stringAt(entries, it).let { entry -> entry.drop(1) to entry.startsWith("d") } }
    }
    /** The exclusive lock on [path], or null while another holder has it. */
    fun lock(path: String): Int? = try { jsLock(path) } catch (refusal: JsException) {
        if (refusal.thrownValue?.toString() == "Busy") null else throw IOException("$path: ${refusal.thrownValue}")
    }
    fun unlock(lock: Int) = jsUnlock(lock)
}
