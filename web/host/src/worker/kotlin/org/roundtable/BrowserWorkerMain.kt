/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob

// The browser app's host program. It runs in the engine's worker, started by the worker's script
// once the engine is loaded and its calls are in place (`globalThis.roundtableEngine`, `roundtableHostFs`).
// The script also provides the two ends of the page's port and the app's settings:
//   globalThis.roundtableToPage(text)        send one message to the page
//   globalThis.roundtableFromPage = handler  set here; the script calls it with each page message
//   globalThis.roundtableSettings            { network, relays, electrum, formationRelays, debug }

private fun toPage(text: String): Unit = js("globalThis.roundtableToPage(text)")
private fun listen(handler: (String) -> Unit): Unit = js("{ globalThis.roundtableFromPage = handler; }")
private fun listenForResume(check: () -> String): Unit = js("{ globalThis.roundtableHostHealth = check; }")
private fun setting(name: String): String = js("String((globalThis.roundtableSettings || {})[name] ?? '')")

private fun registerHost(start: () -> Unit): Unit = js("{ globalThis.roundtableOpenHost = start; }")

fun main() = registerHost(::openHost)

private fun openHost() {
    val scope = CoroutineScope(SupervisorJob() + hostIoDispatcher)
    try {
        val network = RoundtableBitcoinNetwork.entries.firstOrNull { it.wireName == setting("network") }
            ?: error("The page named no known Bitcoin network")
        val host = BrowserHost(network, setting("relays"), setting("electrum"), setting("formationRelays").ifBlank { null }, scope,
            returningToProposal = setting("returningToProposal") == "true",
            // A page without a network named holds Post-quantum tables on Shrincsnet beside its own.
            shrincsnetElectrum = setting("shrincsnetElectrum").ifBlank { null })
        val bridge = BrowserPageBridge(host, scope, ::toPage, debug = setting("debug").isNotEmpty())
        listen(bridge::receive)
        bridge.start()
        listenForResume {
            val opening = host.opening.value
            when { opening.failed -> "failed"; opening.opened -> "open"; else -> "opening" }
        }
    } catch (failure: Throwable) {
        // The wallet's storage could not be opened (another tab may own it). The page shows that
        // the saved tables did not open; the reason goes to the worker's console.
        println("RoundTable host did not start: $failure")
        toPage(RoundtablePageWire.encode(RoundtableHostToPage.Opening(opened = false, failed = true)))
    }
}
