/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.web

/** Keeps one observed reconnect until the visible page can deliver it to its open wallet. */
internal class PageNetworkRecovery(
    initiallyOnline: Boolean,
    private val canForward: () -> Boolean,
    private val notifyHost: () -> Unit,
) {
    private enum class State { ONLINE, OFFLINE, RECOVERED }
    private var state = if (initiallyOnline) State.ONLINE else State.OFFLINE

    fun offline() {
        state = State.OFFLINE
    }

    fun online() {
        if (state != State.OFFLINE) return
        state = State.RECOVERED
        forwardIfReady()
    }

    fun forwardIfReady() {
        if (state == State.RECOVERED && canForward()) {
            state = State.ONLINE
            notifyHost()
        }
    }
}
