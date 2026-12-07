/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import org.roundtable.engine.BrowserTableRelayWakeListener
import org.roundtable.engine.BrowserTableRelayWakeSubscription

/** The native callback only enqueues a conflated hint. The consumer rechecks host eligibility. */
internal class RoundtableRelayWakeOwner(
    scope: CoroutineScope,
    private val signal: () -> Unit,
    install: (ULong, BrowserTableRelayWakeListener) -> AutoCloseable = { epoch, listener ->
        val subscription = BrowserTableRelayWakeSubscription(epoch, listener)
        AutoCloseable { try { subscription.unsubscribe() } finally { subscription.close() } }
    },
) : AutoCloseable {
    private val epoch = epochs.incrementAndGet().toULong()
    private val closed = AtomicBoolean()
    private val channel = Channel<ULong>(Channel.CONFLATED)
    private val consumer = scope.launch {
        var revision = 0uL
        for (next in channel) {
            if (!closed.get() && next > revision) { revision = next; runCatching { signal() } }
        }
    }
    private val listener = object : BrowserTableRelayWakeListener {
        override fun onRelayWork(ownerEpoch: ULong, revision: ULong) {
            if (!closed.get() && ownerEpoch == epoch) channel.trySend(revision)
        }
    }
    private val subscription = try { install(epoch, listener) }
        catch (failure: Exception) { closed.set(true); channel.close(); consumer.cancel(); throw failure }
    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        try { subscription.close() } finally { channel.close(); consumer.cancel() }
    }
    private companion object { val epochs = AtomicLong() }
}
