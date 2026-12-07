/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.TimeoutException
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.ensureActive

/** Private resources already captured by one factory call. A public label cannot
 * choose a path, change custody, replace a consent or create a session.
 */
internal class SessionLifecycleResources(originals: List<Any>) {
    private var originals: List<Any>? = originals
    fun live() = originals != null
    fun release() { originals = null }
}
internal class NativeSessionLifecycleCalls(private val beforeDelivery: (RoundtableEnvelopeResponseBody) -> Unit = {}) {
    internal class Call(val registry: NativeSessionLifecycleCalls,
        val call: RoundtableAppChannel.Call<SessionLifecycleResources>,
        val resources: SessionLifecycleResources, val caller: CoroutineContext) {
        var deliveryChecked = false
    }
    private fun hex(bytes: ByteArray) = bytes.joinToString("") { (it.toInt() and 255).toString(16).padStart(2,'0') }
    private val channel = RoundtableAppChannel<SessionLifecycleResources>(
        hex(ByteArray(32).also(SecureRandom()::nextBytes)),
        digest = { hex(MessageDigest.getInstance("SHA-256").digest(it)) }, reviewIsLive = { it.live() })
    @Synchronized fun admit(action: RoundtableSessionLifecycleAction, resources: SessionLifecycleResources,
        now: ULong, caller: CoroutineContext): Call = admit(resources, caller) { label ->
            RoundtableEnvelopeRequestBody.SessionLifecycle(action, label, now)
        }
    @Synchronized fun admit(action: RoundtableFactorySetupAction, resources: SessionLifecycleResources,
        caller: CoroutineContext): Call = admit(resources, caller) { label ->
            RoundtableEnvelopeRequestBody.FactorySetup(action, label)
        }
    private fun admit(resources: SessionLifecycleResources, caller: CoroutineContext,
        request: (String) -> RoundtableEnvelopeRequestBody): Call {
        caller.ensureActive()
        val pending = channel.admit(channel.issue(request(channel.reference(resources))))
        try {
            channel.start(pending) { check(it === resources) }
            return Call(this,pending,resources,caller)
        } catch (failure: Throwable) { channel.releaseAfterDrain(pending);throw failure }
    }
    @Synchronized fun finish(call: Call, body: RoundtableEnvelopeResponseBody, checkDelivery: () -> Unit = {}): RoundtableEnvelopeResponseBody {
        check(call.registry === this)
        if (!call.deliveryChecked) { call.deliveryChecked = true;beforeDelivery(body) }
        call.caller.ensureActive()
        check(call.resources.live())
        checkDelivery()
        return channel.accept(call.call,channel.response(call.call,body))
    }
    fun fail(call: Call, failure: Exception): Nothing {
        val fault = if (failure is TimeoutException)
            RoundtableOperationFailure.Execution(RoundtableExecutionStatus.DEADLINE)
        else roundtableOperationFailure(failure)
        val result = finish(call,RoundtableEnvelopeResponseBody.Fault(fault)) as RoundtableEnvelopeResponseBody.Fault
        // Deliver a locally established recovery refusal only after the original request is still current.
        if (failure is RoundtableRecoveryFileRefused && result.failure == RoundtableOperationFailure.InvalidInput) throw failure
        throw RoundtableOperationException(result.failure)
    }
    @Synchronized fun release(call: Call) {
        check(call.registry === this)
        try { channel.releaseAfterDrain(call.call) } finally { call.resources.release() }
    }
}
