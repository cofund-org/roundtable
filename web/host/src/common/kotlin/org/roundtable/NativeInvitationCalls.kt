/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.roundtable.engine.*

/** Captured host objects, never reconstructed from resource labels. */
internal class InvitationResources(val originals: List<Any>, private val isLive: () -> Boolean = { true }) {
    var retained = true
    fun live() = retained && isLive()
}
internal class InvitationCall(
    val execution: InvitationExecution,
    val channel: RoundtableAppChannel<InvitationResources>,
    val call: RoundtableAppChannel.Call<InvitationResources>,
    val owner: Any,
    val passive: Boolean,
    val caller: CoroutineContext,
    val resources: InvitationResources?,
) {
    var constructed = false
    fun <T> construct(start: () -> T): T = execution.construct(this, start)
}

/** Original adoption and lifetime guards for invitation work only. */
internal class InvitationExecution(
    private val install: (BrowserExecutionHandle) -> Unit,
    private val invalidate: () -> Unit,
    private val beforeDelivery: () -> Unit = {},
) {
    private var generation: Long? = null
    @Volatile private var adoption: Any? = null
    private val lifetime = Any()
    @Volatile private var closed = false
    private var foreground: RoundtableAppChannel<InvitationResources>? = null
    private var passiveChannel: RoundtableAppChannel<InvitationResources>? = null
    private fun canceled(): Nothing = throw CancellationException("The original invitation owner ended")
    fun ticket(passive: Boolean): Any {
        if (closed) canceled()
        return if (passive) lifetime else adoption ?: throw BrowserException.Execution(
            BrowserExecutionStatus.CANCELED, "The invitation owner is not active")
    }
    private fun current(owner: Any, passive: Boolean) {
        if (closed || owner !== (if (passive) lifetime else adoption)) canceled()
    }
    @Synchronized fun <T> capture(): (() -> T) -> T {
        val original = adoption ?: throw BrowserException.Execution(
            BrowserExecutionStatus.CANCELED, "The invitation owner is not active")
        return { start -> synchronized(this) {
            if (closed || adoption !== original) throw BrowserException.Execution(
                BrowserExecutionStatus.CANCELED, "The original invitation owner ended")
            start()
        } }
    }
    @Synchronized fun adopt(current: Long) {
        if (closed) canceled()
        if (generation == current) return
        BrowserExecutionHandle(null).use { install(it) }
        foreground?.retire(); foreground = null
        generation = current
        adoption = Any()
    }
    @Synchronized fun revoke() {
        generation = null
        adoption = null
        foreground?.retire(); foreground = null
        invalidate()
    }
    @Synchronized fun close() {
        if (closed) return
        closed = true
        try { revoke() } finally { passiveChannel?.retire(); passiveChannel = null }
    }
    private fun fresh(): RoundtableAppChannel<InvitationResources> {
        fun hex(bytes: ByteArray) = bytes.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
        return RoundtableAppChannel(hex(ByteArray(32).also(SecureRandom()::nextBytes)),
            digest = { hex(MessageDigest.getInstance("SHA-256").digest(it)) }, reviewIsLive = { it.live() })
    }
    @Synchronized fun admit(owner: Any, caller: CoroutineContext, action: RoundtableInvitationAction,
        resources: InvitationResources?, now: ULong, budgetMillis: ULong = 10_000u): InvitationCall {
        val passive = action.passive()
        current(owner, passive); caller.ensureActive()
        val channel = if (passive) passiveChannel ?: fresh().also { passiveChannel = it }
            else foreground ?: fresh().also { foreground = it }
        check(action.needsResources() == (resources != null))
        val body = RoundtableEnvelopeRequestBody.Invitation(action, resources?.let(channel::reference), now, budgetMillis)
        val call = channel.admit(channel.issue(body))
        try {
            channel.start(call) { retained -> check(retained === resources) }
            return InvitationCall(this, channel, call, owner, passive, caller, resources)
        } catch (failure: Throwable) {
            channel.releaseAfterDrain(call)
            throw failure
        }
    }
    @Synchronized fun <T> construct(call: InvitationCall, start: () -> T): T {
        check(call.execution === this)
        current(call.owner, call.passive); call.caller.ensureActive()
        if (call.resources?.live() == false) canceled()
        check(!call.constructed) { "Invitation request already constructed" }
        call.constructed = true
        return start()
    }
    @Synchronized fun finish(call: InvitationCall, result: RoundtableEnvelopeResponseBody): RoundtableEnvelopeResponseBody {
        check(call.execution === this)
        beforeDelivery()
        current(call.owner, call.passive); call.caller.ensureActive()
        if (call.resources?.live() == false) canceled()
        return call.channel.accept(call.call, call.channel.response(call.call, result))
    }
    fun fail(call: InvitationCall, failure: Exception): Nothing {
        val fault = RoundtableEnvelopeResponseBody.Fault(roundtableOperationFailure(failure))
        val result = finish(call, fault) as RoundtableEnvelopeResponseBody.Fault
        throw RoundtableOperationException(result.failure)
    }
    @Synchronized fun release(call: InvitationCall) {
        call.channel.releaseAfterDrain(call.call)
        call.resources?.retained = false
    }
}

/** Preparation and admission share the original ten-second request. An invoked
 * job always drains before releasing its channel slot or captured resources.
 */
internal suspend fun <V : Any> InvitationExecution.runInvitation(
    action: RoundtableInvitationAction, resources: InvitationResources?, now: ULong,
    facts: (V) -> RoundtableInvitationResult,
    discard: (V) -> Unit = {},
    create: suspend (BrowserExecutionHandle, InvitationCall) -> RoundtableRetainedJob<V>,
): V {
    return performInvitation(action, resources, now, facts, discard) { request, call ->
        awaitRoundtableRetainedJob(create(request, call), discard)
    }
}

/** A custom borrower must drain inside perform before releasing its loan. */
internal suspend fun <V : Any> InvitationExecution.performInvitation(
    action: RoundtableInvitationAction, resources: InvitationResources?, now: ULong,
    facts: (V) -> RoundtableInvitationResult,
    discard: (V) -> Unit = {},
    perform: suspend (BrowserExecutionHandle, InvitationCall) -> V,
): V {
    val owner = ticket(action.passive())
    val caller = currentCoroutineContext()
    caller.ensureActive()
    return BrowserExecutionHandle(10_000u).use { request ->
        val call = try { admit(owner, caller, action, resources, now) }
            catch (failure: Throwable) { resources?.retained = false; throw failure }
        var value: V? = null
        var delivered = false
        try {
            val result = perform(request, call)
            value = result
            finish(call, RoundtableEnvelopeResponseBody.Invitation(facts(result)))
            delivered = true
            result
        } catch (failure: Exception) {
            fail(call, failure)
        } finally {
            try { if (!delivered) value?.let(discard) } finally { release(call) }
        }
    }
}

internal fun BrowserTableInvitationDecisionJob.retained() = object : RoundtableRetainedJob<BrowserTableInvitationSnapshot> {
    override fun poll() = this@retained.poll()
    override fun cancel() = this@retained.cancel()
    override fun isFinished() = this@retained.isFinished()
    override fun close() = this@retained.close()
}
internal fun BrowserTableInvitationNotificationsJob.retained() = object : RoundtableRetainedJob<BrowserTableNotificationSnapshot> {
    override fun poll() = this@retained.poll()
    override fun cancel() = this@retained.cancel()
    override fun isFinished() = this@retained.isFinished()
    override fun close() = this@retained.close()
}
internal fun BrowserTableInvitationRelayJob.retained() = object : RoundtableRetainedJob<BrowserTableNotificationSnapshot> {
    override fun poll() = this@retained.poll()
    override fun cancel() = this@retained.cancel()
    override fun isFinished() = this@retained.isFinished()
    override fun close() = this@retained.close()
}
internal fun BrowserTableInvitationOwnershipJob.retained() = object : RoundtableRetainedJob<BrowserTableInvitationOwnershipResult> {
    override fun poll() = this@retained.poll()
    override fun cancel() = this@retained.cancel()
    override fun isFinished() = this@retained.isFinished()
    override fun close() = this@retained.close()
}
internal fun BrowserTableInvitationInstallationJob.retained() = object : RoundtableRetainedJob<BrowserTableInvitationInstallationResult> {
    override fun poll() = this@retained.poll()
    override fun cancel() = this@retained.cancel()
    override fun isFinished() = this@retained.isFinished()
    override fun close() = this@retained.close()
}

/** Local projection/intent only: no native worker, I/O or renewed episode clock. */
internal fun InvitationExecution.localInvitation(
    action: RoundtableInvitationAction, resources: InvitationResources,
    now: ULong, budgetMillis: ULong, perform: () -> BrowserTableInvitationSnapshot,
): BrowserTableInvitationSnapshot {
    check(action === RoundtableInvitationAction.ReviewSnapshot || action is RoundtableInvitationAction.StartCheck)
    val call = try {
        admit(ticket(true), kotlin.coroutines.EmptyCoroutineContext, action, resources, now, budgetMillis)
    } catch (failure: Throwable) {
        resources.retained = false
        throw failure
    }
    try {
        val result = call.construct(perform)
        finish(call, RoundtableEnvelopeResponseBody.Invitation(
            RoundtableInvitationResult.Snapshot(result.toInvitationValue())))
        return result
    } catch (failure: Exception) {
        fail(call, failure)
    } finally {
        release(call)
    }
}

internal fun BrowserTableInvitationObservationJob.retained() = object : RoundtableRetainedJob<BrowserTableInvitationSnapshot> {
    override fun poll() = this@retained.poll()
    override fun cancel() = this@retained.cancel()
    override fun isFinished() = this@retained.isFinished()
    override fun close() = this@retained.close()
}
