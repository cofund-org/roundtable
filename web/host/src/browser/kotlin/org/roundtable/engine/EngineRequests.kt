/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.engine

import kotlin.js.JsException
import org.roundtable.RoundtableAppChannel
import org.roundtable.RoundtableArchiveAccess
import org.roundtable.RoundtableDeveloperLogPage
import org.roundtable.RoundtableDiagnosticPageDelivery
import org.roundtable.RoundtableEnvelopeResponse
import org.roundtable.RoundtableEnvelopeCodec
import org.roundtable.RoundtableEnvelopeRequestBody
import org.roundtable.RoundtableEnvelopeResponseBody
import org.roundtable.RoundtableExecutionStatus
import org.roundtable.RoundtableOperationFailure

// How the browser's versions of the binding's jobs reach the engine. On Android and the desktop
// a job is a generated class that calls the engine's library. Here the engine runs in this same
// worker and is asked through the application envelope: a request is issued and admitted on a
// channel, the engine's dispatcher starts its own job for it
// (`bitcoin_mdk_mobile::app_worker`), and the reply is accepted on the same channel, which
// checks that it answers exactly that request. What the envelope cannot carry (a session, a
// live review, custody, a file, private words) crosses beside it as a number or a handle.

private fun jsStartLifecycle(request: JsAny, home: String, custody: Int): Int = js("globalThis.roundtableEngine.startLifecycle(request, home, custody)")
private fun jsStartRestore(request: JsAny, home: String, custody: Int, archive: Int): Int =
    js("globalThis.roundtableEngine.startRestore(request, home, custody, archive)")
private fun jsRestoreOutcome(job: Int): Int = js("globalThis.roundtableEngine.restoreOutcome(job)")
private fun jsStart(request: JsAny, session: Int, review: Int): Int = js("globalThis.roundtableEngine.start(request, session, review)")
private fun jsStartArchive(request: JsAny, session: Int, file: Int): Int = js("globalThis.roundtableEngine.startArchive(request, session, file)")
private fun jsNow(request: JsAny, session: Int): Int = js("globalThis.roundtableEngine.now(request, session)")
private fun jsStartInvitationOpen(request: JsAny, source: Int, destination: Int): Int =
    js("globalThis.roundtableEngine.startInvitationOpen(request, source, destination)")
private fun jsStartDecisionsOpen(request: JsAny, home: String, custody: Int): Int =
    js("globalThis.roundtableEngine.startDecisionsOpen(request, home, custody)")
private fun jsStartInvitation(request: JsAny, invitation: Int, decisions: Int, session: Int, home: String?, custody: Int): Int =
    js("globalThis.roundtableEngine.startInvitation(request, invitation, decisions, session, home ?? undefined, custody)")
private fun jsInvitationNow(request: JsAny, invitation: Int): Int = js("globalThis.roundtableEngine.invitationNow(request, invitation)")
private fun jsInvitation(job: Int): Int = js("globalThis.roundtableEngine.invitation(job)")
private fun jsDecisions(job: Int): Int = js("globalThis.roundtableEngine.decisions(job)")
private fun jsInvitationSetExecution(invitation: Int): Unit = js("globalThis.roundtableEngine.invitationSetExecution(invitation)")
private fun jsInvitationRevokeExecution(invitation: Int): Unit = js("globalThis.roundtableEngine.invitationRevokeExecution(invitation)")
private fun jsInvitationPause(invitation: Int): Unit = js("globalThis.roundtableEngine.invitationPause(invitation)")
private fun jsInvitationCloseReview(invitation: Int): Unit = js("globalThis.roundtableEngine.invitationCloseReview(invitation)")
private fun jsCloseInvitation(invitation: Int): Unit = js("globalThis.roundtableEngine.closeInvitation(invitation)")
private fun jsDecisionsSetExecution(decisions: Int): Unit = js("globalThis.roundtableEngine.decisionsSetExecution(decisions)")
private fun jsDecisionsRevokeExecution(decisions: Int): Unit = js("globalThis.roundtableEngine.decisionsRevokeExecution(decisions)")
private fun jsCloseDecisions(decisions: Int): Unit = js("globalThis.roundtableEngine.closeDecisions(decisions)")
private fun jsPoll(job: Int): JsAny? = js("globalThis.roundtableEngine.poll(job) ?? null")
private fun jsRefusal(job: Int): String? = js("globalThis.roundtableEngine.refusal(job) ?? null")
private fun jsSession(job: Int): Int = js("globalThis.roundtableEngine.session(job)")
private fun jsReview(job: Int): Int = js("globalThis.roundtableEngine.review(job)")
private fun jsWords(job: Int): JsAny? = js("globalThis.roundtableEngine.words(job) ?? null")
private fun jsCancel(job: Int): Unit = js("globalThis.roundtableEngine.cancel(job)")
private fun jsClose(job: Int): Unit = js("globalThis.roundtableEngine.close(job)")
private fun jsCloseSession(session: Int): Unit = js("globalThis.roundtableEngine.closeSession(session)")
private fun jsCloseReview(review: Int): Unit = js("globalThis.roundtableEngine.closeReview(review)")
private fun jsSetExecution(session: Int): Unit = js("globalThis.roundtableEngine.setExecution(session)")
private fun jsSetVisibleExecution(session: Int): Unit = js("globalThis.roundtableEngine.setVisibleExecution(session)")
private fun jsRevokeExecution(session: Int): Unit = js("globalThis.roundtableEngine.revokeExecution(session)")
private fun jsRevokeVisibleExecution(session: Int): Unit = js("globalThis.roundtableEngine.revokeVisibleExecution(session)")
private fun jsFrames(job: Int): JsAny = js("globalThis.roundtableEngine.frames(job)")
private fun jsFrame(frames: JsAny, index: Int): JsAny = js("frames[index]")
private fun jsExportPaths(job: Int): JsAny? = js("globalThis.roundtableEngine.exportPaths(job) ?? null")
private fun jsSha256(bytes: JsAny): String = js("globalThis.roundtableEngine.sha256(bytes)")
private fun jsRandomLabel(): String =
    js("Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, '0')).join('')")

/** The engine's refusal text, `Category|detail`, as the binding's failure type. */
internal fun refusalFailure(text: String): BrowserException {
    val detail = text.substringAfter('|', "")
    return when (text.substringBefore('|')) {
        "InvalidInput" -> BrowserException.InvalidInput(detail)
        "Database" -> BrowserException.Database(detail)
        "Protocol" -> BrowserException.Protocol(detail)
        "UnsupportedProfile" -> BrowserException.UnsupportedProfile(detail, "")
        "Signing" -> BrowserException.Signing(detail)
        "Electrum" -> BrowserException.Electrum(detail)
        "Execution.Canceled" -> BrowserException.Execution(BrowserExecutionStatus.CANCELED, detail)
        "Execution.Deadline" -> BrowserException.Execution(BrowserExecutionStatus.DEADLINE, detail)
        "Execution.Deferred" -> BrowserException.Execution(BrowserExecutionStatus.DEFERRED, detail)
        "Execution.Limited" -> BrowserException.Execution(BrowserExecutionStatus.LIMITED, detail)
        "Execution.NeedsReconcile" -> BrowserException.Execution(BrowserExecutionStatus.NEEDS_RECONCILE, detail)
        "RecoveryCustodyMismatch" -> BrowserException.RecoveryCustodyMismatch(detail)
        "WrongRoundtableFile.Table" -> BrowserException.WrongRoundtableFile(true)
        "WrongRoundtableFile.Invitation" -> BrowserException.WrongRoundtableFile(false)
        else -> BrowserException.Internal(text)
    }
}

/** A fault reply that came without the engine's own text: its category alone. */
private fun categoryFailure(failure: RoundtableOperationFailure): BrowserException = when (failure) {
    RoundtableOperationFailure.InvalidInput -> BrowserException.InvalidInput("")

    RoundtableOperationFailure.Database -> BrowserException.Database("")
    RoundtableOperationFailure.Protocol -> BrowserException.Protocol("")
    RoundtableOperationFailure.UnsupportedProfile -> BrowserException.UnsupportedProfile("browser", "")
    RoundtableOperationFailure.Signing -> BrowserException.Signing("")
    RoundtableOperationFailure.Electrum -> BrowserException.Electrum("")
    is RoundtableOperationFailure.Execution -> BrowserException.Execution(when (failure.status) {
        RoundtableExecutionStatus.CANCELED -> BrowserExecutionStatus.CANCELED
        RoundtableExecutionStatus.DEADLINE -> BrowserExecutionStatus.DEADLINE
        RoundtableExecutionStatus.DEFERRED -> BrowserExecutionStatus.DEFERRED
        RoundtableExecutionStatus.LIMITED -> BrowserExecutionStatus.LIMITED
        RoundtableExecutionStatus.NEEDS_RECONCILE -> BrowserExecutionStatus.NEEDS_RECONCILE
    }, "")
    RoundtableOperationFailure.Internal, RoundtableOperationFailure.Unexpected -> BrowserException.Internal("")
    RoundtableOperationFailure.RecoveryCustodyMismatch -> BrowserException.RecoveryCustodyMismatch("")
    is RoundtableOperationFailure.WrongRoundtableFile -> BrowserException.WrongRoundtableFile(failure.foundTable)
}

/** Run one direct engine call; a thrown refusal is raised as the binding's failure type. */
internal inline fun <T> engineCall(call: () -> T): T =
    try { call() } catch (refusal: JsException) { throw refusalFailure(refusal.thrownValue?.toString().orEmpty()) }

/** What a lifecycle request's `resources` label stands for, live until its request is closed. */
internal class EngineResources { var live = true }

/**
 * One owner's requests to the engine: the host side of the envelope. A session has its own; the
 * requests that open or create a table share one. Labels in a request (a review, a file, the
 * resources of a lifecycle request) are registered here first, as on every platform.
 */
internal class EngineChannel {
    private val channel = RoundtableAppChannel<Any>(jsRandomLabel(), { jsSha256(it.toJsBytes()) }) { resource ->
        when (resource) {
            is BrowserTableReview -> !resource.closed
            is EngineResources -> resource.live
            else -> false
        }
    }

    fun retire() = channel.retire()

    /** The label that stands for a live review or a lifecycle request's resources. */
    fun reference(resource: Any): String = channel.reference(resource)

    /** Send a request whose `resources` label, if it needs one, lives until the request is closed. */
    fun sendWithResources(needsResources: Boolean, body: (String?) -> RoundtableEnvelopeRequestBody, start: (JsAny) -> Int): EngineRequest {
        if (!needsResources) return send(body(null), start = start)
        val resources = EngineResources()
        return send(body(reference(resources)), onClose = { resources.live = false }, start = start)
    }

    /** Send one request; `start` hands its encoding to the engine and returns the engine's job. */
    fun send(body: RoundtableEnvelopeRequestBody, onClose: () -> Unit = {}, start: (JsAny) -> Int): EngineRequest {
        val request = channel.issue(body)
        val call = channel.admit(request)
        try {
            val job = channel.start(call) { engineCall { start(RoundtableEnvelopeCodec.encodeRequest(request).toJsBytes()) } }
            return EngineRequest(channel, call, job, onClose)
        } catch (failure: Throwable) {
            channel.releaseAfterDrain(call)
            onClose()
            throw failure
        }
    }

    /** Send an archive request about one file handle. */
    fun sendFile(handle: Int, access: RoundtableArchiveAccess, body: (String) -> RoundtableEnvelopeRequestBody,
        start: (JsAny, Int) -> Int): EngineRequest {
        val file = channel.file(handle, access) { true }
        var call: RoundtableAppChannel.Call<Any>? = null
        try {
            val request = channel.issue(body(file.reference))
            val admitted = channel.admit(request).also { call = it }
            val job = channel.startFile(admitted, file) { captured ->
                engineCall { start(RoundtableEnvelopeCodec.encodeRequest(request).toJsBytes(), captured) }
            }
            return EngineRequest(channel, admitted, job) {}
        } catch (failure: Throwable) {
            call?.let(channel::releaseAfterDrain)
            channel.forgetFile(file)
            throw failure
        }
    }
}

/**
 * One request the engine is working on. `poll` gives the reply once the engine's job has
 * finished; a fault reply is raised as the binding's failure, with the engine's own text.
 */
internal class EngineRequest(
    private val channel: RoundtableAppChannel<Any>,
    private val call: RoundtableAppChannel.Call<Any>,
    private val job: Int,
    private val onClose: () -> Unit,
) {
    private var finished = false
    private var closed = false
    /** The accepted reply, kept for what must be checked against it afterwards. */
    private var accepted: RoundtableEnvelopeResponse? = null

    fun poll(): RoundtableEnvelopeResponseBody? {
        check(!closed) { "The request is closed" }
        if (finished) return null
        // The engine takes its step after every call, so local work is usually finished by the
        // second or third ask. A turn of the worker's event loop costs milliseconds; ask again a
        // few times before the caller waits for one.
        var reply: JsAny? = null
        var asked = 0
        try {
            while (reply == null && asked < 5) { reply = jsPoll(job); asked++ }
        } catch (refusal: JsException) {
            finished = true
            throw BrowserException.Internal(refusal.thrownValue?.toString().orEmpty())
        }
        val encoded = reply ?: return null
        finished = true
        val response = RoundtableEnvelopeCodec.decodeResponse(encoded.toKotlinBytes())
        val body = channel.accept(call, response)
        accepted = response
        if (body is RoundtableEnvelopeResponseBody.Fault) throw jsRefusal(job)?.let(::refusalFailure) ?: categoryFailure(body.failure)
        return body
    }

    /** The session a lifecycle request produced, taken once. */
    fun session(): BrowserTableSession? = jsSession(job).takeIf { it != 0 }?.let(::BrowserTableSession)
    /** The invitation review an "invitation opened" reply stands for, taken once. */
    fun invitation(): BrowserTableInvitationReview? = jsInvitation(job).takeIf { it != 0 }?.let(::BrowserTableInvitationReview)
    /** The decision journal a "decisions opened" reply stands for, taken once. */
    fun decisions(): BrowserTableInvitationDecisions? = jsDecisions(job).takeIf { it != 0 }?.let(::BrowserTableInvitationDecisions)
    /** The engine's number for the live review behind this reply's review facts, taken once. */
    fun review(): Int = jsReview(job)
    /** For a restore: 0 nothing was started, 1 installing may have started, 2 it completed. */
    fun restoreOutcome(): Int = if (closed) 0 else engineCall { jsRestoreOutcome(job) }
    /**
     * The developer log page behind a "page frames" reply, taken once. The reply only declares
     * the frames; the page is what they assemble to for exactly this request, or nothing.
     */
    fun developerLogPage(): RoundtableDeveloperLogPage {
        val response = checkNotNull(accepted) { "The request has no reply yet" }
        val delivery = RoundtableDiagnosticPageDelivery(call)
        val frames = jsFrames(job)
        for (index in 0 until lengthOf(frames)) delivery.acceptFrame(jsFrame(frames, index).toKotlinBytes())
        return delivery.finish(response)
    }
    /** Where the files behind an "exported" reply are, taken once: text, records, description, then older files. */
    fun exportPaths(): List<String>? = jsExportPaths(job)?.let { array -> List(lengthOf(array)) { stringAt(array, it) } }
    /** The private words behind a "ready" reply, taken once. */
    fun words(): List<String>? = jsWords(job)?.let { array -> List(lengthOf(array)) { stringAt(array, it) } }

    fun cancel() { if (!finished && !closed) jsCancel(job) }
    fun isFinished(): Boolean = finished || closed
    fun close() {
        if (closed) return
        closed = true
        // Accepting a reply already released the call; releasing again does nothing.
        try { channel.releaseAfterDrain(call) }
        finally { jsClose(job); onClose() }
    }
}

/** A request with no session: opening or creating a table, an invitation file, or the decision journal. */
internal object EngineLifecycle {
    private val channel = EngineChannel()
    private fun send(body: (String) -> RoundtableEnvelopeRequestBody, start: (JsAny) -> Int): EngineRequest {
        val resources = EngineResources()
        return channel.send(body(channel.reference(resources)), onClose = { resources.live = false }, start = start)
    }
    fun send(body: (String) -> RoundtableEnvelopeRequestBody, home: String, custody: Int): EngineRequest =
        send(body) { jsStartLifecycle(it, home, custody) }
    fun restore(body: (String) -> RoundtableEnvelopeRequestBody, home: String, custody: Int, archive: Int): EngineRequest =
        send(body) { jsStartRestore(it, home, custody, archive) }
    fun openInvitation(body: (String) -> RoundtableEnvelopeRequestBody, source: Int, destination: Int): EngineRequest =
        send(body) { jsStartInvitationOpen(it, source, destination) }
    fun openDecisions(body: (String) -> RoundtableEnvelopeRequestBody, home: String, custody: Int): EngineRequest =
        send(body) { jsStartDecisionsOpen(it, home, custody) }
}

// The session's and a review's direct engine calls.
internal fun engineStart(request: JsAny, session: Int, review: Int): Int = jsStart(request, session, review)
internal fun engineStartArchive(request: JsAny, session: Int, file: Int): Int = jsStartArchive(request, session, file)
internal fun engineNow(request: JsAny, session: Int): Int = jsNow(request, session)
internal fun engineCloseSession(session: Int) = jsCloseSession(session)
internal fun engineCloseReview(review: Int) = jsCloseReview(review)
internal fun engineSetExecution(session: Int) = engineCall { jsSetExecution(session) }
internal fun engineSetVisibleExecution(session: Int) = engineCall { jsSetVisibleExecution(session) }
internal fun engineRevokeExecution(session: Int) = jsRevokeExecution(session)
internal fun engineRevokeVisibleExecution(session: Int) = jsRevokeVisibleExecution(session)

// Invitation work and the two invitation objects' direct engine calls.
internal fun engineStartInvitation(request: JsAny, invitation: Int, decisions: Int, session: Int, home: String?, custody: Int): Int =
    jsStartInvitation(request, invitation, decisions, session, home, custody)
internal fun engineInvitationNow(request: JsAny, invitation: Int): Int = jsInvitationNow(request, invitation)
internal fun engineInvitationSetExecution(invitation: Int) = engineCall { jsInvitationSetExecution(invitation) }
internal fun engineInvitationRevokeExecution(invitation: Int) = jsInvitationRevokeExecution(invitation)
internal fun engineInvitationPause(invitation: Int) = engineCall { jsInvitationPause(invitation) }
internal fun engineInvitationCloseReview(invitation: Int) = engineCall { jsInvitationCloseReview(invitation) }
internal fun engineCloseInvitation(invitation: Int) = jsCloseInvitation(invitation)
internal fun engineDecisionsSetExecution(decisions: Int) = engineCall { jsDecisionsSetExecution(decisions) }
internal fun engineDecisionsRevokeExecution(decisions: Int) = jsDecisionsRevokeExecution(decisions)
internal fun engineCloseDecisions(decisions: Int) = jsCloseDecisions(decisions)
