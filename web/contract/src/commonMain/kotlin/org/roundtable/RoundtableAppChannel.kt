/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** A volatile channel for one original host/session adoption. The host supplies
 * a fresh random label, a SHA-256 implementation, and its retained review type.
 * All methods run under the host's owner lock (or a single worker's actor turn).
 * This registry grants no native execution, clock, chain or storage authority.
 */
class RoundtableAppChannel<R : Any>(
    val channel: String,
    private val digest: (ByteArray) -> String,
    private val reviewIsLive: (R) -> Boolean,
) {
    companion object { const val MAX_PENDING = 64; const val MAX_REVIEWS = 64; const val MAX_FILES = 64 }
    class Call<R : Any> internal constructor(
        internal val registry: Any,
        val request: RoundtableEnvelopeRequest,
        val requestDigest: String,
        internal val review: R?,
        internal val file: File<*>? = null,
    ) {
        internal var begun = false
        internal var terminal = false
    }
    /** Trusted host-owned resource. It cannot be decoded from a file label. */
    class File<F : Any> internal constructor(internal val registry: Any, val reference: String,
        internal val resource: F, internal val access: RoundtableArchiveAccess, private val isLive: () -> Boolean) {
        internal var retired = false
        internal fun live(): Boolean {
            if (!retired && !isLive()) retired = true
            return !retired
        }
    }
    private val files = linkedMapOf<String, File<*>>()
    private var retired = false
    private var issued = 0uL
    private var received = 0uL
    private var resourceSequence = 0uL
    private val reviews = linkedMapOf<String, R>()
    private val pending = linkedMapOf<ULong, Call<R>>()
    val pendingCount: Int get() = pending.size

    init {
        if (RoundtableBridgeValues.transactionId(channel) == null || channel.all { it == '0' }) reject(RoundtableEnvelopeError.IDENTITY)
    }
    private fun reject(reason: RoundtableEnvelopeError): Nothing = throw RoundtableEnvelopeException(reason)
    private fun current() { if (retired) reject(RoundtableEnvelopeError.RETIRED) }
    private fun retained(call: Call<R>) {
        if (call.registry !== this) reject(RoundtableEnvelopeError.CORRELATION)
        if (call.terminal || pending[call.request.message] !== call) reject(RoundtableEnvelopeError.CONSUMED)
    }

    /** Trusted host registration of an existing opaque review, never wire data.
     * Labels are unique within this channel even after a review is closed.
     * Entries borrow reviews; retirement cannot close a review used by a job.
     */
    fun reference(review: R): String {
        current()
        if (!reviewIsLive(review)) reject(RoundtableEnvelopeError.RETIRED)
        reviews.entries.removeAll { !reviewIsLive(it.value) }
        reviews.entries.firstOrNull { it.value === review }?.let { return it.key }
        if (reviews.size >= MAX_REVIEWS) reject(RoundtableEnvelopeError.CAPACITY)
        val label = resourceLabel()
        reviews[label] = review
        return label
    }

    private fun resourceLabel(): String {
        if (resourceSequence == ULong.MAX_VALUE) reject(RoundtableEnvelopeError.EXHAUSTED)
        resourceSequence++
        return channel.take(48) + resourceSequence.toString(16).padStart(16, '0')
    }
    /** Register a live, already captured host file; a serialized label alone can never register one. */
    fun <F : Any> file(resource: F, access: RoundtableArchiveAccess, isLive: () -> Boolean): File<F> {
        current()
        files.entries.removeAll { !it.value.live() }
        if (files.size >= MAX_FILES) reject(RoundtableEnvelopeError.CAPACITY)
        val entry = File(this, resourceLabel(), resource, access, isLive)
        if (!entry.live()) reject(RoundtableEnvelopeError.RETIRED)
        files[entry.reference] = entry
        return entry
    }
    /** Retire an unused registration or a consumed one; the host still owns its close/drain duty. */
    fun forgetFile(file: File<*>) {
        if (file.registry !== this) reject(RoundtableEnvelopeError.CORRELATION)
        file.retired = true
        if (files[file.reference] === file) files.remove(file.reference)
    }

    /** Typed native callers issue messages without a transport/JSON round trip.
     * Decoded messages can instead enter admit directly, in sender order.
     */
    fun issue(body: RoundtableEnvelopeRequestBody): RoundtableEnvelopeRequest {
        current()
        val highWater = maxOf(issued, received)
        if (highWater == ULong.MAX_VALUE) reject(RoundtableEnvelopeError.EXHAUSTED)
        val request = RoundtableEnvelopeRequest(RoundtableEnvelopeCodec.VERSION, channel, highWater + 1u, body)
        RoundtableEnvelopeCodec.encodeRequest(request) // Bounds before retaining caller-owned values.
        issued = request.message
        return request
    }

    /** Admission consumes the message ID even if capacity or a review refuses.
     * A later review/owner cannot turn that same message into a fresh command.
     * Repeated operation IDs still enter the native exact-request lookup rules;
     * this volatile message high water never replaces the durable command ledger.
     */
    fun admit(request: RoundtableEnvelopeRequest): Call<R> {
        current()
        RoundtableEnvelopeCodec.encodeRequest(request)
        if (request.version != RoundtableEnvelopeCodec.VERSION) reject(RoundtableEnvelopeError.VERSION)
        if (request.channel != channel) reject(RoundtableEnvelopeError.CORRELATION)
        if (request.message <= received) reject(RoundtableEnvelopeError.CONSUMED)
        received = request.message
        if (pending.size >= MAX_PENDING) reject(RoundtableEnvelopeError.CAPACITY)
        val label = when (val body = request.body) {
            is RoundtableEnvelopeRequestBody.Diagnostic -> body.resources
            is RoundtableEnvelopeRequestBody.FactorySetup -> body.resources
            is RoundtableEnvelopeRequestBody.SessionLifecycle -> body.resources

            is RoundtableEnvelopeRequestBody.Invitation -> body.resources
            is RoundtableEnvelopeRequestBody.Execute -> body.review

            else -> null
        }
        val review = label?.let { reviews[it]?.takeIf(reviewIsLive) ?: reject(RoundtableEnvelopeError.RETIRED) }
        val hash = digest(RoundtableEnvelopeCodec.requestDigestPreimage(request))
        if (RoundtableBridgeValues.transactionId(hash) == null) reject(RoundtableEnvelopeError.IDENTITY)
        val archive = request.body as? RoundtableEnvelopeRequestBody.Archive
        val file = archive?.let {
            val entry = files[it.file]?.takeIf { candidate -> candidate.live() } ?: reject(RoundtableEnvelopeError.RETIRED)
            if (entry.access != it.action.access()) reject(RoundtableEnvelopeError.CORRELATION)
            files.remove(it.file) // Single-use admission; a second message cannot borrow this file.
            entry
        }
        return Call(this, request, hash, review, file).also { pending[request.message] = it }
    }

    /** Construct the original dormant job exactly once, before any host wait.
     * The host holds the same owner lock through this callback, including native
     * owner/deadline capture. A throwing constructor does not permit redispatch.
     */
    fun <T> start(call: Call<R>, construct: (R?) -> T): T {
        current(); retained(call)
        if (call.file != null) reject(RoundtableEnvelopeError.CORRELATION)
        if (call.begun) reject(RoundtableEnvelopeError.CONSUMED)
        if (call.review != null && !reviewIsLive(call.review)) reject(RoundtableEnvelopeError.RETIRED)
        call.begun = true
        return construct(call.review)
    }

    /** Only the exact original file capability can construct the native operation. */
    fun <F : Any, T> startFile(call: Call<R>, file: File<F>, construct: (F) -> T): T {
        current(); retained(call)
        if (call.begun) reject(RoundtableEnvelopeError.CONSUMED)
        if (file.registry !== this || call.file !== file) reject(RoundtableEnvelopeError.CORRELATION)
        if (!file.live()) reject(RoundtableEnvelopeError.RETIRED)
        call.begun = true
        return construct(file.resource)
    }

    fun response(call: Call<R>, body: RoundtableEnvelopeResponseBody) = RoundtableEnvelopeResponse(
        RoundtableEnvelopeCodec.VERSION, call.request.channel, call.request.message, call.requestDigest, body,
    )

    /** Consume correlation before returning public facts. Lost delivery, malformed
     * replies, or retired channels never authorize a second invocation.
     */
    fun accept(call: Call<R>, response: RoundtableEnvelopeResponse): RoundtableEnvelopeResponseBody {
        current(); retained(call)
        if (!call.begun) reject(RoundtableEnvelopeError.CORRELATION)
        RoundtableEnvelopeCodec.encodeResponse(response)
        if (response.channel != channel || response.message != call.request.message || response.request != call.requestDigest)
            reject(RoundtableEnvelopeError.CORRELATION)
        if (response.version != call.request.version) reject(RoundtableEnvelopeError.CORRELATION)
        val fault = response.body as? RoundtableEnvelopeResponseBody.Fault
        val matches = fault != null || when (val request = call.request.body) {
            is RoundtableEnvelopeRequestBody.Diagnostic -> response.body is RoundtableEnvelopeResponseBody.Diagnostic && request.action.matches(response.body.result, call.requestDigest)
            is RoundtableEnvelopeRequestBody.FactorySetup -> response.body is RoundtableEnvelopeResponseBody.FactorySetup && request.action.matches(response.body.result)
            is RoundtableEnvelopeRequestBody.SessionLifecycle -> response.body is RoundtableEnvelopeResponseBody.SessionLifecycle && request.action.matches(response.body.result)

            is RoundtableEnvelopeRequestBody.Invitation -> response.body is RoundtableEnvelopeResponseBody.Invitation && request.action.matches(response.body.result)

            is RoundtableEnvelopeRequestBody.PrivateRead -> response.body === RoundtableEnvelopeResponseBody.PrivateReady

            is RoundtableEnvelopeRequestBody.Opening -> response.body is RoundtableEnvelopeResponseBody.Opening && response.body.facts.txid == request.txid
            is RoundtableEnvelopeRequestBody.PublicRead -> response.body is RoundtableEnvelopeResponseBody.PublicRead && request.action.matches(response.body.result)
            is RoundtableEnvelopeRequestBody.LocalState -> response.body is RoundtableEnvelopeResponseBody.LocalState && request.action.matches(response.body.result)
            is RoundtableEnvelopeRequestBody.ProposalQuery -> response.body is RoundtableEnvelopeResponseBody.ProposalQuery && request.query.matches(response.body.result)
            is RoundtableEnvelopeRequestBody.Wallet -> response.body is RoundtableEnvelopeResponseBody.Wallet
            is RoundtableEnvelopeRequestBody.Relay -> response.body is RoundtableEnvelopeResponseBody.Relay
            is RoundtableEnvelopeRequestBody.Archive -> response.body is RoundtableEnvelopeResponseBody.Archive &&
                response.body.file == request.file && request.action.matches(response.body.result)
            is RoundtableEnvelopeRequestBody.Execute -> response.body is RoundtableEnvelopeResponseBody.Command && response.body.outcome.operationId == request.operationId
            is RoundtableEnvelopeRequestBody.Outcome -> response.body is RoundtableEnvelopeResponseBody.Command && response.body.outcome.operationId == request.operationId
            is RoundtableEnvelopeRequestBody.Preparation -> response.body is RoundtableEnvelopeResponseBody.Prepared && response.body.operationId == request.operationId
            is RoundtableEnvelopeRequestBody.Failure -> response.body is RoundtableEnvelopeResponseBody.Failure && response.body.operationId == request.operationId
            is RoundtableEnvelopeRequestBody.Screen -> response.body is RoundtableEnvelopeResponseBody.Screen
            RoundtableEnvelopeRequestBody.Projection -> response.body is RoundtableEnvelopeResponseBody.Projection
        }
        if (!matches) reject(RoundtableEnvelopeError.CORRELATION)
        releaseAfterDrain(call)
        return response.body
    }

    /** Call only after original native work has drained (or construction failed).
     * The host's retained job owns that proof; retirement alone does not supply it.
     */
    fun releaseAfterDrain(call: Call<R>) {
        if (call.registry !== this) reject(RoundtableEnvelopeError.CORRELATION)
        if (!call.terminal) { retained(call); pending.remove(call.request.message); call.file?.let(::forgetFile); call.terminal = true }
    }
    fun retire() { retired = true; reviews.clear(); files.values.forEach { it.retired = true }; files.clear() }
}
