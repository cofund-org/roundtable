/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import org.roundtable.EnvelopeJson.Budget
import org.roundtable.EnvelopeJson.fields
import org.roundtable.EnvelopeJson.text
import org.roundtable.EnvelopeJson.bool
import org.roundtable.EnvelopeJson.u16
import org.roundtable.EnvelopeJson.u64
import org.roundtable.EnvelopeJson.optional
import org.roundtable.EnvelopeJson.variant
import org.roundtable.EnvelopeJson.malformed
import org.roundtable.EnvelopeJson.identity
import org.roundtable.EnvelopeJson.record

/** Detached messages only. A review label must resolve in the original host's live registry. */
data class RoundtableEnvelopeRequest(
    val version: UShort, val channel: String, val message: ULong, val body: RoundtableEnvelopeRequestBody,
)
sealed interface RoundtableEnvelopeRequestBody {
    data class Diagnostic(val action: RoundtableDiagnosticAction, val resources: String) : RoundtableEnvelopeRequestBody
    data class FactorySetup(val action: RoundtableFactorySetupAction, val resources: String) : RoundtableEnvelopeRequestBody
    data class SessionLifecycle(val action: RoundtableSessionLifecycleAction, val resources: String, val now: ULong) : RoundtableEnvelopeRequestBody

    data class Invitation(val action: RoundtableInvitationAction, val resources: String?, val now: ULong, val budgetMs: ULong) : RoundtableEnvelopeRequestBody

    /** Request metadata only; private custody words remain an original host result. */
    data class PrivateRead(val now: ULong, val budgetMs: ULong) : RoundtableEnvelopeRequestBody

    data class Opening(val txid: String, val now: ULong, val budgetMs: ULong) : RoundtableEnvelopeRequestBody
    data class PublicRead(val action: RoundtablePublicRead, val now: ULong, val budgetMs: ULong): RoundtableEnvelopeRequestBody
    data class LocalState(val action: RoundtableLocalStateAction, val now: ULong, val budgetMs: ULong?) : RoundtableEnvelopeRequestBody
    data class ProposalQuery(val query: RoundtableProposalQuery, val now: ULong) : RoundtableEnvelopeRequestBody
    data class Wallet(val endpoint: String, val operation: RoundtableWalletOperation, val context: RoundtableOperationContext? = null) : RoundtableEnvelopeRequestBody
    data class Relay(val operation: RoundtableRelayOperation, val now: ULong) : RoundtableEnvelopeRequestBody
    data class Archive(val file: String, val action: RoundtableArchiveAction, val now: ULong) : RoundtableEnvelopeRequestBody
    data class Execute(val operationId: String, val command: RoundtableSessionCommand, val review: String?) : RoundtableEnvelopeRequestBody
    data class Outcome(val operationId: String) : RoundtableEnvelopeRequestBody
    data class Screen(val selectedTxid: String?, val now: ULong) : RoundtableEnvelopeRequestBody
    data class Preparation(val operationId: String) : RoundtableEnvelopeRequestBody
    data class Failure(val operationId: String) : RoundtableEnvelopeRequestBody
    data object Projection : RoundtableEnvelopeRequestBody
}
data class RoundtableEnvelopeResponse(
    val version: UShort, val channel: String, val message: ULong, val request: String, val body: RoundtableEnvelopeResponseBody,
)
sealed interface RoundtableEnvelopeResponseBody {
    data class Diagnostic(val result: RoundtableDiagnosticResult) : RoundtableEnvelopeResponseBody
    data class FactorySetup(val result: RoundtableFactorySetupResult) : RoundtableEnvelopeResponseBody
    data class SessionLifecycle(val result: RoundtableSessionLifecycleResult) : RoundtableEnvelopeResponseBody

    data class Invitation(val result: RoundtableInvitationResult) : RoundtableEnvelopeResponseBody

    /** No words, retrieval reference or receipt of UI delivery is encoded here. */
    data object PrivateReady : RoundtableEnvelopeResponseBody

    data class Opening(val facts: RoundtableOpeningFacts) : RoundtableEnvelopeResponseBody
    data class PublicRead(val result: RoundtablePublicReadResult): RoundtableEnvelopeResponseBody
    data class LocalState(val result: RoundtableLocalStateResult) : RoundtableEnvelopeResponseBody
    data class ProposalQuery(val result: RoundtableProposalQueryResult) : RoundtableEnvelopeResponseBody
    data class Fault(val failure: RoundtableOperationFailure) : RoundtableEnvelopeResponseBody
    data class Wallet(val snapshot: RoundtableSessionSnapshot) : RoundtableEnvelopeResponseBody
    data class Relay(val snapshot: RoundtableSessionSnapshot) : RoundtableEnvelopeResponseBody
    data class Archive(val file: String, val result: RoundtableArchiveResult) : RoundtableEnvelopeResponseBody
    data class Command(val outcome: RoundtableSessionCommandOutcome, val failure: RoundtableCommandFailure?) : RoundtableEnvelopeResponseBody
    data class Projection(val projection: RoundtableSessionProjection) : RoundtableEnvelopeResponseBody
    data class Screen(val screen: RoundtableScreen) : RoundtableEnvelopeResponseBody
    data class Prepared(val operationId: String, val review: RoundtableReviewFacts?) : RoundtableEnvelopeResponseBody
    data class Failure(val operationId: String, val failure: RoundtableCommandFailure?) : RoundtableEnvelopeResponseBody
}

/** No dispatch, storage, entropy, clock, signing permission or restored execution owner. */
object RoundtableEnvelopeCodec {
    const val VERSION: UShort = 30u
    const val MAX_REQUEST_BYTES = 16 * 1024
    const val MAX_RESPONSE_BYTES = 2 * 1024 * 1024

    fun decodeRequest(bytes: ByteArray): RoundtableEnvelopeRequest {
        val v = fields(EnvelopeJson.parse(bytes, MAX_REQUEST_BYTES), "version", "channel", "message", "body")
        return RoundtableEnvelopeRequest(u16(v.getValue("version")), text(v.getValue("channel")),
            u64(v.getValue("message")), readRequestBody(v.getValue("body"))).also(::validate)
    }
    fun encodeRequest(value: RoundtableEnvelopeRequest): ByteArray {
        validate(value)
        val b = Budget(MAX_REQUEST_BYTES)
        return EnvelopeJson.finish(record(b,
            "version" to u16(value.version, b), "channel" to text(value.channel, b),
            "message" to u64(value.message, b), "body" to writeRequestBody(value.body, b),
        ), MAX_REQUEST_BYTES)
    }
    fun decodeResponse(bytes: ByteArray): RoundtableEnvelopeResponse {
        val v = fields(EnvelopeJson.parse(bytes, MAX_RESPONSE_BYTES), "version", "channel", "message", "request", "body")
        return RoundtableEnvelopeResponse(u16(v.getValue("version")), text(v.getValue("channel")),
            u64(v.getValue("message")), text(v.getValue("request")), readResponseBody(v.getValue("body"))).also(::validate)
    }
    fun encodeResponse(value: RoundtableEnvelopeResponse): ByteArray {
        validate(value)
        val b = Budget(MAX_RESPONSE_BYTES)
        return EnvelopeJson.finish(record(b,
            "version" to u16(value.version, b), "channel" to text(value.channel, b),
            "message" to u64(value.message, b), "request" to text(value.request, b),
            "body" to writeResponseBody(value.body, b),
        ), MAX_RESPONSE_BYTES)
    }
    /** Host hashes these canonical bytes. Correlation is not authentication or a native command digest. */
    fun requestDigestPreimage(value: RoundtableEnvelopeRequest): ByteArray =
        "Roundtable/App/request/v${value.version}\u0000".encodeToByteArray() + encodeRequest(value)

    private fun label(value: String) { if (RoundtableBridgeValues.transactionId(value) == null) identity() }
    private fun operation(value: String) { if (RoundtableBridgeValues.operationId(value) == null) identity() }
    private fun header(version: UShort, channel: String, message: ULong) {
        if (version == 0.toUShort() || version > VERSION) throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        label(channel)
        if (message == 0uL || channel.all { it == '0' }) identity()
    }
    private fun validate(value: RoundtableEnvelopeRequest) {
        header(value.version, value.channel, value.message)
        if (value.version < 21u && value.body is RoundtableEnvelopeRequestBody.Relay &&
            value.body.operation == RoundtableRelayOperation.ContinuePublicInbox)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 20u && value.body is RoundtableEnvelopeRequestBody.Relay &&
            value.body.operation == RoundtableRelayOperation.ContinueSigning)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 19u && value.body is RoundtableEnvelopeRequestBody.Diagnostic)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 18u && value.body is RoundtableEnvelopeRequestBody.FactorySetup)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 17u && value.body is RoundtableEnvelopeRequestBody.SessionLifecycle)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 13u && value.body is RoundtableEnvelopeRequestBody.Invitation)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 11u && value.body is RoundtableEnvelopeRequestBody.PrivateRead)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 9u && value.body is RoundtableEnvelopeRequestBody.Opening)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 8u && value.body is RoundtableEnvelopeRequestBody.PublicRead)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 7u && value.body is RoundtableEnvelopeRequestBody.LocalState)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.body is RoundtableEnvelopeRequestBody.LocalState && value.body.action.passive() != (value.body.budgetMs != null)) malformed()
        if (value.version < 6u && value.body is RoundtableEnvelopeRequestBody.ProposalQuery)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 27u && value.body is RoundtableEnvelopeRequestBody.Wallet && value.body.operation is RoundtableWalletOperation.ReviewChain)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 25u && value.body is RoundtableEnvelopeRequestBody.Wallet && (value.body.context != null || value.body.operation == RoundtableWalletOperation.Poll))
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 4u && (value.body is RoundtableEnvelopeRequestBody.Wallet || value.body is RoundtableEnvelopeRequestBody.Relay))
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 3u && value.body is RoundtableEnvelopeRequestBody.Archive)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version == 1.toUShort() && (value.body is RoundtableEnvelopeRequestBody.Screen ||
            value.body is RoundtableEnvelopeRequestBody.Preparation || value.body is RoundtableEnvelopeRequestBody.Failure))
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        when (val body = value.body) {
            is RoundtableEnvelopeRequestBody.Diagnostic -> body.action.validate(body.resources)
            is RoundtableEnvelopeRequestBody.FactorySetup -> body.action.validate(body.resources)
            is RoundtableEnvelopeRequestBody.SessionLifecycle -> body.action.validate(body.resources)

            is RoundtableEnvelopeRequestBody.Invitation -> body.action.validate(body.resources)

            is RoundtableEnvelopeRequestBody.PrivateRead -> Unit

            is RoundtableEnvelopeRequestBody.Opening -> label(body.txid)
            is RoundtableEnvelopeRequestBody.PublicRead -> Unit
            is RoundtableEnvelopeRequestBody.LocalState -> Unit
            is RoundtableEnvelopeRequestBody.ProposalQuery -> when (val query = body.query) {
                is RoundtableProposalQuery.Detail -> label(query.txid)
                is RoundtableProposalQuery.Overlaps -> label(query.txid)
                else -> Unit
            }
            is RoundtableEnvelopeRequestBody.Wallet, is RoundtableEnvelopeRequestBody.Relay -> Unit
            is RoundtableEnvelopeRequestBody.Archive -> label(body.file)
            is RoundtableEnvelopeRequestBody.Execute -> {
                operation(body.operationId)
                body.review?.let(::label)
                val needsReview = body.command is RoundtableSessionCommand.Decline ||
                    body.command is RoundtableSessionCommand.Resume || body.command is RoundtableSessionCommand.Approve
                if (needsReview != (body.review != null)) identity()
                when (val command = body.command) {
                    is RoundtableSessionCommand.PrepareReplacement -> label(command.parentTxid)
                    is RoundtableSessionCommand.Republish -> label(command.txid)
                    else -> Unit
                }
                // The native 4096-byte rule uses numeric u64s. Wire strings add two quotes each.
                // Do not change the native serialization or digest to use this wire representation.
                val quotes = if (body.command is RoundtableSessionCommand.PreparePayment ||
                    body.command is RoundtableSessionCommand.PrepareReplacement) 4 else 0
                val budget = Budget(4096 + quotes)
                writeCommand(body.command, budget)
            }
            is RoundtableEnvelopeRequestBody.Outcome -> operation(body.operationId)
            is RoundtableEnvelopeRequestBody.Screen -> body.selectedTxid?.let(::label)
            is RoundtableEnvelopeRequestBody.Preparation -> operation(body.operationId)
            is RoundtableEnvelopeRequestBody.Failure -> operation(body.operationId)
            RoundtableEnvelopeRequestBody.Projection -> Unit
        }
    }
    private fun RoundtableEnvelopeResponseBody.anyMotion(matches: (RoundtableSessionMotion) -> Boolean): Boolean {
        fun detail(d: RoundtableSessionProposalDetail?) = d != null && (matches(d.motion) || d.overlaps.any(matches))
        fun projection(p: RoundtableSessionProjection) = p.snapshot.motions.any(matches) || p.window.motions.any(matches) ||
            p.overview.attention.any(matches) || detail(p.selectedDetail)
        return when (this) {
            is RoundtableEnvelopeResponseBody.Wallet -> snapshot.motions.any(matches)
            is RoundtableEnvelopeResponseBody.Relay -> snapshot.motions.any(matches)
            is RoundtableEnvelopeResponseBody.Archive -> (result as? RoundtableArchiveResult.Verified)?.snapshot?.motions?.any(matches) == true
            is RoundtableEnvelopeResponseBody.LocalState -> (result as? RoundtableLocalStateResult.Snapshot)?.snapshot?.motions?.any(matches) == true
            is RoundtableEnvelopeResponseBody.Screen -> when (val s = screen) {
                is RoundtableScreen.Ready -> projection(s.projection)
                is RoundtableScreen.Pending -> s.snapshot.motions.any(matches)
                RoundtableScreen.Deferred -> false
            }
            is RoundtableEnvelopeResponseBody.Projection -> projection(projection)
            is RoundtableEnvelopeResponseBody.Prepared -> detail(review?.detail)
            is RoundtableEnvelopeResponseBody.Opening -> detail(facts.detail) || detail(facts.review?.detail)
            is RoundtableEnvelopeResponseBody.ProposalQuery -> when (val r = result) {
                is RoundtableProposalQueryResult.Detail -> detail(r.detail)
                is RoundtableProposalQueryResult.Page -> r.page.motions.any(matches)
                is RoundtableProposalQueryResult.Window -> r.window.motions.any(matches)
            }
            else -> false
        }
    }

    private fun RoundtableSessionProposalDetail?.hasUnknownContribution() =
        this?.memberDecisions?.any { it.ownContribution == RoundtableSessionOwnContribution.UNKNOWN } == true

    private fun RoundtableEnvelopeResponseBody.hasUnknownContribution() = when (this) {
        is RoundtableEnvelopeResponseBody.Projection -> projection.selectedDetail.hasUnknownContribution()
        is RoundtableEnvelopeResponseBody.Screen -> (screen as? RoundtableScreen.Ready)?.projection?.selectedDetail.hasUnknownContribution()
        is RoundtableEnvelopeResponseBody.Prepared -> review?.detail.hasUnknownContribution()
        is RoundtableEnvelopeResponseBody.Opening -> facts.detail.hasUnknownContribution() || facts.review?.detail.hasUnknownContribution()
        is RoundtableEnvelopeResponseBody.ProposalQuery -> (result as? RoundtableProposalQueryResult.Detail)?.detail.hasUnknownContribution()
        else -> false
    }

    private fun RoundtableEnvelopeResponseBody.walletSnapshot(): RoundtableSessionSnapshot? = when (this) {
            is RoundtableEnvelopeResponseBody.Wallet -> snapshot
            is RoundtableEnvelopeResponseBody.Relay -> snapshot
            is RoundtableEnvelopeResponseBody.Archive -> (result as? RoundtableArchiveResult.Verified)?.snapshot
            is RoundtableEnvelopeResponseBody.LocalState -> (result as? RoundtableLocalStateResult.Snapshot)?.snapshot
            is RoundtableEnvelopeResponseBody.Projection -> projection.snapshot
            is RoundtableEnvelopeResponseBody.Screen -> when (val s = screen) {
                is RoundtableScreen.Ready -> s.projection.snapshot
                is RoundtableScreen.Pending -> s.snapshot
                RoundtableScreen.Deferred -> null
            }
            else -> null
        }
    private fun RoundtableEnvelopeResponseBody.hasPaymentDisplayUpdate(): Boolean {
        val snapshot = walletSnapshot()
        val review = when (this) {
            is RoundtableEnvelopeResponseBody.Opening -> facts.review
            is RoundtableEnvelopeResponseBody.Prepared -> review
            else -> null
        }
        return this is RoundtableEnvelopeResponseBody.Command && outcome.status == RoundtableSessionCommandStatus.DECLINE_NOT_SAVED ||
            snapshot?.transactions?.any { it.selfTransferSat != null || it.firstSeen != null } == true ||
            review?.payment?.selfTransferSat != null || anyMotion { it.payment?.selfTransferSat != null }
    }

    private fun validate(value: RoundtableEnvelopeResponse) {
        header(value.version, value.channel, value.message)
        if (value.version < 30u && (value.body as? RoundtableEnvelopeResponseBody.Command)?.outcome?.status == RoundtableSessionCommandStatus.APPROVAL_NOT_SAVED)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 29u && value.body.walletSnapshot()?.transactions?.any { it.recipientAddress != null } == true)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 28u && value.body.hasPaymentDisplayUpdate()) throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        val failure = when (val body = value.body) {
            is RoundtableEnvelopeResponseBody.Failure -> body.failure
            is RoundtableEnvelopeResponseBody.Command -> body.failure
            else -> null
        }
        if (value.version < 25u && failure?.reason in setOf(RoundtableCommandFailureReason.RECIPIENT_ENCODING, RoundtableCommandFailureReason.RECIPIENT_NETWORK,
                RoundtableCommandFailureReason.SIGNET_RECIPIENT_NETWORK, RoundtableCommandFailureReason.RECIPIENT_TYPE,
                RoundtableCommandFailureReason.PAYMENT_AMOUNT, RoundtableCommandFailureReason.DUST_AMOUNT, RoundtableCommandFailureReason.FEE_RATE))
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 26u && value.body.anyMotion { motion ->
                motion.tally?.let { tally -> tally.work == RoundtableSessionTallyWorkState.VERIFYING ||
                    tally.sessions.any { it.state == RoundtableSessionTallyWorkState.VERIFYING } } == true
            }) throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 24u && value.body.anyMotion { it.tally?.canReviewReplacement == true })
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 23u && value.body.anyMotion { it.phase == RoundtableSessionMotionPhase.DECLINED_HERE })
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 22u && value.body.hasUnknownContribution())
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 19u && value.body is RoundtableEnvelopeResponseBody.Diagnostic)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 18u && value.body is RoundtableEnvelopeResponseBody.FactorySetup)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 17u && value.body is RoundtableEnvelopeResponseBody.SessionLifecycle)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 13u && value.body is RoundtableEnvelopeResponseBody.Invitation)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 11u && value.body is RoundtableEnvelopeResponseBody.PrivateReady)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 9u && value.body is RoundtableEnvelopeResponseBody.Opening)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 8u && value.body is RoundtableEnvelopeResponseBody.PublicRead)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 7u && value.body is RoundtableEnvelopeResponseBody.LocalState)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 6u && value.body is RoundtableEnvelopeResponseBody.ProposalQuery)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 5u && value.body is RoundtableEnvelopeResponseBody.Fault)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 4u && (value.body is RoundtableEnvelopeResponseBody.Wallet || value.body is RoundtableEnvelopeResponseBody.Relay))
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        if (value.version < 3u && value.body is RoundtableEnvelopeResponseBody.Archive)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        label(value.request)
        if (value.version == 1.toUShort() && (value.body is RoundtableEnvelopeResponseBody.Screen ||
            value.body is RoundtableEnvelopeResponseBody.Prepared || value.body is RoundtableEnvelopeResponseBody.Failure))
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.VERSION)
        when (val body = value.body) {
            is RoundtableEnvelopeResponseBody.Diagnostic -> body.result.validate()
            is RoundtableEnvelopeResponseBody.FactorySetup -> body.result.validate()
            is RoundtableEnvelopeResponseBody.SessionLifecycle -> Unit

            is RoundtableEnvelopeResponseBody.Invitation -> (body.result as? RoundtableInvitationResult.Installed)?.let { label(it.decisionId) } ?: Unit
            is RoundtableEnvelopeResponseBody.Archive -> label(body.file)

            is RoundtableEnvelopeResponseBody.Opening -> body.facts.validate()
            is RoundtableEnvelopeResponseBody.Screen -> when (val screen = body.screen) {
                is RoundtableScreen.Pending -> if (!screen.snapshot.storagePending) identity()
                is RoundtableScreen.Ready -> if (screen.projection.snapshot.storagePending) identity()
                RoundtableScreen.Deferred -> Unit
            }
            is RoundtableEnvelopeResponseBody.Prepared -> { operation(body.operationId); body.review?.let { label(it.reference) } }
            is RoundtableEnvelopeResponseBody.Failure -> operation(body.operationId)
            else -> Unit
        }
        if (value.body is RoundtableEnvelopeResponseBody.Command) {
            operation(value.body.outcome.operationId)
            value.body.outcome.txid?.let(::label)
        }
    }
    private fun readRequestBody(value: JsonElement): RoundtableEnvelopeRequestBody {
        if (value is kotlinx.serialization.json.JsonPrimitive) {
            if (text(value) != "Projection") malformed()
            return RoundtableEnvelopeRequestBody.Projection
        }
        val (kind, data) = variant(value)
        return when (kind) {
            "Diagnostic" -> fields(data,"action","resources").let {
                RoundtableEnvelopeRequestBody.Diagnostic(RoundtableEnvelopeDiagnostic.readAction(it.getValue("action")),text(it.getValue("resources")))
            }
            "FactorySetup" -> fields(data,"action","resources").let {
                RoundtableEnvelopeRequestBody.FactorySetup(RoundtableEnvelopeFactorySetup.readAction(it.getValue("action")),text(it.getValue("resources")))
            }
            "SessionLifecycle" -> fields(data,"action","resources","now").let {
                RoundtableEnvelopeRequestBody.SessionLifecycle(RoundtableEnvelopeSessionLifecycle.readAction(it.getValue("action")),text(it.getValue("resources")),u64(it.getValue("now")))
            }

            "Invitation" -> fields(data, "action", "resources", "now", "budget_ms").let {
                RoundtableEnvelopeRequestBody.Invitation(RoundtableEnvelopeInvitation.readAction(it.getValue("action")),
                    optional(it.getValue("resources"), ::text), u64(it.getValue("now")), u64(it.getValue("budget_ms")))
            }

            "PrivateRead" -> fields(data, "action", "now", "budget_ms").let {
                val action = it.getValue("action")
                if (action is kotlinx.serialization.json.JsonPrimitive) {
                    if (text(action) != "SoftwareCustodyWords") malformed()
                } else {
                    val (name, payload) = variant(action)
                    if (name != "SoftwareCustodyWords" || payload != kotlinx.serialization.json.JsonNull) malformed()
                }
                RoundtableEnvelopeRequestBody.PrivateRead(u64(it.getValue("now")), u64(it.getValue("budget_ms")))
            }

            "Opening" -> fields(data, "action", "now", "budget_ms").let {
                RoundtableEnvelopeRequestBody.Opening(RoundtableEnvelopeOpening.readAction(it.getValue("action")), u64(it.getValue("now")), u64(it.getValue("budget_ms")))
            }
            "PublicRead" -> fields(data,"action","now","budget_ms").let { RoundtableEnvelopeRequestBody.PublicRead(RoundtableEnvelopePublicRead.readAction(it.getValue("action")),u64(it.getValue("now")),u64(it.getValue("budget_ms"))) }
            "LocalState" -> fields(data, "action", "now", "budget_ms").let {
                RoundtableEnvelopeRequestBody.LocalState(RoundtableEnvelopeLocalState.readAction(it.getValue("action")), u64(it.getValue("now")), optional(it.getValue("budget_ms"), ::u64))
            }
            "ProposalQuery" -> fields(data, "query", "now").let {
                RoundtableEnvelopeRequestBody.ProposalQuery(RoundtableEnvelopeProposal.readQuery(it.getValue("query")), u64(it.getValue("now")))
            }
            "Wallet" -> {
                val obj = data as? kotlinx.serialization.json.JsonObject ?: malformed()
                val v = if ("context" in obj) fields(obj, "endpoint", "operation", "context") else fields(obj, "endpoint", "operation")
                val context = v["context"]?.let {
                    val ctx = fields(it, "operation_id", "parent_operation_id", "root_operation_id", "trigger")
                    RoundtableOperationContext(text(ctx.getValue("operation_id")), optional(ctx.getValue("parent_operation_id"), ::text),
                        text(ctx.getValue("trigger")), optional(ctx.getValue("root_operation_id"), ::text))
                }
                RoundtableEnvelopeRequestBody.Wallet(text(v.getValue("endpoint")), RoundtableEnvelopeNetwork.readWallet(v.getValue("operation")), context)
            }
            "Relay" -> {
                val v = fields(data, "operation", "now")
                RoundtableEnvelopeRequestBody.Relay(RoundtableEnvelopeNetwork.readRelay(v.getValue("operation")), u64(v.getValue("now")))
            }
            "Archive" -> {
                val v = fields(data, "file", "action", "now")
                RoundtableEnvelopeRequestBody.Archive(text(v.getValue("file")), RoundtableEnvelopeArchive.readAction(v.getValue("action")), u64(v.getValue("now")))
            }
            "Projection" -> {
                if (data != JsonNull) malformed()
                RoundtableEnvelopeRequestBody.Projection
            }
            "Execute" -> {
                val v = fields(data, "operation_id", "command", "review")
                RoundtableEnvelopeRequestBody.Execute(text(v.getValue("operation_id")), readCommand(v.getValue("command")),
                    optional(v.getValue("review"), ::text))
            }
            "Outcome" -> RoundtableEnvelopeRequestBody.Outcome(text(fields(data, "operation_id").getValue("operation_id")))
            "Preparation" -> RoundtableEnvelopeRequestBody.Preparation(text(fields(data, "operation_id").getValue("operation_id")))
            "Failure" -> RoundtableEnvelopeRequestBody.Failure(text(fields(data, "operation_id").getValue("operation_id")))
            "Screen" -> {
                val v = fields(data, "selected_txid", "now")
                RoundtableEnvelopeRequestBody.Screen(optional(v.getValue("selected_txid"), ::text), u64(v.getValue("now")))
            }
            else -> malformed()
        }
    }
    private fun writeRequestBody(value: RoundtableEnvelopeRequestBody, b: Budget): JsonElement = when (value) {
        is RoundtableEnvelopeRequestBody.Diagnostic -> record(b,"Diagnostic" to record(b,
            "action" to RoundtableEnvelopeDiagnostic.writeAction(value.action,b),"resources" to text(value.resources,b)))
        is RoundtableEnvelopeRequestBody.FactorySetup -> record(b,"FactorySetup" to record(b,
            "action" to RoundtableEnvelopeFactorySetup.writeAction(value.action,b),"resources" to text(value.resources,b)))
        is RoundtableEnvelopeRequestBody.SessionLifecycle -> record(b,"SessionLifecycle" to record(b,
            "action" to RoundtableEnvelopeSessionLifecycle.writeAction(value.action,b),"resources" to text(value.resources,b),"now" to u64(value.now,b)))

        is RoundtableEnvelopeRequestBody.Invitation -> record(b, "Invitation" to record(b,
            "action" to RoundtableEnvelopeInvitation.writeAction(value.action, b), "resources" to optional(value.resources, b) { text(it, b) },
            "now" to u64(value.now, b), "budget_ms" to u64(value.budgetMs, b)))

        is RoundtableEnvelopeRequestBody.PrivateRead -> record(b, "PrivateRead" to record(b,
            "action" to text("SoftwareCustodyWords", b), "now" to u64(value.now, b), "budget_ms" to u64(value.budgetMs, b)))

        is RoundtableEnvelopeRequestBody.Opening -> record(b, "Opening" to record(b,
            "action" to RoundtableEnvelopeOpening.writeAction(value.txid,b), "now" to u64(value.now,b), "budget_ms" to u64(value.budgetMs,b)))
        is RoundtableEnvelopeRequestBody.PublicRead -> record(b,"PublicRead" to record(b,"action" to RoundtableEnvelopePublicRead.writeAction(value.action,b),"now" to u64(value.now,b),"budget_ms" to u64(value.budgetMs,b)))
        is RoundtableEnvelopeRequestBody.LocalState -> record(b, "LocalState" to record(b, "action" to RoundtableEnvelopeLocalState.writeAction(value.action,b), "now" to u64(value.now,b), "budget_ms" to optional(value.budgetMs,b) { u64(it,b) }))
        is RoundtableEnvelopeRequestBody.ProposalQuery -> record(b, "ProposalQuery" to record(b, "query" to RoundtableEnvelopeProposal.writeQuery(value.query,b), "now" to u64(value.now,b)))
        is RoundtableEnvelopeRequestBody.Wallet -> {
            val body = mutableListOf("endpoint" to text(value.endpoint, b), "operation" to RoundtableEnvelopeNetwork.writeWallet(value.operation, b))
            value.context?.let { ctx -> body.add("context" to record(b,
                "operation_id" to text(ctx.operationId, b), "parent_operation_id" to optional(ctx.parentOperationId,b){ text(it,b) },
                "root_operation_id" to optional(ctx.rootOperationId,b){ text(it,b) }, "trigger" to text(ctx.trigger ?: malformed(), b))) }
            record(b, "Wallet" to record(b, *body.toTypedArray()))
        }
        is RoundtableEnvelopeRequestBody.Relay -> record(b, "Relay" to record(b,
            "operation" to RoundtableEnvelopeNetwork.writeRelay(value.operation, b), "now" to u64(value.now, b)))
        is RoundtableEnvelopeRequestBody.Archive -> record(b, "Archive" to record(b,
            "file" to text(value.file, b), "action" to RoundtableEnvelopeArchive.writeAction(value.action, b), "now" to u64(value.now, b)))
        is RoundtableEnvelopeRequestBody.Execute -> record(b, "Execute" to record(b,
            "operation_id" to text(value.operationId, b), "command" to writeCommand(value.command, b),
            "review" to optional(value.review, b) { text(it, b) },
        ))
        is RoundtableEnvelopeRequestBody.Outcome -> record(b, "Outcome" to record(b, "operation_id" to text(value.operationId, b)))
        is RoundtableEnvelopeRequestBody.Screen -> record(b, "Screen" to record(b,
            "selected_txid" to optional(value.selectedTxid, b) { text(it, b) }, "now" to u64(value.now, b)))
        is RoundtableEnvelopeRequestBody.Preparation -> record(b, "Preparation" to record(b, "operation_id" to text(value.operationId, b)))
        is RoundtableEnvelopeRequestBody.Failure -> record(b, "Failure" to record(b, "operation_id" to text(value.operationId, b)))
        RoundtableEnvelopeRequestBody.Projection -> text("Projection", b)
    }
    private fun readResponseBody(value: JsonElement): RoundtableEnvelopeResponseBody {
        val (kind, data) = variant(value)
        return when (kind) {
            "Diagnostic" -> RoundtableEnvelopeResponseBody.Diagnostic(RoundtableEnvelopeDiagnostic.readResult(data))
            "FactorySetup" -> RoundtableEnvelopeResponseBody.FactorySetup(RoundtableEnvelopeFactorySetup.readResult(data))
            "SessionLifecycle" -> RoundtableEnvelopeResponseBody.SessionLifecycle(RoundtableEnvelopeSessionLifecycle.readResult(data))

            "Invitation" -> RoundtableEnvelopeResponseBody.Invitation(RoundtableEnvelopeInvitation.readResult(data))

            "PrivateReady" -> { fields(data); RoundtableEnvelopeResponseBody.PrivateReady }

            "Opening" -> RoundtableEnvelopeResponseBody.Opening(RoundtableEnvelopeOpening.read(data))
            "PublicRead" -> RoundtableEnvelopeResponseBody.PublicRead(RoundtableEnvelopePublicRead.readResult(data))
            "LocalState" -> RoundtableEnvelopeResponseBody.LocalState(RoundtableEnvelopeLocalState.readResult(data))
            "ProposalQuery" -> RoundtableEnvelopeResponseBody.ProposalQuery(RoundtableEnvelopeProposal.readResult(data))
            "Fault" -> RoundtableEnvelopeResponseBody.Fault(RoundtableEnvelopeFault.read(data))
            "Wallet" -> RoundtableEnvelopeResponseBody.Wallet(RoundtableEnvelopeProjection.readSnapshot(data))
            "Relay" -> RoundtableEnvelopeResponseBody.Relay(RoundtableEnvelopeProjection.readSnapshot(data))
            "Archive" -> {
                val v = fields(data, "file", "result")
                RoundtableEnvelopeResponseBody.Archive(text(v.getValue("file")), RoundtableEnvelopeArchive.readResult(v.getValue("result")))
            }
            "Command" -> {
                val v = fields(data, "outcome", "failure")
                RoundtableEnvelopeResponseBody.Command(readOutcome(v.getValue("outcome")), optional(v.getValue("failure"), ::readFailure))
            }
            "Projection" -> RoundtableEnvelopeResponseBody.Projection(RoundtableEnvelopeProjection.readProjection(data))
            "Screen" -> RoundtableEnvelopeResponseBody.Screen(RoundtableEnvelopeScreen.read(data))
            "Prepared" -> {
                val v = fields(data, "operation_id", "review")
                RoundtableEnvelopeResponseBody.Prepared(text(v.getValue("operation_id")), optional(v.getValue("review"), RoundtableEnvelopeScreen::readReview))
            }
            "Failure" -> {
                val v = fields(data, "operation_id", "failure")
                RoundtableEnvelopeResponseBody.Failure(text(v.getValue("operation_id")), optional(v.getValue("failure"), ::readFailure))
            }
            else -> malformed()
        }
    }
    private fun writeResponseBody(value: RoundtableEnvelopeResponseBody, b: Budget): JsonElement = when (value) {
        is RoundtableEnvelopeResponseBody.Diagnostic -> record(b,"Diagnostic" to RoundtableEnvelopeDiagnostic.writeResult(value.result,b))
        is RoundtableEnvelopeResponseBody.FactorySetup -> record(b,"FactorySetup" to RoundtableEnvelopeFactorySetup.writeResult(value.result,b))
        is RoundtableEnvelopeResponseBody.SessionLifecycle -> record(b,"SessionLifecycle" to RoundtableEnvelopeSessionLifecycle.writeResult(value.result,b))

        is RoundtableEnvelopeResponseBody.Invitation -> record(b, "Invitation" to RoundtableEnvelopeInvitation.writeResult(value.result, b))

        RoundtableEnvelopeResponseBody.PrivateReady -> record(b, "PrivateReady" to record(b))

        is RoundtableEnvelopeResponseBody.Opening -> record(b, "Opening" to RoundtableEnvelopeOpening.write(value.facts,b))
        is RoundtableEnvelopeResponseBody.PublicRead -> record(b,"PublicRead" to RoundtableEnvelopePublicRead.writeResult(value.result,b))
        is RoundtableEnvelopeResponseBody.LocalState -> record(b, "LocalState" to RoundtableEnvelopeLocalState.writeResult(value.result,b))
        is RoundtableEnvelopeResponseBody.ProposalQuery -> record(b, "ProposalQuery" to RoundtableEnvelopeProposal.writeResult(value.result,b))
        is RoundtableEnvelopeResponseBody.Fault -> record(b, "Fault" to RoundtableEnvelopeFault.write(value.failure, b))
        is RoundtableEnvelopeResponseBody.Wallet -> record(b, "Wallet" to RoundtableEnvelopeProjection.writeSnapshot(value.snapshot, b))
        is RoundtableEnvelopeResponseBody.Relay -> record(b, "Relay" to RoundtableEnvelopeProjection.writeSnapshot(value.snapshot, b))
        is RoundtableEnvelopeResponseBody.Archive -> record(b, "Archive" to record(b,
            "file" to text(value.file, b), "result" to RoundtableEnvelopeArchive.writeResult(value.result, b)))
        is RoundtableEnvelopeResponseBody.Command -> record(b, "Command" to record(b,
            "outcome" to writeOutcome(value.outcome, b), "failure" to optional(value.failure, b) { writeFailure(it, b) },
        ))
        is RoundtableEnvelopeResponseBody.Projection -> record(b, "Projection" to RoundtableEnvelopeProjection.writeProjection(value.projection, b))
        is RoundtableEnvelopeResponseBody.Screen -> record(b, "Screen" to RoundtableEnvelopeScreen.write(value.screen, b))
        is RoundtableEnvelopeResponseBody.Prepared -> record(b, "Prepared" to record(b, "operation_id" to text(value.operationId, b),
            "review" to optional(value.review, b) { RoundtableEnvelopeScreen.writeReview(it, b) }))
        is RoundtableEnvelopeResponseBody.Failure -> record(b, "Failure" to record(b, "operation_id" to text(value.operationId, b),
            "failure" to optional(value.failure, b) { writeFailure(it, b) }))
    }
    private fun readCommand(value: JsonElement): RoundtableSessionCommand {
        if (value is kotlinx.serialization.json.JsonPrimitive) {
            if (text(value) != "Decline") malformed()
            return RoundtableSessionCommand.Decline
        }
        val (kind, data) = variant(value)
        return when (kind) {
            "Decline" -> {
                if (data != JsonNull) malformed()
                RoundtableSessionCommand.Decline
            }
            "PreparePayment" -> {
                val v = fields(data, "recipient", "amount_sat", "fee_rate_sat_per_vb", "endpoint")
                RoundtableSessionCommand.PreparePayment(text(v.getValue("recipient")), u64(v.getValue("amount_sat")),
                    u64(v.getValue("fee_rate_sat_per_vb")), text(v.getValue("endpoint")))
            }
            "PrepareReplacement" -> {
                val v = fields(data, "parent_txid", "recipient", "amount_sat", "fee_rate_sat_per_vb", "endpoint")
                RoundtableSessionCommand.PrepareReplacement(text(v.getValue("parent_txid")), text(v.getValue("recipient")),
                    u64(v.getValue("amount_sat")), u64(v.getValue("fee_rate_sat_per_vb")), text(v.getValue("endpoint")))
            }
            "Resume", "Approve" -> {
                val v = fields(data, "endpoint", "acknowledgement")
                val endpoint = text(v.getValue("endpoint"))
                val acknowledgement = optional(v.getValue("acknowledgement"), ::text)
                if (kind == "Resume") RoundtableSessionCommand.Resume(endpoint, acknowledgement)
                else RoundtableSessionCommand.Approve(endpoint, acknowledgement)
            }
            "Republish" -> RoundtableSessionCommand.Republish(text(fields(data, "txid").getValue("txid")))
            else -> malformed()
        }
    }
    private fun writeCommand(value: RoundtableSessionCommand, b: Budget): JsonElement = when (value) {
        is RoundtableSessionCommand.PreparePayment -> record(b, "PreparePayment" to record(b,
            "recipient" to text(value.recipient, b), "amount_sat" to u64(value.amountSat, b),
            "fee_rate_sat_per_vb" to u64(value.feeRateSatPerVb, b), "endpoint" to text(value.endpoint, b),
        ))
        is RoundtableSessionCommand.PrepareReplacement -> record(b, "PrepareReplacement" to record(b,
            "parent_txid" to text(value.parentTxid, b), "recipient" to text(value.recipient, b),
            "amount_sat" to u64(value.amountSat, b), "fee_rate_sat_per_vb" to u64(value.feeRateSatPerVb, b),
            "endpoint" to text(value.endpoint, b),
        ))
        RoundtableSessionCommand.Decline -> text("Decline", b)
        is RoundtableSessionCommand.Resume -> record(b, "Resume" to record(b,
            "endpoint" to text(value.endpoint, b), "acknowledgement" to optional(value.acknowledgement, b) { text(it, b) },
        ))
        is RoundtableSessionCommand.Approve -> record(b, "Approve" to record(b,
            "endpoint" to text(value.endpoint, b), "acknowledgement" to optional(value.acknowledgement, b) { text(it, b) },
        ))
        is RoundtableSessionCommand.Republish -> record(b, "Republish" to record(b, "txid" to text(value.txid, b)))
    }
    private fun readOutcome(value: JsonElement): RoundtableSessionCommandOutcome {
        val v = fields(value, "operation_id", "status", "txid", "refresh_pending", "execution_generation", "invocation", "signed")
        return RoundtableSessionCommandOutcome(
            text(v.getValue("operation_id")), readEnum(v.getValue("status"), statuses), optional(v.getValue("txid"), ::text),
            bool(v.getValue("refresh_pending")), optional(v.getValue("execution_generation"), ::u64),
            readEnum(v.getValue("invocation"), invocations), optional(v.getValue("signed"), ::bool),
        )
    }
    private fun writeOutcome(value: RoundtableSessionCommandOutcome, b: Budget): JsonElement = record(b,
        "operation_id" to text(value.operationId, b), "status" to writeEnum(value.status, statuses, b),
        "txid" to optional(value.txid, b) { text(it, b) }, "refresh_pending" to bool(value.refreshPending, b),
        "execution_generation" to optional(value.executionGeneration, b) { u64(it, b) },
        "invocation" to writeEnum(value.invocation, invocations, b), "signed" to optional(value.signed, b) { bool(it, b) },
    )
    private fun readFailure(value: JsonElement): RoundtableCommandFailure {
        val v = fields(value, "reason", "stage")
        return RoundtableCommandFailure(readEnum(v.getValue("reason"), reasons), readEnum(v.getValue("stage"), stages))
    }
    private fun writeFailure(value: RoundtableCommandFailure, b: Budget): JsonElement = record(b,
        "reason" to writeEnum(value.reason, reasons, b), "stage" to writeEnum(value.stage, stages, b),
    )
    private fun <T> readEnum(value: JsonElement, values: Map<T, String>): T =
        values.entries.firstOrNull { it.value == text(value) }?.key ?: malformed()
    private fun <T> writeEnum(value: T, values: Map<T, String>, b: Budget): JsonElement = text(values[value] ?: malformed(), b)

    private val statuses = mapOf(RoundtableSessionCommandStatus.NOT_FOUND to "NotFound",
        RoundtableSessionCommandStatus.COMPLETED to "Completed", RoundtableSessionCommandStatus.NEEDS_RECONCILE to "NeedsReconcile",
        RoundtableSessionCommandStatus.DECLINE_NOT_SAVED to "DeclineNotSaved", RoundtableSessionCommandStatus.APPROVAL_NOT_SAVED to "ApprovalNotSaved")
    private val invocations = mapOf(RoundtableCommandInvocation.NOT_STARTED to "NotStarted",
        RoundtableCommandInvocation.MAY_HAVE_STARTED to "MayHaveStarted", RoundtableCommandInvocation.COMPLETED to "Completed")
    private val reasons = mapOf(
        RoundtableCommandFailureReason.BUSY to "Busy",
        RoundtableCommandFailureReason.EVIDENCE_CHANGED to "EvidenceChanged",
        RoundtableCommandFailureReason.BACKEND_UNAVAILABLE to "BackendUnavailable",
        RoundtableCommandFailureReason.TIMED_OUT to "TimedOut",
        RoundtableCommandFailureReason.CANCELED to "Canceled",
        RoundtableCommandFailureReason.INVALID_PAYMENT to "InvalidPayment",
        RoundtableCommandFailureReason.RECIPIENT_ENCODING to "RecipientEncoding",
        RoundtableCommandFailureReason.RECIPIENT_NETWORK to "RecipientNetwork",
        RoundtableCommandFailureReason.SIGNET_RECIPIENT_NETWORK to "SignetRecipientNetwork",
        RoundtableCommandFailureReason.RECIPIENT_TYPE to "RecipientType",
        RoundtableCommandFailureReason.PAYMENT_AMOUNT to "PaymentAmount",
        RoundtableCommandFailureReason.DUST_AMOUNT to "DustAmount",
        RoundtableCommandFailureReason.FEE_RATE to "FeeRate",
        RoundtableCommandFailureReason.INSUFFICIENT_FUNDS to "InsufficientFunds",
        RoundtableCommandFailureReason.STORAGE_UNAVAILABLE to "StorageUnavailable",
        RoundtableCommandFailureReason.SIGNING_DATA_CHECKING to "SigningDataChecking",
        RoundtableCommandFailureReason.SIGNING_DATA_INSUFFICIENT to "SigningDataInsufficient",
        RoundtableCommandFailureReason.SIGNING_EVIDENCE_UNAVAILABLE to "SigningEvidenceUnavailable",
        RoundtableCommandFailureReason.CHAIN_UNAVAILABLE to "ChainUnavailable",
        RoundtableCommandFailureReason.CAPACITY_UNAVAILABLE to "CapacityUnavailable",
        RoundtableCommandFailureReason.SIGNING_RECOVERY_REQUIRED to "SigningRecoveryRequired",
        RoundtableCommandFailureReason.SIGNING_POLICY_CHANGING to "SigningPolicyChanging",
        RoundtableCommandFailureReason.SIGNING_ROUTE_BLOCKED to "SigningRouteBlocked",
        RoundtableCommandFailureReason.UNKNOWN to "Unknown",
    )
    private val stages = mapOf(
        RoundtableCommandFailureStage.COMMAND to "Command", RoundtableCommandFailureStage.SYNC_WALLET to "SyncWallet",
        RoundtableCommandFailureStage.WALLET_OPEN to "WalletOpen", RoundtableCommandFailureStage.RESERVED_INPUTS to "ReservedInputs",
        RoundtableCommandFailureStage.BUILD_CANDIDATE to "BuildCandidate", RoundtableCommandFailureStage.COMMIT_CANDIDATE to "CommitCandidate",
        RoundtableCommandFailureStage.REVIEW_PAYMENT to "ReviewPayment", RoundtableCommandFailureStage.PAYMENT_PROJECTION to "PaymentProjection",
        RoundtableCommandFailureStage.PROJECT_MOTIONS to "ProjectMotions", RoundtableCommandFailureStage.REVIEW to "Review",
        RoundtableCommandFailureStage.APPROVE to "Approve", RoundtableCommandFailureStage.MUSIG2 to "Musig2",
        RoundtableCommandFailureStage.FROST to "Frost", RoundtableCommandFailureStage.UNKNOWN to "Unknown",
    )
}
