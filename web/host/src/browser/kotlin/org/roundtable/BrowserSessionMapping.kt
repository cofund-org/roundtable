/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import org.roundtable.engine.BrowserTableOperationContext
import org.roundtable.engine.BrowserTablePageDirection

// The shared session code converts the binding's values to the app's session values at the
// native boundary (the value-mapping files of the Android and desktop native layer). In the
// browser the engine answers in the application envelope, so a binding value already is the
// app's value (EngineSession.kt), and each conversion returns what it is given.

internal fun RoundtableSessionSnapshot.toSessionValue() = this
internal fun RoundtableSessionProjection.toSessionValue() = this
internal fun RoundtableSessionPayment.toSessionValue() = this
internal fun RoundtableSessionProposalDetail.toSessionValue() = this
internal fun RoundtableSessionProposalPage.toSessionValue() = this
internal fun RoundtableSessionProposalWindow.toSessionValue() = this
internal fun RoundtableSessionProposalOverview.toSessionValue() = this
internal fun RoundtableSessionWalletFreshness.toSessionValue() = this
internal fun RoundtableSessionTallyRepairStatus.toSessionValue() = this
internal fun RoundtableSessionPublicDescriptors.toSessionValue() = this
internal fun RoundtableSessionApprovalReceipt.toSessionValue() = this
internal fun RoundtableInvitationDiagnostics.toApp() = this
internal fun RoundtableSessionCommand.toNative() = this
internal fun RoundtableSessionCommandOutcome.toSessionOutcome() = this
internal fun RoundtableCommandFailure.toSessionFailure() = this

internal fun RoundtableSessionPageDirection.toNative() = when (this) {
    RoundtableSessionPageDirection.AFTER -> BrowserTablePageDirection.AFTER
    RoundtableSessionPageDirection.BEFORE -> BrowserTablePageDirection.BEFORE
}

internal fun RoundtableOperationContext.native() = BrowserTableOperationContext(operationId = operationId,
    parentOperationId = parentOperationId, trigger = trigger ?: "host.unspecified", rootOperationId = rootOperationId)

/**
 * The opt-in recording of relay call costs that the JVM hosts' qualification runs use. The
 * browser records nothing: every call goes straight through.
 */
internal object NativeRelayCallerCost {
    class Job internal constructor() {
        fun <T> create(call: () -> T): T = call()
        fun <T : Any> wrap(job: RoundtableRetainedJob<T>): RoundtableRetainedJob<T> = job
    }
    private val disabled = Job()
    @Suppress("UNUSED_PARAMETER")
    fun job(operation: RoundtableRelayOperation): Job = disabled
}

// The invitation values likewise: the binding's records are aliases of the app's invitation
// values (EngineInvitations.kt).

internal fun RoundtableSessionDeliveryProgress.toSessionValue() = this
internal fun RoundtableSessionExecution.toSessionValue() = this
internal fun RoundtableInvitationSnapshotValue.toInvitationValue() = this
internal fun RoundtablePendingAcceptanceValue.toInvitationValue() = this
internal fun RoundtablePendingAcceptanceDetails.toInvitationValue() = this
internal fun RoundtableNotificationSnapshotValue.toInvitationValue() = this
internal fun RoundtableRetirementReceipt.toInvitationValue() = this
