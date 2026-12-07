/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow

/** Initialization could not safely obtain private storage. A new process may retry opening it. */
internal class UnavailableRoundtableRepository : RoundtableRepository {
    override val snapshots = MutableStateFlow<RoundtableSnapshot>(RoundtableSnapshot.Unavailable(
        RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE, retryAvailable = false,
    ))
    override val runtimeState = MutableStateFlow(RoundtableRuntimeState.STOPPED)
    override val runtimePauseReason = MutableStateFlow<RoundtableRuntimePauseReason?>(null)
    override val schedulerTelemetry = MutableSharedFlow<RoundtableSchedulerTelemetry>()
    override val motionApiAvailable = false
    private fun unavailable(): Nothing = throw RoundtableStorageUnavailable()
    override suspend fun resume() = Unit
    override fun onForeground() = Unit
    override fun onBackground() = Unit
    override suspend fun createTable(draft: RoundtableTableDraft) = unavailable()
    override suspend fun writeInvitationToFileDescriptor(seatNumber: Int, fileDescriptor: Int) = unavailable()
    override fun markShareSheetOpened(seatNumber: Int) = Unit
    override suspend fun admitInvitationFromFileDescriptor(fileDescriptor: Int) = InvitationAdmission.Invalid(snapshots.value.runtimeNotice)
    override fun selectTab(tab: WalletTab) = Unit
    override suspend fun refreshWallet() = unavailable()
    override suspend fun preparePayment(recipient: String, amountSats: Long, feeRateSatPerVbyte: Long) = unavailable()
    override fun selectPreparedPayment(motionId: String) = unavailable()
    override suspend fun openMotion(motionId: String) = unavailable()
    override fun closeMotion() = Unit
    override suspend fun approveAndSignMotion(motionId: String): RoundtableApprovalReceipt = unavailable()
    override suspend fun checkSavedSignatures(motionId: String) = unavailable()
    override suspend fun driveMotions() = unavailable()
    override suspend fun driveNow() = unavailable()
    override suspend fun captureRelayFeedDiagnostics() = unavailable()
    override suspend fun captureMotionRelayFeedDiagnostics(motionId: String): NativeProtectedOperationNewEventWatermark = unavailable()
}
