/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.roundtable.engine.engineDepositFile
import org.roundtable.engine.engineRelease

/**
 * Reading an invitation from QR codes with a camera, as the desktop host does it
 * (DesktopInvitationScanController). A camera belongs to the page, so the page runs it, reads the
 * codes and puts the invitation together under the QR transport's own rules. This host says what
 * the scanner screen shows, and takes the finished invitation through the same engine checks as
 * a chosen file. Nothing here accepts an invitation: a scan ends at the review, as a file does.
 */
internal class BrowserInvitationScan(
    private val scope: CoroutineScope,
    private val model: RoundtableViewModel,
    private val post: (RoundtableHostToPage) -> Unit,
) {
    /** Whether the page has a camera to ask for and a reader that starts. Until it says so, it has not. */
    var pageCanScan = false
    /** True from the person's "scan" until the scanner closes or hands over an invitation. */
    private var scanning = false
    private var admission: Job? = null

    private fun show(phase: RoundtableInvitationScannerPhase) = model.updateInvitationScannerUiState(RoundtableInvitationScannerUiState(phase))

    /** The person asked to scan; the view model has already put the scanner screen up. */
    fun open() {
        stop()
        if (!pageCanScan) { show(RoundtableInvitationScannerPhase.UNAVAILABLE); return }
        scanning = true
        post(RoundtableHostToPage.ScanInvitation)
    }

    /** The scanner closed: the camera stops and a check under way is abandoned. */
    fun close() {
        stop()
        model.updateInvitationScannerUiState(null)
    }

    private fun stop() {
        scanning = false
        admission?.cancel()
        admission = null
        post(RoundtableHostToPage.StopInvitationScan)
    }

    /** The page says where its scan has got to. Starting and checking are this host's own to say. */
    fun said(state: RoundtableInvitationScannerUiState) {
        if (!scanning || admission != null) return
        when (state.phase) {
            RoundtableInvitationScannerPhase.STARTING, RoundtableInvitationScannerPhase.CHECKING -> return
            RoundtableInvitationScannerPhase.SCANNING, RoundtableInvitationScannerPhase.COLLECTING, RoundtableInvitationScannerPhase.INVALID,
            RoundtableInvitationScannerPhase.PERMISSION_DENIED, RoundtableInvitationScannerPhase.UNAVAILABLE, RoundtableInvitationScannerPhase.TIMED_OUT -> Unit
        }
        model.updateInvitationScannerUiState(state)
    }

    /** The page read a whole invitation. One is taken per scan; anything else is wiped unread. */
    fun scanned(bytes: ByteArray) {
        if (!scanning || admission != null) { bytes.fill(0); return }
        admission = scope.launch { admit(bytes) }
    }

    private suspend fun admit(bytes: ByteArray) {
        var importStarted = false
        try {
            show(RoundtableInvitationScannerPhase.CHECKING)
            importStarted = model.tryStartInvitationImport(RoundtableInvitationSource.QR)
            if (!importStarted) { show(RoundtableInvitationScannerPhase.INVALID); return }
            model.clearMessage()
            val handle = engineDepositFile(bytes)
            try { model.importInvitationFromFileDescriptor(handle) } finally { engineRelease(handle) }
            // The review is on the screen now, or the engine's reason there is none.
            scanning = false
            model.updateInvitationScannerUiState(null)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            println("RoundTable host: a scanned invitation could not be checked (${failure::class.simpleName})")
            model.invitationReadFailed()
            show(RoundtableInvitationScannerPhase.INVALID)
        } finally {
            bytes.fill(0)
            if (importStarted) model.finishInvitationImport()
            admission = null
        }
    }
}
