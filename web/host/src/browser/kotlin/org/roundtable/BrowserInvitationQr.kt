/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * A seat's invitation shown as QR codes, as the desktop host shows it
 * (DesktopFounderInvitationQrController): the seat is checked, the engine writes the invitation,
 * the seat is checked again just before anything becomes visible, and only the person's own
 * "I shared it" records the local marker. An invitation admits whoever holds it, so it is shown
 * only while its seat still stands and the page is in front of a person, and is wiped when the
 * view closes.
 *
 * The codes are drawn on the page, so the page makes them: this host hands it the invitation,
 * as it hands over the same bytes for a download, and the page answers with how many frames it
 * is showing. The screens get only that count, never the invitation.
 */
internal class BrowserInvitationQr(
    private val scope: CoroutineScope,
    private val model: RoundtableViewModel,
    /** What the engine writes into a fresh file handle. */
    private val written: suspend (suspend (Int) -> Unit) -> ByteArray,
    private val post: (RoundtableHostToPage) -> Unit,
) {
    data class Request(val seatNumber: Int, val contextToken: String?, val tableId: String?)

    private var generation = 0L
    private var requested: Request? = null
    private var preparation: Job? = null
    /** The request whose invitation the page was handed, until it is cleared. */
    private var handed: Request? = null
    /** Set once the page has said its codes are up. */
    private var showing: RoundtableInvitationQrUiState? = null

    private suspend fun validate(request: Request) =
        model.validateInvitationShareContext(request.contextToken, request.seatNumber, request.tableId)

    fun open(request: Request) {
        require(request.seatNumber > 0) { "seat number must be positive" }
        val mine = reset()
        requested = request
        model.updateInvitationQrUiState(RoundtableInvitationQrUiState(request.seatNumber))
        preparation = scope.launch { prepare(mine, request) }
    }

    private fun current(expected: Long, request: Request) = generation == expected && requested == request

    private suspend fun prepare(expected: Long, request: Request) {
        var bytes: ByteArray? = null
        try {
            validate(request)
            if (!current(expected, request)) return
            val invitation = written { model.writeInvitationToFileDescriptor(request.seatNumber, it, request.tableId) }.also { bytes = it }
            check(invitation.isNotEmpty()) { "The invitation is empty" }
            // The engine checked the seat when it wrote; the seat may have been taken or retired
            // since. Check once more, immediately before the invitation can become visible.
            validate(request)
            if (!current(expected, request)) return
            handed = request
            post(RoundtableHostToPage.InvitationQrContent(request.seatNumber, invitation))
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            println("RoundTable host: the invitation could not be shown as QR codes (${failure::class.simpleName})")
            if (current(expected, request)) unavailable(request)
        } finally {
            bytes?.fill(0)
        }
    }

    private fun unavailable(request: Request) {
        if (handed != null) post(RoundtableHostToPage.InvitationQrCleared)
        handed = null
        showing = null
        requested = null
        model.updateInvitationQrUiState(RoundtableInvitationQrUiState(request.seatNumber, RoundtableInvitationQrPhase.UNAVAILABLE))
        model.invitationShareFailed(request.tableId)
    }

    /** The page's codes are up. */
    fun shown(seatNumber: Int, frameCount: Int) {
        val request = handed?.takeIf { it.seatNumber == seatNumber && it == requested } ?: return
        if (frameCount < 1) { unavailable(request); return }
        val state = RoundtableInvitationQrUiState(seatNumber, RoundtableInvitationQrPhase.READY, frameIndex = 0, frameCount = frameCount)
        showing = state
        model.updateInvitationQrUiState(state)
    }

    /** The page could not draw them. */
    fun failed(seatNumber: Int) {
        handed?.takeIf { it.seatNumber == seatNumber && it == requested }?.let(::unavailable)
    }

    /** Check the seat again after the table changed; an invitation that no longer stands leaves the screen. */
    fun revalidateVisible() {
        val request = handed ?: return
        val expected = generation
        scope.launch {
            try { validate(request) }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { if (generation == expected) close() }
        }
    }

    /** The only path that records the local share marker. Opening or showing never does. */
    fun markShared(asked: Request) {
        val request = handed
        val state = showing
        if (request == null || state == null) return
        if (request != asked) { close(); return }
        val expected = generation
        scope.launch {
            try {
                validate(request)
                model.markInvitationQrShared(request.contextToken, request.seatNumber, request.tableId)
                if (generation == expected) showing = state.copy(locallyMarkedShared = true)
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { if (generation == expected) close() }
        }
    }

    /** Take the invitation off the screen and have the page forget it. */
    fun close() {
        val wasOpen = requested != null || handed != null
        reset()
        if (wasOpen) model.updateInvitationQrUiState(null)
    }

    private fun reset(): Long {
        generation++
        preparation?.cancel()
        preparation = null
        if (handed != null) post(RoundtableHostToPage.InvitationQrCleared)
        handed = null
        showing = null
        requested = null
        return generation
    }
}
