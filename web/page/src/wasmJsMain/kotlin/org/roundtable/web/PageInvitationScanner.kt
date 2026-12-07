@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.web

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asSkiaBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import kotlin.io.encoding.Base64
import kotlin.js.Promise
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.await
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.roundtable.RoundtableInvitationScannerPhase
import org.roundtable.RoundtableInvitationScannerUiState
import org.roundtable.RoundtablePageToHost
import org.roundtable.ui.qr.QrInvitationReassembler
import org.roundtable.ui.qr.QrReassemblyResult
import org.roundtable.ui.qr.QrTransportError

private fun jsCanScan(): Promise<JsBoolean> = js("globalThis.roundtableCanScan()")
private fun jsStartScan(onState: (String) -> Unit, onPreview: (String) -> Unit, onText: (String) -> Unit, report: Boolean): JsAny =
    js("globalThis.roundtableStartScan(onState, onPreview, onText, report)")
private fun jsStop(stop: JsAny): Unit = js("stop()")
private fun jsMonotonicMillis(): Double = js("performance.now()")
private fun jsOnCamerasChange(handler: () -> Unit): Unit =
    js("{ if (navigator.mediaDevices && navigator.mediaDevices.addEventListener) navigator.mediaDevices.addEventListener('devicechange', handler); }")

/**
 * The page's part of scanning an invitation: the camera and the QR reader (qr-scan.js), and
 * putting the invitation together from the codes read, under the rules the desktop's scanner
 * keeps (DesktopInvitationScanController): one transfer at a time, every frame checked, the
 * whole checked against the digest its frames carry, and time limits on both.
 *
 * The host owns what the scanner screen says and checks the invitation. This reports where the
 * scan has got to, and hands over the invitation once, whole.
 */
class PageInvitationScanner(
    private val scope: CoroutineScope,
    /** With the page's `?debug`: the console is also told how the camera and the reader are doing, in numbers only. */
    private val report: Boolean,
    private val send: (RoundtablePageToHost) -> Unit,
) {
    /** What the camera sees, for the scanner screen. None while no camera runs. */
    var preview by mutableStateOf<ImageBitmap?>(null)
        private set
    /** The picture shown before the one now up: dropped one picture late, so a frame being drawn never loses its own. */
    private var previous: ImageBitmap? = null

    private var generation = 0
    private var stopCamera: JsAny? = null
    private var reassembler: QrInvitationReassembler? = null
    private var watch: Job? = null
    private var startedAt = 0L
    private var said: RoundtableInvitationScannerUiState? = null

    private fun now() = jsMonotonicMillis().toLong()

    /** Ask the browser whether there is a camera to ask for and whether the reader starts. */
    suspend fun available(): Boolean = try { jsCanScan().await<JsBoolean>().toBoolean() } catch (_: Throwable) { false }

    /** Tell [told] now, and again whenever a camera is plugged in or taken away. */
    fun watchAvailability(told: (Boolean) -> Unit) {
        scope.launch { told(available()) }
        jsOnCamerasChange { scope.launch { told(available()) } }
    }

    private fun say(phase: RoundtableInvitationScannerPhase, collected: Int = 0, of: Int? = null) {
        val state = RoundtableInvitationScannerUiState(phase, collected, of)
        if (state == said) return
        said = state
        send(RoundtablePageToHost.InvitationScanState(state))
    }

    fun start() {
        stop()
        val mine = ++generation
        val pieces = QrInvitationReassembler().also { reassembler = it }
        startedAt = now()
        said = null
        stopCamera = jsStartScan(
            onState = { state ->
                if (mine == generation) when (state) {
                    "scanning" -> say(RoundtableInvitationScannerPhase.SCANNING)
                    "denied" -> end(RoundtableInvitationScannerPhase.PERMISSION_DENIED)
                    else -> end(RoundtableInvitationScannerPhase.UNAVAILABLE)
                }
            },
            onPreview = { jpeg -> if (mine == generation) show(jpeg) },
            onText = { text -> if (mine == generation) offer(pieces, text) },
            report = report,
        )
        // Time passes with no code in view too.
        watch = scope.launch {
            while (true) {
                delay(WATCH_MILLIS)
                if (mine != generation) return@launch
                val at = now()
                if (at - startedAt >= SCAN_TIMEOUT_MILLIS || pieces.checkTimeout(at) != null) { end(RoundtableInvitationScannerPhase.TIMED_OUT); return@launch }
            }
        }
    }

    /** Stop the camera and forget what was read. */
    fun stop() {
        generation++
        watch?.cancel(); watch = null
        stopCamera?.let(::jsStop); stopCamera = null
        reassembler?.cancel(); reassembler = null
        clearPreview()
    }

    /** The scan is over, for a reason the screen shows. */
    private fun end(phase: RoundtableInvitationScannerPhase) {
        stop()
        say(phase)
    }

    private fun offer(pieces: QrInvitationReassembler, text: String) {
        val at = now()
        if (at - startedAt >= SCAN_TIMEOUT_MILLIS) { end(RoundtableInvitationScannerPhase.TIMED_OUT); return }
        when (val result = pieces.offer(text, at)) {
            is QrReassemblyResult.Progress ->
                say(RoundtableInvitationScannerPhase.COLLECTING, result.progress.receivedFrames, result.progress.totalFrames)
            is QrReassemblyResult.Complete -> {
                stop()
                send(RoundtablePageToHost.InvitationScanned(result.bytes))
                result.bytes.fill(0)
            }
            is QrReassemblyResult.TimedOut -> end(RoundtableInvitationScannerPhase.TIMED_OUT)
            // A code from another transfer while one is being read is passed over; any other
            // code that is not a sound frame is said to be no invitation, and the scan goes on.
            is QrReassemblyResult.Rejected ->
                if (result.error != QrTransportError.DIFFERENT_TRANSFER || !result.activeTransferPreserved) {
                    say(RoundtableInvitationScannerPhase.INVALID, pieces.progress?.receivedFrames ?: 0, pieces.progress?.totalFrames)
                }
        }
    }

    private fun show(jpegBase64: String) {
        val picture = try {
            val image = org.jetbrains.skia.Image.makeFromEncoded(Base64.decode(jpegBase64))
            try { image.toComposeImageBitmap() } finally { image.close() }
        } catch (_: Throwable) { return }
        previous?.let { runCatching { it.asSkiaBitmap().close() } }
        previous = preview
        preview = picture
    }

    private fun clearPreview() {
        // Nothing is closed here: a frame may still be drawing the picture. They are let go of.
        previous = null
        preview = null
    }

    private companion object {
        /** The desktop scanner's limit on a whole scan, and how often the limits are looked at. */
        const val SCAN_TIMEOUT_MILLIS = QrInvitationReassembler.DEFAULT_ABSOLUTE_TIMEOUT_MILLIS
        const val WATCH_MILLIS = 200L
    }
}
