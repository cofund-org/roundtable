/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.State
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.RoundRect
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.ClipOp
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.abs
import kotlin.math.roundToInt
import org.roundtable.RoundtableInvitationQrPhase
import org.roundtable.RoundtableInvitationQrUiState
import org.roundtable.RoundtableInvitationScannerPhase
import org.roundtable.RoundtableInvitationScannerUiState
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.TextPill
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.platform.PlatformSheetHost
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableMotion
import org.roundtable.ui.theme.LocalRoundtableColors
import org.roundtable.ui.theme.RoundtableDarkColors
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.ScreenGround
import org.roundtable.ui.theme.rememberMotionScale
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.rtUp

data class InvitationScannerCopy(val status: String, val detail: String)

data class InvitationScannerSweepFrame(val offsetFraction: Float, val alpha: Float)

/** Design `rtScan`: -96 dp/.2 alpha → centre/1 → +96 dp/.2 alpha over one cycle. */
fun invitationScannerSweepFrame(phase: Float): InvitationScannerSweepFrame {
    val offset = phase.coerceIn(0f, 1f) * 2f - 1f
    return InvitationScannerSweepFrame(
        offsetFraction = offset,
        alpha = 0.2f + 0.8f * (1f - abs(offset)),
    )
}

@Composable
private fun rememberInvitationScannerSweep(): State<InvitationScannerSweepFrame> {
    val scale = rememberMotionScale()
    if (scale <= 0f) {
        return remember { derivedStateOf { invitationScannerSweepFrame(0.5f) } }
    }
    val transition = rememberInfiniteTransition(label = "rtScan")
    val phase = transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            tween(
                durationMillis = (2_200 * scale).roundToInt().coerceAtLeast(1),
                easing = RoundtableMotion.EaseInOut,
            ),
            RepeatMode.Restart,
        ),
        label = "rtScanPhase",
    )
    return remember(phase) { derivedStateOf { invitationScannerSweepFrame(phase.value) } }
}

/** All copy is derived only from bounded counters and a phase; camera/decoded content never enters it. */
fun invitationScannerCopy(state: RoundtableInvitationScannerUiState): InvitationScannerCopy {
    val status = when (state.phase) {
        RoundtableInvitationScannerPhase.STARTING -> "Starting the camera…"
        RoundtableInvitationScannerPhase.SCANNING -> "Looking for an invitation…"
        RoundtableInvitationScannerPhase.COLLECTING -> state.frameCount?.let {
            "Reading invitation · ${state.framesCollected} of $it frames"
        } ?: "Reading invitation · ${state.framesCollected} frames"
        RoundtableInvitationScannerPhase.CHECKING -> "Checking the completed invitation…"
        RoundtableInvitationScannerPhase.PERMISSION_DENIED -> "Camera access is needed to scan an invitation."
        RoundtableInvitationScannerPhase.UNAVAILABLE -> "Invitation scanning is unavailable on this device."
        RoundtableInvitationScannerPhase.INVALID -> "That code is not a RoundTable invitation."
        RoundtableInvitationScannerPhase.TIMED_OUT -> "Scanning timed out. Try again."
    }
    return InvitationScannerCopy(
        status = status,
        detail = "QR frames are decoded locally. When the invitation is complete, its review checks the invitation relays.",
    )
}

/**
 * Shared scanner chrome around a host-owned camera preview.
 *
 * The live preview fills this surface. A centered aiming well marks where to hold the invitation
 * QR; overlay chrome stays in screen space. [preview] is deliberately a composable slot: no camera
 * image, decoded frame or bearer byte is retained in shared state. Its semantics are cleared so
 * a platform view cannot expose frame data.
 */
@Composable
fun InvitationScannerScreen(
    state: RoundtableInvitationScannerUiState,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
    preview: @Composable BoxScope.() -> Unit = {},
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val copy = invitationScannerCopy(state)
    val foreground = Color(0xFFF5F4F2)
    // Black in either theme, and the window and page around the app with it (the app draws the
    // research-preview warning above the scanner on the same black).
    ScreenGround(dark = true, background = Color.Black)
    Box(
        modifier
            .fillMaxSize()
            .background(Color.Black)
            .testTag("invitation_scanner"),
    ) {
        ScannerViewport(
            scanning = state.phase == RoundtableInvitationScannerPhase.SCANNING ||
                state.phase == RoundtableInvitationScannerPhase.COLLECTING,
            preview = preview,
        )
        if (!wide) {
            Row(
                Modifier
                    .align(Alignment.TopStart)
                    .fillMaxWidth()
                    .background(
                        Brush.verticalGradient(
                            listOf(Color.Black.copy(alpha = 0.55f), Color.Transparent),
                        ),
                    )
                    .statusBarsPadding()
                    .padding(start = 24.dp, end = 24.dp, top = 8.dp, bottom = 18.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                CompositionLocalProvider(LocalRoundtableColors provides RoundtableDarkColors) {
                    BackLink(
                        onClick = onCancel,
                        testTag = "invitation_scanner_back",
                        contentDescription = "Back to the invitation options",
                    )
                }
                Spacer(Modifier.width(12.dp))
                Text("Scan invitation", style = RoundtableType.pill15, color = foreground)
            }
        }
        Column(
            Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .background(
                    Brush.verticalGradient(
                        listOf(Color.Transparent, Color.Black.copy(alpha = 0.62f)),
                    ),
                )
                .then(
                    if (wide) {
                        Modifier.padding(start = 34.dp, end = 34.dp, top = 48.dp, bottom = 36.dp)
                    } else {
                        Modifier
                            .navigationBarsPadding()
                            .padding(start = 24.dp, end = 24.dp, top = 36.dp, bottom = 20.dp)
                    },
                ),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            ScannerStatus(copy = copy, state = state, foreground = foreground, wide = wide)
            Spacer(Modifier.height(if (wide) 18.dp else 16.dp))
            ScannerCancel(onCancel = onCancel, foreground = foreground)
        }
    }
}

@Composable
private fun ScannerViewport(
    scanning: Boolean,
    preview: @Composable BoxScope.() -> Unit,
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val well = if (wide) 340.dp else 240.dp
    val wellInset = if (wide) 18.dp else 14.dp
    val corner = if (wide) 44.dp else 34.dp
    val wellRadius = if (wide) 22.dp else 20.dp
    val sweep = if (scanning) rememberInvitationScannerSweep() else null
    Box(
        Modifier
            .fillMaxSize()
            .clearAndSetSemantics { contentDescription = "Camera preview for invitation scanner" }
            .testTag("invitation_scanner_preview"),
    ) {
        preview()
        Canvas(Modifier.fillMaxSize()) {
            val margin = 48.dp.toPx()
            val wellPx = well.toPx().coerceAtMost(minOf(size.width, size.height) - margin)
                .coerceAtLeast(0f)
            val left = (size.width - wellPx) / 2f
            val top = (size.height - wellPx) / 2f
            val hole = Rect(left, top, left + wellPx, top + wellPx)
            val radius = wellRadius.toPx()
            clipPath(
                Path().apply { addRoundRect(RoundRect(hole, CornerRadius(radius, radius))) },
                ClipOp.Difference,
            ) {
                drawRect(Color.Black.copy(alpha = 0.48f))
            }
            val i = wellInset.toPx()
            val c = corner.toPx()
            val x0 = left + i
            val y0 = top + i
            val x1 = left + wellPx - i
            val y1 = top + wellPx - i
            val white = Color(0xFFF5F4F2)
            val stroke = 2.dp.toPx()
            sweep?.value?.let { frame ->
                val sweepY = top + wellPx / 2f + 96.dp.toPx() * frame.offsetFraction
                drawLine(
                    color = Color(0xFF8C74EE).copy(alpha = frame.alpha),
                    start = Offset(left, sweepY),
                    end = Offset(left + wellPx, sweepY),
                    strokeWidth = stroke,
                )
            }
            fun line(a: Offset, b: Offset) = drawLine(white, a, b, strokeWidth = stroke, cap = StrokeCap.Round)
            line(Offset(x0, y0 + c), Offset(x0, y0)); line(Offset(x0, y0), Offset(x0 + c, y0))
            line(Offset(x1 - c, y0), Offset(x1, y0)); line(Offset(x1, y0), Offset(x1, y0 + c))
            line(Offset(x0, y1 - c), Offset(x0, y1)); line(Offset(x0, y1), Offset(x0 + c, y1))
            line(Offset(x1 - c, y1), Offset(x1, y1)); line(Offset(x1, y1), Offset(x1, y1 - c))
        }
    }
}

@Composable
private fun ScannerStatus(
    copy: InvitationScannerCopy,
    state: RoundtableInvitationScannerUiState,
    foreground: Color,
    wide: Boolean,
) {
    Column(
        Modifier
            .widthIn(max = 460.dp)
            .semantics { contentDescription = copy.status }
            .testTag("invitation_scanner_status"),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = copy.status,
            style = if (wide) RoundtableType.body16 else RoundtableType.key14,
            color = foreground,
            textAlign = TextAlign.Center,
        )
        val frameCount = state.frameCount
        if (state.phase == RoundtableInvitationScannerPhase.COLLECTING && frameCount != null) {
            Spacer(Modifier.height(10.dp))
            ScannerProgress(state.framesCollected, frameCount)
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = copy.detail,
            style = if (wide) RoundtableType.footnote13 else RoundtableType.footnote12,
            color = foreground.copy(alpha = 0.5f),
            textAlign = TextAlign.Center,
            modifier = Modifier.testTag("invitation_scanner_privacy"),
        )
    }
}

@Composable
private fun ScannerProgress(received: Int, total: Int) {
    Row(
        Modifier
            .widthIn(max = 260.dp)
            .fillMaxWidth()
            .testTag("invitation_scanner_progress"),
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        repeat(total.coerceAtMost(12)) { index ->
            Box(
                Modifier
                    .weight(1f)
                    .height(3.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(if (index < received) Color(0xFF8C74EE) else Color.White.copy(alpha = 0.2f)),
            )
        }
    }
}

@Composable
private fun ScannerCancel(onCancel: () -> Unit, foreground: Color) {
    Box(
        Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(Color.Transparent)
            .rtClickable(
                onClick = onCancel,
                testTag = "invitation_scanner_cancel",
                contentDescription = "Cancel invitation scan",
            )
            .semantics { }
            .height(46.dp)
            .padding(horizontal = 26.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text("Cancel", style = RoundtableType.pill14, color = foreground)
    }
}

/** Human-readable frame progress; it contains neither encoded text nor transfer identifiers. */
fun invitationQrProgressLabel(state: RoundtableInvitationQrUiState): String = when (state.phase) {
    RoundtableInvitationQrPhase.PREPARING -> "Preparing invitation code"
    RoundtableInvitationQrPhase.UNAVAILABLE -> "Invitation code unavailable"
    RoundtableInvitationQrPhase.READY -> when {
        state.frameCount <= 1 -> "Invitation code ready"
        else -> "Frame ${state.frameIndex + 1} of ${state.frameCount}"
    }
}

/**
 * Founder QR dialog. [frame] is host-owned and ephemeral; this dialog only supplies a semantics
 * boundary and nonsecret progress. Closing the dialog must release the host session.
 */
@Composable
fun FounderInvitationQrModal(
    state: RoundtableInvitationQrUiState,
    tableLabel: String,
    participantLabel: String,
    onClose: () -> Unit,
    onDownload: () -> Unit,
    modifier: Modifier = Modifier,
    frame: @Composable BoxScope.() -> Unit = {},
) {
    val colors = roundtableColors
    val fileOnly = state.phase == RoundtableInvitationQrPhase.UNAVAILABLE
    PlatformSheetHost(onDismiss = onClose) {
        Box(
            modifier.fillMaxSize().testTag("invitation_qr_overlay"),
            contentAlignment = Alignment.Center,
        ) {
            Box(
                Modifier.fillMaxSize().background(colors.page(72))
                    .clickable(interactionSource = remember { MutableInteractionSource() },
                        indication = null, role = Role.Button, onClick = onClose)
                    .semantics { contentDescription = "Close invitation sharing" },
            )
            Column(
                Modifier.padding(horizontal = 20.dp, vertical = 16.dp).widthIn(max = 380.dp).fillMaxWidth()
                    .shadow(24.dp, RoundedCornerShape(26.dp)).clip(RoundedCornerShape(26.dp))
                    .background(colors.panel).pointerInput(Unit) { detectTapGestures { } }
                    .rtUp(durationMillis = RoundtableMotion.DIALOG_UP_DURATION_MS)
                    .testTag("invitation_qr_modal").verticalScroll(rememberScrollState())
                    .padding(horizontal = 24.dp, vertical = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("Share invitation", style = RoundtableType.displayTitle(RoundtableType.title26),
                    color = colors.ink, textAlign = TextAlign.Center)
                Spacer(Modifier.height(5.dp))
                Text(listOf(tableLabel, participantLabel).filter(String::isNotBlank).joinToString(" · "),
                    style = RoundtableType.bodySub13, color = colors.textInk(65), textAlign = TextAlign.Center)
                Spacer(Modifier.height(18.dp))
                if (!fileOnly) {
                    Box(
                        Modifier.widthIn(max = 240.dp).fillMaxWidth().aspectRatio(1f)
                            .clip(RoundedCornerShape(18.dp)).background(Color.White).padding(14.dp)
                            .clearAndSetSemantics { contentDescription = invitationQrProgressLabel(state) }
                            .testTag("invitation_qr_frame"),
                        contentAlignment = Alignment.Center,
                    ) {
                        frame()
                        if (state.phase == RoundtableInvitationQrPhase.PREPARING)
                            Text("Preparing…", style = RoundtableType.key14, color = Color(0xFF555555))
                    }
                    Spacer(Modifier.height(12.dp))
                    Text("On their device, open RoundTable, tap Join a table, and scan.",
                        style = RoundtableType.bodySub13, color = colors.textInk(65), textAlign = TextAlign.Center)
                    Spacer(Modifier.height(16.dp))
                    SecondaryPill("Download invitation", onDownload, testTag = "invitation_download", height = 46)
                } else {
                    Text("Send the invitation file to this member.", style = RoundtableType.bodySub13,
                        color = colors.textInk(65), textAlign = TextAlign.Center)
                    Spacer(Modifier.height(16.dp))
                    PrimaryPill("Download invitation", onDownload, testTag = "invitation_download", height = 46)
                }
                Spacer(Modifier.height(8.dp))
                Text("For this member only.", style = RoundtableType.footnote12, color = colors.textInk(55))
                TextPill("Done", onClose, testTag = "invitation_qr_close", height = 44,
                    contentDescription = "Close invitation sharing")
            }
        }
    }
}
