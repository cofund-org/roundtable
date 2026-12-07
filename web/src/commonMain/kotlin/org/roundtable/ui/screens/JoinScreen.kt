/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.isSpecified
import androidx.compose.ui.unit.sp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableHostCapabilities
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hairlineColor
import org.roundtable.ui.components.interactionAlpha
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.shell.ContentColumn
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * Every literal on the join screen, in one place, so a copy change is a test change.
 *
 * Scanner-specific words are selected only after the host advertises a working camera/decoder.
 */
object JoinCopy {
    /** HTML 161 / 1969. [Kicker] uppercases it. */
    const val Kicker: String = "Join a table"

    /**
     * HTML 162 / 1970 bind `joinHeadline` (4586), which is `'You've been invited.'` once a file is
     * staged and `'Open an invitation.'` before that. Only the second branch is reachable here:
     * this app has no staged-file state (see the `hasFile` note on [JoinScreen]).
     */
    const val Headline: String = "Open an invitation."

    /** File-only hosts must not advertise a scanner they do not provide. */
    const val Body: String = "A small signed file. It names one table and one seat in it."
    const val BodyWithScanner: String = "A small signed file — or the QR code that carries the same invitation."

    /** HTML 176 / 1984. */
    const val LoadKicker: String = "Load an invitation"

    /** HTML 184 — the phone row's label. */
    const val ChooseFile: String = "Choose a file"

    /** HTML 1992 — the wide row's label keeps the design's ellipsis. */
    const val ChooseFileWide: String = "Choose a file…"

    const val ScanQr: String = "Scan a QR code"
    const val ScanQrWide: String = "Scan with the camera"
    const val ScanQrHint: String = "hold another device up to this camera"

    /** HTML 1992's muted sub-label, with this app's invitation extension. */
    const val ChooseFileHint: String = "browse for a .seat invitation"

    /**
     * HTML 189 / 1996 promise that opening an invitation from Files, mail or a chat "brings you
     * straight here", the wide frame adding "on every platform it ships to". That is true on
     * Android alone, which registers the invitation MIME type
     * (`AndroidManifest.xml`, `RoundtableInvitationImportActivity`). The desktop build declares no
     * file association and iOS declares no document type, and both of those render this screen —
     * the phone frame is what a narrow desktop window gets, and the wide frame is what a landscape
     * iPad gets. So the footer keeps its job, which is to settle what happens next, without
     * claiming an integration two of the three platforms do not have.
     *
     * It also has to be straight about what either route starts. Opening
     * is not inert: admission opens a review, and the review observes — `V3RoundtableRepository`'s
     * invitation loop calls `observe()` about once a second, which drives a `NoticeSession` against
     * the formation relays named in the file, looking for a cancellation. That is why the review's
     * first status is `CHECKING` (`RoundtableInvitationReviewStatus`, rendered as "Checking table
     * status"). This is the last line the reader sees before that begins, so it says so.
     */
    const val Footer: String =
        "An invitation is a small .seat file. Opening one shows you the table and the seat, " +
            "and asks its relays whether the table is still open — nothing is joined until you accept."

    const val FooterWithScanner: String =
        "QR frames are decoded locally. A completed invitation opens a review that checks the " +
            "invitation relays to see whether the table is still open — nothing is joined until you accept."

    /** Accessibility labels stay transport-level and never include encoded invitation content. */
    const val ChooseFileDescription: String = "Choose an invitation file"
    const val ScanQrDescription: String = "Scan an invitation QR code"

    fun body(capabilities: RoundtableHostCapabilities): String =
        if (capabilities.canScanInvitationQr) BodyWithScanner else Body

    fun footer(capabilities: RoundtableHostCapabilities): String =
        if (capabilities.canScanInvitationQr) FooterWithScanner else Footer

    /** Every string this screen can draw, for the tests that pin them. */
    val All: List<String> = listOf(
        Kicker, Headline, Body, BodyWithScanner, LoadKicker, ScanQr, ScanQrWide, ScanQrHint,
        ChooseFile, ChooseFileWide, ChooseFileHint, Footer, FooterWithScanner,
        ChooseFileDescription, ScanQrDescription,
    )

    fun visible(capabilities: RoundtableHostCapabilities): List<String> = buildList {
        add(Kicker); add(Headline); add(body(capabilities)); add(LoadKicker)
        if (capabilities.canScanInvitationQr) {
            add(ScanQr); add(ScanQrWide); add(ScanQrHint); add(ScanQrDescription)
        }
        add(ChooseFile); add(ChooseFileWide); add(ChooseFileHint); add(ChooseFileDescription)
        add(footer(capabilities))
    }
}

/** HTML 182 `style-active="opacity:.6"` — the phone row's press. */
const val JoinRowPressedAlpha: Float = 0.6f

/** HTML 1990 `style-hover="opacity:.65"` — the wide row's hover. */
const val JoinRowHoveredAlpha: Float = 0.65f

/** HTML 1966: the wide frame is one centred 560 px column, not a two-column stage. */
private val JoinColumnWidth: Dp = 560.dp

/**
 * `JOIN A TABLE`: the step between Welcome's "Join a table" and the system file picker.
 *
 * The design (HTML 157-191 phone, 1964-1998 wide) offers two ways in, a camera scan and a file,
 * above a `hasFile` block that shows an invitation already chosen but not yet opened. The scan row
 * is present only when [RoundtableHostCapabilities.canScanInvitationQr] is true; unsupported hosts
 * omit both the row and scanner-specific copy rather than rendering a dead control.
 *
 * **The `hasFile` block is omitted** because the state it shows cannot exist here. In the design a
 * file is *staged* — `openPicker` sets `filePicked` (3801-3806) and a second tap, `openFileInvite`
 * (3807), opens it. This app's picker is the operating system's, and the read is immediate:
 * `SelectInvitation` raises `RoundtableEffect.OpenInvitationPicker`, the host reads the descriptor
 * and the next snapshot is already `InvitationReview`. There is no moment at which a file is
 * chosen and not yet read, and no field that could hold one. The design's `fileMeta` (4563) is a
 * mockup constant besides: it names the sender before the file has been parsed.
 *
 * So the design's two-tap stage-then-open collapses into this screen's one tap, which is honest —
 * by the time there is a file, the review screen is already up.
 */
@Composable
fun JoinScreen(
    onAction: (RoundtableAction) -> Unit,
    message: String? = null,
    capabilities: RoundtableHostCapabilities = RoundtableHostCapabilities(),
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val back = { onAction(RoundtableAction.BackToWelcome) }
    val choose = { onAction(RoundtableAction.SelectInvitation) }
    val scan = { onAction(RoundtableAction.OpenInvitationScanner) }

    Box(
        Modifier
            .fillMaxSize()
            .background(colors.bg)
            .testTag("join_table"),
    ) {
        if (wide) {
            BoxWithConstraints(Modifier.fillMaxSize()) {
                val contentInset = ((maxHeight - 620.dp) * .23f).coerceIn(24.dp, 96.dp)
                Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
                    BackLink(
                        onClick = back,
                        modifier = Modifier.padding(start = 48.dp, top = 28.dp),
                        testTag = "back_to_welcome",
                        contentDescription = "Back to welcome screen",
                    )
                    ContentColumn(
                        width = JoinColumnWidth,
                        modifier = Modifier.padding(top = contentInset, bottom = 48.dp),
                    ) {
                        JoinBody(wide = true, capabilities = capabilities, onChoose = choose, onScan = scan, message = message)
                    }
                }
            }
        } else {
            // HTML 158 `padding:58px 24px 30px;overflow:auto`, on the mockup's 402×874 iOS frame
            // (`design/ios-frame.jsx`), whose own chrome is drawn *over* the content: a status bar
            // at the top and a 34 px home indicator at the bottom. So the top reads 58 − 44 = 14 dp
            // above the status-bar inset, the way `WelcomeScreen` reads its own 62, and the
            // design's 30 px bottom falls inside that 34 px band — the navigation-bar inset stands
            // in for it, leaving the same 8 dp `WelcomeScreen` ends on, which is what keeps the
            // footer off the edge of a window that reports no inset at all. The activity is
            // edge-to-edge (`RoundtableActivity.onCreate`), so both insets have to be asked for.
            //
            // `overflow:auto` is the other half of that line and this screen needs it: the footer
            // is held on the bottom edge by a `flex:1` spacer (HTML 188), so without a scroll a
            // short window would push it past the bottom with no way to reach it.
            // `heightIn(min = viewport)` inside the scroll keeps both halves true — the column is
            // at least a viewport tall, so the spacer still has slack to take, and once the content
            // is taller than that it scrolls instead of clipping.
            BoxWithConstraints(Modifier.fillMaxSize()) {
                // A root measured without a height bound (a bare test composition) is not a
                // viewport: floor it at zero and let the column take its own content height.
                val viewport = maxHeight.takeIf { it.isSpecified && it != Dp.Infinity } ?: 0.dp
                Column(
                    Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .heightIn(min = viewport)
                        .statusBarsPadding()
                        .navigationBarsPadding()
                        .padding(start = 24.dp, end = 24.dp, top = 14.dp, bottom = 8.dp),
                ) {
                    BackLink(
                        onClick = back,
                        testTag = "back_to_welcome",
                        contentDescription = "Back to welcome screen",
                    )
                    JoinBody(wide = false, capabilities = capabilities, onChoose = choose, onScan = scan, message = message)
                }
            }
        }
    }
}

/**
 * The column both frames draw, at the design's two sets of sizes (HTML 161-189 against 1969-1996).
 * On the phone it is a [ColumnScope] child of a frame that is at least a viewport tall inside its
 * own scroll, so the spacer before the footer takes the slack when there is any and the frame
 * scrolls when there is none; on the wide frame it is a child of the 560 dp [ContentColumn].
 */
@Composable
private fun ColumnScope.JoinBody(
    wide: Boolean,
    capabilities: RoundtableHostCapabilities,
    onChoose: () -> Unit,
    onScan: () -> Unit,
    message: String?,
) {
    val colors = roundtableColors

    // HTML 161 `margin-top:14px` under the chevron / 1969 `margin-top:32px` under the back link.
    Spacer(Modifier.height(if (wide) 32.dp else 14.dp))
    Kicker(text = JoinCopy.Kicker)

    // HTML 162 `700 28px/1.1 −.022em` at `margin-top:12px` / 1970 `700 38px/1.06 −.028em` at 14.
    Spacer(Modifier.height(if (wide) 14.dp else 12.dp))
    ScreenTitle(
        text = JoinCopy.Headline,
        style = RoundtableType.displayTitle(if (wide) RoundtableType.title38 else RoundtableType.title28),
        heading = true,
    )

    // HTML 163 `400 13px/1.55` ink 55% at `margin-top:10px` / 1971 `400 16px/1.5` at 12.
    Spacer(Modifier.height(if (wide) 12.dp else 10.dp))
    Text(
        text = JoinCopy.body(capabilities),
        style = if (wide) RoundtableType.body16 else RoundtableType.bodySub13,
        color = colors.ink(55),
    )

    // The picker is launched from here, so its failure has to land here: without this row a file
    // that cannot be read would set the message on a screen nobody is looking at. Same shape as
    // `CreateScreen`'s.
    if (message != null) {
        Spacer(Modifier.height(14.dp))
        Text(
            text = message,
            style = RoundtableType.bodySub13,
            color = colors.dead,
            modifier = Modifier.testTag("command_error"),
        )
    }

    // HTML 176 `margin-top:30px` / 1984 `margin-top:38px`.
    Spacer(Modifier.height(if (wide) 38.dp else 30.dp))
    if (!wide) Kicker(text = JoinCopy.LoadKicker)

    if (capabilities.canScanInvitationQr) {
        ScanQrRow(wide = wide, onClick = onScan)
    }
    ChooseFileRow(wide = wide, onClick = onChoose)

    // HTML 188 `height:20px;flex:1;min-height:20px` holds the footer on the bottom edge. Two
    // spacers, because that declaration is two things: a fixed 20 dp that is always there, and a
    // weighted one that takes the slack when the frame has any. One `weight(1f)` cannot carry the
    // `min-height` — a weighted child is measured at exactly its share, tight, so a `height` on it
    // is overridden and the gap would close to nothing on a short window. The wide frame declares
    // no spacer at all: its footer sits `margin-top:26px` under the row (HTML 1996).
    if (wide) {
        Spacer(Modifier.height(26.dp))
    } else {
        Spacer(Modifier.height(20.dp))
        Spacer(Modifier.weight(1f))
    }

    // HTML 189 `400 12px/1.55` ink 32% / 1996 `400 13px/1.55`.
    Text(
        text = JoinCopy.footer(capabilities),
        style = if (wide) RoundtableType.footnote13 else RoundtableType.footnote12,
        color = colors.ink(if (wide) 55 else 32),
        modifier = Modifier.testTag("join_footer"),
    )
}

/**
 * The capability-gated scanner route (HTML 177-180 phone, 1985-1989 wide).
 */
@Composable
private fun ScanQrRow(wide: Boolean, onClick: () -> Unit) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .rtClickable(
                onClick = onClick,
                interactionSource = interaction,
                testTag = "join_scan_qr",
                contentDescription = JoinCopy.ScanQrDescription,
            )
            .interactionAlpha(
                interaction,
                pressedAlpha = JoinRowPressedAlpha,
                hoveredAlpha = JoinRowHoveredAlpha,
            )
            .hairline(hairlineColor(), top = false, bottom = true)
            .heightIn(min = if (wide) 68.dp else 60.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ScannerGlyph(size = if (wide) 20.dp else 19.dp, color = colors.ink, accent = colors.accent)
        Spacer(Modifier.width(if (wide) 16.dp else 14.dp))
        Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = JoinCopy.ScanQr,
                style = if (wide) RoundtableType.textPill17 else RoundtableType.textPill16,
                color = colors.ink,
            )
        }
        val arrow = if (wide) 19.sp else 18.sp
        Text(
            text = "→",
            style = RoundtableType.textPill16.copy(fontSize = arrow, lineHeight = arrow),
            color = colors.ink(32),
        )
    }
}

/**
 * The file invitation row (HTML 182-186 phone, 1990-1994 wide): a stroked folder, a label, and a
 * trailing arrow at ink 32%, over a hairline on the row's **bottom** edge.
 *
 * The design draws this as a row rather than a pill, on both frames, and so does the row it draws
 * beside it and the `hasFile` row above them. That is consistent and it is the reason this stays a
 * row even though it is now the only one: in this design a pill commits (Start a table, Create
 * invitations, Restore table) and a row navigates. This control opens a chooser that can be
 * cancelled, so it does not commit to anything — and promoting it would give this screen the only
 * pill the design gives it anywhere.
 */
@Composable
private fun ChooseFileRow(wide: Boolean, onClick: () -> Unit) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .rtClickable(
                onClick = onClick,
                interactionSource = interaction,
                testTag = "join_choose_file",
                contentDescription = JoinCopy.ChooseFileDescription,
            )
            // One layer for both devices: a pressed control on a desktop is also hovered, and two
            // layers would multiply to a dimming the design declares nowhere.
            .interactionAlpha(
                interaction,
                pressedAlpha = JoinRowPressedAlpha,
                hoveredAlpha = JoinRowHoveredAlpha,
            )
            .hairline(hairlineColor(), top = false, bottom = true)
            // HTML 182 `height:60px` / 1990 `height:68px`.
            .heightIn(min = if (wide) 68.dp else 60.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        FolderGlyph(size = if (wide) 20.dp else 19.dp, color = colors.ink)
        // HTML 182 `gap:14px` / 1990 `gap:16px`.
        Spacer(Modifier.width(if (wide) 16.dp else 14.dp))
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = JoinCopy.ChooseFile,
                style = if (wide) RoundtableType.textPill17 else RoundtableType.textPill16,
                color = colors.ink,
            )
        }
        // HTML 185 `font-size:18px` / 1993 `19px`, both ink 32%. The design's arrow is a glyph.
        val arrow = if (wide) 19.sp else 18.sp
        Text(
            text = "→",
            style = RoundtableType.textPill16.copy(fontSize = arrow, lineHeight = arrow),
            color = colors.ink(32),
        )
    }
}

/** Four scanner corners and the design's accent scan line, on a 20-unit grid. */
@Composable
private fun ScannerGlyph(size: Dp, color: Color, accent: Color) {
    Canvas(Modifier.size(size)) {
        val u = this.size.width / 20f
        fun p(value: Float) = value * u
        val path = Path().apply {
            moveTo(p(3f), p(7f)); lineTo(p(3f), p(4.5f)); quadraticTo(p(3f), p(3f), p(4.5f), p(3f)); lineTo(p(7f), p(3f))
            moveTo(p(13f), p(3f)); lineTo(p(15.5f), p(3f)); quadraticTo(p(17f), p(3f), p(17f), p(4.5f)); lineTo(p(17f), p(7f))
            moveTo(p(17f), p(13f)); lineTo(p(17f), p(15.5f)); quadraticTo(p(17f), p(17f), p(15.5f), p(17f)); lineTo(p(13f), p(17f))
            moveTo(p(7f), p(17f)); lineTo(p(4.5f), p(17f)); quadraticTo(p(3f), p(17f), p(3f), p(15.5f)); lineTo(p(3f), p(13f))
        }
        drawPath(path, color, style = Stroke(width = 1.6f * u, join = StrokeJoin.Round))
        drawLine(accent, start = androidx.compose.ui.geometry.Offset(p(3f), p(10f)),
            end = androidx.compose.ui.geometry.Offset(p(17f), p(10f)), strokeWidth = 1.6f * u)
    }
}

/**
 * HTML 183 / 1991, the leading folder: one closed path on a 20-unit grid, stroked 1.5 with round
 * joins and no fill —
 * `M4 6.5A1.5 1.5 0 0 1 5.5 5h2.8l1.4 1.8h4.8A1.5 1.5 0 0 1 16 8.3v5.2a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 4 13.5v-7Z`
 *
 * The four 1.5-unit corners are quadratic beziers through the corner point rather than true arcs:
 * at a rendered 19-20 dp the corner is under one and a half dp across, where the two curves are
 * the same picture.
 */
@Composable
private fun FolderGlyph(size: Dp, color: Color) {
    Canvas(Modifier.size(size)) {
        val u = this.size.width / 20f
        // One scale for both axes: the glyph is square and the design's grid is 20 × 20.
        fun p(v: Float) = v * u
        val path = Path().apply {
            moveTo(p(4f), p(6.5f))
            quadraticTo(p(4f), p(5f), p(5.5f), p(5f))
            lineTo(p(8.3f), p(5f))
            lineTo(p(9.7f), p(6.8f))
            lineTo(p(14.5f), p(6.8f))
            quadraticTo(p(16f), p(6.8f), p(16f), p(8.3f))
            lineTo(p(16f), p(13.5f))
            quadraticTo(p(16f), p(15f), p(14.5f), p(15f))
            lineTo(p(5.5f), p(15f))
            quadraticTo(p(4f), p(15f), p(4f), p(13.5f))
            close()
        }
        // The stroke is a viewBox width, so it scales with the glyph: 1.5 at 20 dp, 1.425 at 19.
        drawPath(path, color, style = Stroke(width = 1.5f * u, join = StrokeJoin.Round))
    }
}
