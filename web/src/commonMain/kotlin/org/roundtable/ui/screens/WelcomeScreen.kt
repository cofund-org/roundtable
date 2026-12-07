/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.roundToInt
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableCancellation
import org.roundtable.RoundtableDeveloperLogCommand
import org.roundtable.RoundtableSnapshot
import org.roundtable.ui.StatusTone
import org.roundtable.ui.components.CofundGlyph
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.NoticeRow
import org.roundtable.ui.components.NoticeTone
import org.roundtable.ui.components.OverCard
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.TextPill
import org.roundtable.ui.components.WelcomeHeader
import org.roundtable.ui.mark.LocalWelcomeMarkAtlas
import org.roundtable.ui.mark.Mark
import org.roundtable.ui.mark.MarkConfigs
import org.roundtable.ui.mark.rememberMarkFrame
import org.roundtable.ui.noticeTone
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** Welcome and recovery entry points, including resume and retained setup attempts. */
@Composable
fun WelcomeScreen(
    snapshot: RoundtableSnapshot.Welcome?,
    resumeMode: Boolean,
    network: String,
    message: String?,
    walletRelaySavePending: Boolean,
    onAction: (RoundtableAction) -> Unit,
    resumeWallet: Boolean = false,
    canEditWalletRelays: Boolean = true,
) {
    val colors = roundtableColors
    val walletRelayUrls = snapshot?.walletRelayUrls
    val freshSetupReady = snapshot?.freshSetupReady ?: true
    val canceledAttempts = snapshot?.canceledAttempts.orEmpty()
    var showRelays by rememberSaveable { mutableStateOf(false) }
    org.roundtable.ui.components.BrowserViewLayer("relay-info", showRelays, walletRelayUrls != null) { showRelays = it }

    val actions = WelcomeActions(
        resumeMode = resumeMode,
        resumeWallet = resumeWallet,
        retained = canceledAttempts.isNotEmpty(),
        freshSetupReady = freshSetupReady,
        setupCancellationContext = snapshot?.setupCancellationContext,
        invitationImportAvailable = snapshot?.invitationImportAvailable == true,
        walletRelayUrls = walletRelayUrls,
        walletRelaySavePending = walletRelaySavePending,
        onOpenRelays = { showRelays = true },
        onAction = onAction,
    )
    val busy = snapshot?.pendingWork?.execution?.serviceEligible == true

    Box(
        Modifier
            .fillMaxSize()
            .background(colors.bg),
    ) {
        WelcomeStage(network, busy, actions) { layout ->
            if (canceledAttempts.isNotEmpty() && !resumeMode) {
                RetainedWelcome(message, canceledAttempts, actions, onAction, layout.wide)
            } else {
                WelcomeIntro(actions, message, snapshot != null && !snapshot.invitationImportAvailable, layout)
            }
        }
        if (showRelays && freshSetupReady && walletRelayUrls != null) {
            if (canEditWalletRelays) {
                RelayEditorSheet(
                    relayUrls = walletRelayUrls,
                    saving = walletRelaySavePending,
                    saveError = message,
                    onCancel = { showRelays = false },
                    onSaved = { showRelays = false },
                    onSave = { relays -> onAction(RoundtableAction.ConfigureWalletRelays(relays)) },
                )
            } else {
                WalletRelayInfoSheet(walletRelayUrls, onClose = { showRelays = false })
            }
        }
    }
}

/**
 * Labels, availability and dispatch are shared by the welcome states on both layouts.
 */
private class WelcomeActions(
    val resumeMode: Boolean,
    val resumeWallet: Boolean,
    /** Canceled attempts are listed: the primary label is then test-pinned ("Create table"). */
    val retained: Boolean,
    val freshSetupReady: Boolean,
    val setupCancellationContext: String?,
    val invitationImportAvailable: Boolean,
    val walletRelayUrls: List<String>?,
    val walletRelaySavePending: Boolean,
    val onOpenRelays: () -> Unit,
    val onAction: (RoundtableAction) -> Unit,
) {
    /** Retained-and-not-fresh needs a chosen attempt; the pinned hint explains when there is none. */
    val selectionRequired: Boolean get() = !resumeMode && !freshSetupReady && setupCancellationContext == null

    /**
     * "Open wallet" / "Resume table" in resume mode; "Start a table" on a fresh welcome; the
     * test-pinned "Create table" (retained, fresh) and "Set up a new table" (retained, not fresh).
     */
    val primaryLabel: String
        get() = when {
            resumeMode -> if (resumeWallet) "Open wallet" else "Resume table"
            !freshSetupReady -> "Set up a new table"
            retained -> "Create table"
            else -> "Start a table"
        }

    val primaryEnabled: Boolean
        get() = !walletRelaySavePending && (resumeMode || freshSetupReady || setupCancellationContext != null)

    val primaryTestTag: String get() = if (resumeMode) "welcome_resume_table" else "welcome_create_table"

    fun onPrimary() {
        when {
            resumeMode -> onAction(RoundtableAction.ResumeTable)
            freshSetupReady -> onAction(RoundtableAction.StartTable)
            else -> setupCancellationContext?.let { onAction(RoundtableAction.StartNewTable(it)) }
        }
    }

    val joinEnabled: Boolean get() = invitationImportAvailable && !walletRelaySavePending

    /** Restore is on the fresh welcome, not resume-mode "Open wallet". */
    val restoreEnabled: Boolean get() = !resumeMode && !walletRelaySavePending

    val showRelays: Boolean get() = walletRelayUrls != null && freshSetupReady && !resumeMode
}

private const val SELECTION_REQUIRED_HINT = "Choose View details on a canceled attempt to start a new table."
private const val RELAY_UNAVAILABLE_HINT = "Set an explicit relay URL for this build before creating or opening a table."
private const val WELCOME_HEADLINE = "Bitcoin multisig.\nWithout the\ncoordinator."
// For the research preview's readers, developers: what "without the coordinator" means, in the
// repository's own terms (README.md, "Roundtable: coordination without a coordinator").
private const val WELCOME_SUB = "Every member's device runs the protocol and verifies each signed step itself. Nostr relays only carry the messages; they decide nothing."
private const val WELCOME_MARK_DESCRIPTION = "Six seats around a relay, passing a payment between them"
private const val RETAINED_TITLE = "Welcome back"
private const val RETAINED_SUB = "A canceled attempt stays saved on this device. Look at what happened, or set a new table."

/** Sizes are in dp. Only a sufficiently wide landscape window narrows the text column. */
private class WelcomeLayout(val width: Float, val height: Float) {
    val viewportHeight = height + 33f
    val aspect = width / viewportHeight
    val wide = width >= 1280f && aspect >= 1.4f
    val gutter = if (wide) (width * .0485f).coerceIn(48f, 185f) else (width * .056f).coerceIn(21f, 92f)
    val panelWidth = if (wide) minOf(width / 2, 1240f + 2 * gutter) else width
    val inset = if (wide) (width / 4 - panelWidth / 2).coerceAtLeast(0f) else 0f
    val contentWidth = panelWidth - 2 * gutter
    val copyWidth = if (wide) contentWidth else contentWidth.coerceAtMost(980f)
    val headline = if (wide) minOf(.1425f * copyWidth, .127f * viewportHeight, 180f)
        else minOf(.145f * copyWidth, .108f * viewportHeight, 148f)
    val body = if (wide) minOf(.0146f * width, .0208f * viewportHeight).coerceIn(17f, 31f)
        else (.02f * width).coerceIn(16f, 25f)
    val buttonHeight = when {
        wide -> minOf(.0355f * width, .064f * viewportHeight).coerceIn(52f, 88f)
        width <= 500f -> 51f
        else -> (.059f * viewportHeight).coerceIn(50f, 78f)
    }.roundToInt()
    val buttonFont = if (wide) (.0113f * width).coerceIn(16f, 25f) else (.0135f * width).coerceIn(16f, 22f)
}

@Composable
private fun WelcomeStage(network: String, busy: Boolean, actions: WelcomeActions, middle: @Composable (WelcomeLayout) -> Unit) {
    BoxWithConstraints(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().clipToBounds()) {
        val layout = WelcomeLayout(maxWidth.value, maxHeight.value)
        WelcomeBackdrop(layout)
        val edgePadding = layout.gutter.coerceAtMost(92f).dp
        Column(Modifier.fillMaxSize()) {
            val headerSpace = if (layout.wide) (.038f * layout.viewportHeight).coerceIn(30f, 60f)
                else (.035f * layout.viewportHeight - 8f).coerceIn(12f, 39f)
            Spacer(Modifier.height(if (layout.viewportHeight <= 600f) 12.dp else headerSpace.dp))
            WelcomeHeader(netLabel = network, modifier = Modifier.padding(horizontal = edgePadding), busy = busy, wide = layout.wide)
            Box(Modifier.weight(1f).offset(x = layout.inset.dp).width(layout.panelWidth.dp)
                .padding(horizontal = layout.gutter.dp), contentAlignment = Alignment.BottomStart) { middle(layout) }
            WelcomeUtilities(actions, edgePadding = edgePadding, minHeight = (.0625f * layout.viewportHeight).coerceIn(56f, 84f).dp)
        }
    }
}

private fun smooth(value: Float): Float {
    val t = value.coerceIn(0f, 1f)
    return t * t * (3 - 2 * t)
}

private fun mix(start: Float, end: Float, amount: Float) = start + (end - start) * amount

@Composable
private fun WelcomeBackdrop(layout: WelcomeLayout) {
    val w = layout.width
    val h = layout.height
    val vh = layout.viewportHeight
    val phone = w < 700
    val portraitSide = if (phone) minOf(1.26f * w, 1.31f * vh) else minOf(1.2f * w, 1.13f * vh)
    val portraitCenter = if (phone) 1.18f * w - portraitSide / 2 else .74f * w

    val broad = smooth((layout.aspect - 1.72f) / .42f) * smooth((w - 1550f) / 650f)
    val desktopSide = minOf(1.03f * w, 1.57f * h + .095f * w, 2.02f * h)
    val panoramaSide = mix(desktopSide, maxOf(desktopSide, .91f * w), broad)
    // The longest headline line is about 6.7 em in the display face.
    val titleEnd = layout.inset + layout.gutter + 6.7f * layout.headline
    val desktopCenter = minOf(.59f * w, titleEnd + .16f * desktopSide) +
        smooth((layout.aspect - 1.65f) / .55f) * minOf(.09f * w, .1f * desktopSide)
    val panoramaCenter = mix(desktopCenter, maxOf(desktopCenter, w - .36f * panoramaSide), broad)
    val panoramaTop = mix((.018f * h).coerceIn(10f, 30f), 24f - .023f * panoramaSide, broad)
    val landscape = smooth((w - 960f) / 320f) * smooth((layout.aspect - 1.13f) / .27f)
    val side = mix(portraitSide, panoramaSide, landscape)
    if (side <= 0f) return
    val x = mix(portraitCenter, panoramaCenter, landscape) - side / 2
    val y = mix(if (phone) (.06f * vh).coerceIn(42f, 75f) else .042f * vh, panoramaTop, landscape)
    val coarse = landscape >= .999f && side >= 930f
    // Draw a bounded layer, then enlarge it. A panoramic window can span thousands of pixels.
    val base = minOf(side, 680f)
    val zoom = side / base
    val cell = base / if (coarse) 34.5f else 47f
    val config = MarkConfigs.Welcome.copy(cols = if (coarse) 56 else 70, rows = if (coarse) 42 else 52,
        scale = if (coarse) 16.0 else 22.0, cell = cell.dp, letterSpacing = (cell * .06f).dp)
    val grid = cell * config.rows
    val margin = (base - grid) * zoom / 2
    val grainAtlas = LocalWelcomeMarkAtlas.current
    val fallbackBlur = if (grainAtlas == null) {
        val blur = if (layout.wide) (.0016f * w).coerceIn(2f, 6f) else (.0014f * w).coerceIn(1f, 2.35f)
        Modifier.blur((blur / zoom).dp)
    } else Modifier
    Box(Modifier.fillMaxSize().wrapContentSize(Alignment.TopStart, unbounded = true)) {
        Mark(frame = rememberMarkFrame(), config = config, contentDescription = WELCOME_MARK_DESCRIPTION,
            grainAtlas = grainAtlas,
            modifier = Modifier.offset(x = (x + margin).dp, y = (y + margin).dp).size(grid.dp)
                .graphicsLayer {
                    transformOrigin = TransformOrigin(0f, 0f)
                    scaleX = zoom
                    scaleY = zoom
                    alpha = if (layout.wide) .49f else if (phone) .58f else .77f
                }.then(fallbackBlur))
    }
    val paper = roundtableColors.bg
    val horizontal = when {
        layout.wide -> Brush.horizontalGradient(0f to paper.copy(alpha = .92f), .25f to paper.copy(alpha = .65f),
            .48f to paper.copy(alpha = .26f), .73f to paper.copy(alpha = 0f))
        phone -> Brush.horizontalGradient(0f to paper.copy(alpha = .77f), .72f to paper.copy(alpha = 0f))
        else -> Brush.horizontalGradient(0f to paper, .18f to paper.copy(alpha = .90f),
            .55f to paper.copy(alpha = .30f), .82f to paper.copy(alpha = 0f))
    }
    Spacer(Modifier.fillMaxSize().background(horizontal))
    if (!layout.wide) {
        val fade = if (phone) Brush.verticalGradient(.22f to paper.copy(alpha = 0f), .52f to paper.copy(alpha = .92f), .73f to paper)
            else Brush.verticalGradient(.47f to paper.copy(alpha = 0f), .91f to paper)
        Spacer(Modifier.fillMaxSize().background(fade))
    }
}

@Composable
private fun WelcomeIntro(actions: WelcomeActions, message: String?, invitationUnavailable: Boolean, layout: WelcomeLayout) {
    val density = LocalDensity.current
    val measurer = rememberTextMeasurer()
    val titleStyle = RoundtableType.welcomeHeadline.copy(fontSize = layout.headline.sp)
    val firstLine = measurer.measure(AnnotatedString(WELCOME_HEADLINE.substringBefore('\n')), titleStyle, softWrap = false)
    val fit = minOf(1f, with(density) { layout.copyWidth.dp.toPx() } / firstLine.size.width.coerceAtLeast(1))
    val size = layout.headline * fit
    val vh = layout.viewportHeight
    val short = vh <= 600f
    Column(Modifier.width(layout.copyWidth.dp).verticalScroll(rememberScrollState())
        .padding(top = if (short) 8.dp else 20.dp, bottom = if (short) 10.dp else (.029f * vh).coerceIn(18f, 44f).dp)) {
        Text(WELCOME_HEADLINE, softWrap = false, style = titleStyle.copy(fontSize = size.sp,
            lineHeight = (size * 1.03f).sp),
            color = roundtableColors.ink, modifier = Modifier.semantics { heading() })
        Spacer(Modifier.height(if (short) 12.dp else (.021f * vh).coerceIn(16f, 32f).dp))
        Text(WELCOME_SUB, style = RoundtableType.welcomeCopy.copy(fontSize = layout.body.sp,
            lineHeight = (layout.body * 1.5f).sp),
            color = roundtableColors.ink(75), modifier = Modifier.widthIn(max = (layout.body * 24f).dp))
        Spacer(Modifier.height(if (short) 14.dp else (.028f * vh).coerceIn(20f, 42f).dp))
        WelcomeActionStack(actions, height = layout.buttonHeight, labelSize = layout.buttonFont,
            gap = (.0105f * vh).coerceIn(8f, 15f).dp)
        if (invitationUnavailable) {
            Spacer(Modifier.height(8.dp))
            RelayUnavailableHint()
        }
        if (message != null) {
            Spacer(Modifier.height(8.dp))
            CommandNotice(message)
        }
    }
}

/**
 * One retained attempt. Outer node: the card the single-attempt scenario looks up. Inner node:
 * the per-fingerprint ancestor the `cancellation_view_details` lookup is scoped to.
 */
@Composable
private fun CanceledAttemptCard(
    cancellation: RoundtableCancellation,
    onAction: (RoundtableAction) -> Unit,
    modifier: Modifier = Modifier,
    wide: Boolean = false,
) {
    Box(
        modifier
            .fillMaxWidth()
            .testTag("welcome_canceled_attempt"),
    ) {
        OverCard(
            title = cancellation.tableName,
            body = cancellationReason(cancellation),
            bordered = true,
            // The design's retained card on the wide frame: radius 18, padding 20.
            wide = wide,
            testTag = "welcome_canceled_attempt_${cancellation.contextFingerprint}",
            actions = {
                // The design's bare text exit on the OVER card (h 36, 500 13, ink 45%).
                TextPill(
                    label = "View details",
                    onClick = { onAction(RoundtableAction.ViewCancellation(cancellation.contextFingerprint)) },
                    height = 36,
                    testTag = "cancellation_view_details",
                )
            },
        )
    }
}

@Composable
private fun WelcomeActionStack(actions: WelcomeActions, height: Int = 52, labelSize: Float = 16f, gap: Dp = 10.dp) {
    val labelStyle = RoundtableType.pill16.copy(fontSize = labelSize.sp, lineHeight = (labelSize * 1.2f).sp)
    PrimaryPill(
        label = actions.primaryLabel, onClick = actions::onPrimary,
        enabled = actions.primaryEnabled, testTag = actions.primaryTestTag,
        height = height, labelStyle = labelStyle,
    )
    Spacer(Modifier.height(gap))
    SecondaryPill(
        label = "Join a table", onClick = { actions.onAction(RoundtableAction.JoinTable) },
        modifier = Modifier.background(roundtableColors.bg, CircleShape),
        enabled = actions.joinEnabled, testTag = "welcome_open_invitation",
        height = height, labelStyle = labelStyle,
    )
    if (actions.selectionRequired) {
        Spacer(Modifier.height(10.dp))
        SelectionRequiredHint()
    }
}

@Composable
private fun RecoveryIcon(tint: Color) {
    Canvas(Modifier.size(15.dp)) {
        val u = size.minDimension / 16f
        val stroke = 1.4f * u
        drawArc(tint, 198f, 312f, false, Offset(2.3f*u, 2.3f*u), Size(11.4f*u, 11.4f*u), style = Stroke(stroke))
        drawLine(tint, Offset(2.2f*u, 2.8f*u), Offset(2.2f*u, 6.6f*u), stroke)
        drawLine(tint, Offset(2.2f*u, 6.6f*u), Offset(6*u, 6.6f*u), stroke)
        drawLine(tint, Offset(8*u, 4.6f*u), Offset(8*u, 8.2f*u), stroke)
        drawLine(tint, Offset(8*u, 8.2f*u), Offset(10.6f*u, 9.8f*u), stroke)
    }
}

@Composable
private fun MakerCredit(style: TextStyle, modifier: Modifier = Modifier) {
    val uriHandler = LocalUriHandler.current
    TextPill(
        label = "Cofund Research",
        onClick = { uriHandler.openUri("https://getcofund.com/") },
        modifier = modifier,
        contentDescription = "Cofund Research, getcofund.com",
        testTag = "welcome_cofund_research",
        height = 44,
        emphasis = true,
        style = style,
        leadingIcon = { CofundGlyph(it) },
    )
}

@Composable
private fun WelcomeUtilities(actions: WelcomeActions, edgePadding: Dp, minHeight: Dp) {
    val colors = roundtableColors
    Spacer(Modifier.fillMaxWidth().height(1.dp).background(colors.ink(16)))
    BoxWithConstraints(Modifier.fillMaxWidth().background(colors.bg)) {
        val compact = maxWidth < 450.dp * LocalDensity.current.fontScale
        val narrow = maxWidth < 380.dp
        val inset = if (narrow) 12.dp else edgePadding
        val gap = if (compact) 8.dp else 16.dp
        val toolStyle = RoundtableType.textPill13.copy(fontSize = if (narrow) 11.sp else 12.sp)
        val creditStyle = if (compact) toolStyle else RoundtableType.textPill13
        Row(
            Modifier.fillMaxWidth().padding(horizontal = inset)
                .heightIn(min = if (compact) 48.dp else minHeight)
                .horizontalScroll(rememberScrollState())
                .widthIn(min = (maxWidth - inset * 2).coerceAtLeast(0.dp)),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            MakerCredit(creditStyle, Modifier.padding(end = gap))
            WelcomeTools(actions, gap, toolStyle, showRestoreIcon = !narrow)
        }
    }
}

@Composable
private fun WelcomeTools(actions: WelcomeActions, gap: Dp, style: TextStyle, showRestoreIcon: Boolean) {
    Row(horizontalArrangement = Arrangement.spacedBy(gap)) {
        if (!actions.resumeMode) {
            TextPill(label = RestoreCopy.Submit, onClick = { actions.onAction(RoundtableAction.OpenRestore) },
                enabled = actions.restoreEnabled, testTag = "welcome_open_restore", height = 44,
                emphasis = true, style = style, leadingIcon = if (showRestoreIcon) {
                    { tint -> RecoveryIcon(tint) }
                } else null)
        }
        if (actions.showRelays) {
            TextPill(label = "Relays", onClick = actions.onOpenRelays,
                enabled = !actions.walletRelaySavePending, testTag = "welcome_wallet_relays",
                height = 44, emphasis = true, style = style)
        }
        if (LocalDeveloperLogAvailable.current) {
            TextPill(label = "Dev logs",
                onClick = { actions.onAction(RoundtableAction.DeveloperLog(RoundtableDeveloperLogCommand.Open)) },
                testTag = "welcome_developer_log", height = 44, emphasis = true, style = style)
        }
    }
}

/** The pinned `welcome_setup_selection_required` line. */
@Composable
private fun SelectionRequiredHint(align: TextAlign = TextAlign.Center) {
    Text(
        text = SELECTION_REQUIRED_HINT,
        style = RoundtableType.footnote12,
        color = roundtableColors.ink(45),
        textAlign = align,
        modifier = Modifier
            .fillMaxWidth()
            .testTag("welcome_setup_selection_required"),
    )
}

/** The relay-unavailable hint shown when `invitationImportAvailable` is false. */
@Composable
private fun RelayUnavailableHint(align: TextAlign = TextAlign.Center) {
    Text(
        text = RELAY_UNAVAILABLE_HINT,
        style = RoundtableType.footnote12,
        color = roundtableColors.ink(45),
        textAlign = align,
        modifier = Modifier.fillMaxWidth(),
    )
}

/** The `command_error` row: one node carrying the tag and, merged, the message text. */
@Composable
private fun CommandNotice(message: String) {
    NoticeRow(
        text = message,
        tone = noticeTone(message).toNoticeTone(),
        modifier = Modifier.semantics(mergeDescendants = true) {},
        testTag = "command_error",
    )
}

@Composable
private fun RetainedWelcome(message: String?, canceledAttempts: List<RoundtableCancellation>,
    actions: WelcomeActions, onAction: (RoundtableAction) -> Unit, wide: Boolean) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("welcome_content"),
        contentPadding = PaddingValues(vertical = 28.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        item(key = "welcome_title") {
            Column(Modifier.widthIn(max = 520.dp)) {
                Kicker(text = "Canceled attempts")
                Spacer(Modifier.height(14.dp))
                ScreenTitle(
                    text = RETAINED_TITLE,
                    heading = true,
                    style = RoundtableType.title38,
                    bodySub = RETAINED_SUB,
                    bodySubStyle = RoundtableType.body15,
                )
            }
        }
        if (message != null) {
            item(key = "welcome_message") {
                Box(Modifier.widthIn(max = 520.dp)) { CommandNotice(message) }
            }
        }
        items(canceledAttempts, key = { "retained_${it.contextFingerprint}" }) { cancellation ->
            CanceledAttemptCard(
                cancellation = cancellation,
                onAction = onAction,
                modifier = Modifier.widthIn(max = 520.dp),
                wide = wide,
            )
        }
        item(key = "welcome_actions") {
            Column(Modifier.fillMaxWidth()) {
                Spacer(Modifier.height(10.dp))
                WelcomeActionStack(actions, height = if (wide) 54 else 52)
            }
        }
    }
}

private fun StatusTone.toNoticeTone(): NoticeTone = when (this) {
    StatusTone.SUCCESS -> NoticeTone.SUCCESS
    StatusTone.PROGRESS -> NoticeTone.PROGRESS
    StatusTone.ATTENTION -> NoticeTone.ATTENTION
    StatusTone.ERROR -> NoticeTone.ERROR
}
