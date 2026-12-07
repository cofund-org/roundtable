/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable.ui.screens.wallet

import org.roundtable.ui.shell.TopBar
import org.roundtable.formatSats

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableMotionDirection
import org.roundtable.RoundtableMotionPhase
import org.roundtable.RoundtableMotionSummary
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletUiState
import org.roundtable.RoundtableWalletPage
import org.roundtable.RoundtableWalletTransaction
import org.roundtable.WalletTab
import org.roundtable.ui.components.AlarmAction
import org.roundtable.ui.components.CardVariant
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.RtCard
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.StatusDot
import org.roundtable.ui.components.TransportEmptyRow
import org.roundtable.ui.components.interactionAlpha
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.format.abbreviateTxid
import org.roundtable.ui.format.btcFormat
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * The wide frame's Send / Receive pills are `padding: 0 34px` content-width pills; the kit's
 * pill row pads 20 dp, so [pillContentWidth] adds this much on each side.
 */
private val WidePillExtraPadding = 14.dp

@Composable
private fun isWide(): Boolean = LocalRoundtableLayout.current == RoundtableLayout.WIDE

/**
 * Sizes a full-width pill to its content plus [extra] on each side: the design's content-width
 * pills (`height:54px;padding:0 34px` on the wide wallet, `0 32px` on the wide Receive copy
 * button). The kit's pills fill the width they are given, so this measures their intrinsic
 * width (the 20 dp row padding, icon, gap and label) and hands them exactly that plus the extra.
 */
fun Modifier.pillContentWidth(extra: Dp): Modifier = layout { measurable, constraints ->
    val width = (measurable.maxIntrinsicWidth(constraints.maxHeight) + (extra * 2).roundToPx())
        .coerceIn(constraints.minWidth, constraints.maxWidth)
    val placeable = measurable.measure(constraints.copy(minWidth = width, maxWidth = width))
    layout(placeable.width, placeable.height) { placeable.placeRelative(0, 0) }
}

/**
 * Wallet home (design screen 7) as items of the `wallet_content` list: the balance block with
 * the Send / Receive page actions, a bounded proposal carousel, then ACTIVITY.
 *
 * On the wide layout (DESKTOP_SYNTHESIS §1.3 "Wallet tab") the same items re-flow inside the
 * shell's centred 720 dp column at the design's desktop sizes: balance 64 / unit 20, sub line 15,
 * content-width pills (h 54, padding 0 34, gap 10, left-aligned), the pending card at radius 20 /
 * padding 22 / amount 28, activity rows padded 17 with 14 / 14 / 12 / 15 type. Every tag, copy
 * and node is the phone's.
 */
fun LazyListScope.walletHome(
    snapshot: RoundtableSnapshot.Wallet,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    walletUiState: RoundtableWalletUiState = RoundtableWalletUiState(),
    inlineHeading: Boolean = false,
) {
    if (walletUiState.browseProposals) {
        proposalBrowser(snapshot, walletUiState, onAction)
        return
    }
    item(key = "wallet_home_primary") {
        WalletHomePrimary(snapshot = snapshot, onAction = onAction, inlineHeading = inlineHeading,
            openReviewId = walletUiState.reviewId.takeIf { walletUiState.walletId == snapshot.identity.walletId })
    }
    walletUiState.lastDecline?.takeUnless { notice ->
        (walletUiState.reviewId != null && walletUiState.reviewId != notice.motionId) ||
            snapshot.recentTransactions.any { it.transactionId == notice.motionId }
    }?.let { notice ->
        item(key = "decline_${notice.motionId}") {
            var dismissed by rememberSaveable(notice.motionId) { mutableStateOf(false) }
            if (!dismissed) {
                val closed = notice.endsPayment == true || snapshot.proposalOverview?.notices?.details?.any { it.motionId == notice.motionId } == true
                val colors = roundtableColors
                Column(Modifier.fillMaxWidth().padding(top = 16.dp).testTag("wallet_decline_notice")) {
                    val payment = abbreviateTxid(notice.motionId)
                    Text(if (closed) "You declined payment $payment. It has ended." else "You declined payment $payment. Other members may still approve and send it.",
                        style = RoundtableType.bodySub13, color = colors.ink)
                    org.roundtable.ui.components.TextPill("Dismiss", { dismissed = true })
                }
            }
        }
    }
    item(key = "wallet_proposal_carousel") { ProposalCarousel(snapshot, onAction, walletUiState) }
    item(key = "proposals_not_sent") { ProposalsNotSent(snapshot, onAction) }
    // Design 1004 / 2808: what ended sits under the live rail and over ACTIVITY, not above the
    // balance — the top of this screen is for the money and the payments still in play.
    item(key = "proposal_closure") { ProposalClosureNotice(snapshot, onAction) }
    item(key = "wallet_activity_kicker") {
        Kicker(
            text = "Activity",
            // Design: `margin: 34px 0 2px` on the phone, `40px 0 2px` on the wide frame.
            modifier = Modifier.padding(top = if (isWide()) 40.dp else 34.dp, bottom = 2.dp),
        )
    }
    val activities = snapshot.recentTransactions
    if (activities.isEmpty()) {
        item(key = "wallet_activity_empty") {
            TransportEmptyRow(text = "no activity yet", testTag = "wallet_activity_empty")
        }
    } else {
        items(activities, key = { "activity_${it.transactionId}" }) { activity ->
            ActivityRow(
                activity = activity,
                onClick = {
                    onAction(RoundtableAction.OpenActivity(snapshot.identity.walletId, activity.transactionId))
                },
            )
        }
    }
}

/**
 * The balance-and-unit toggle's press dimming. The design's two frames declare different states for
 * it and this is the press half: HTML 848, the phone, is `cursor:pointer` with
 * `style-active="opacity:.6"` and no hover; HTML 2646, the wide frame, is `style-hover="opacity:.75"`
 * and no active.
 *
 * The wide frame presses to its *hover* value on purpose. CSS keeps `:hover` applied through
 * `:active`, so a pointer going down on 2646 stays at `.75`; porting the hover as hover-only would
 * snap the control back to full opacity the moment the button went down. `.6` on the phone is the
 * design's own `style-active` and not a borrowed hover value — see `Pressable.kt`'s note on the two
 * disjoint vocabularies and `DESIGN_DEVIATIONS.md` X7.
 */
fun balanceTogglePressAlpha(wide: Boolean): Float = if (wide) 0.75f else 0.6f

/**
 * The same control's hover dimming, and the half that is absent on the phone. HTML 2646 declares
 * `opacity:.75`; HTML 848 declares no `style-hover` at all, so the phone rendering stays opaque
 * under a pointer even on a desktop window narrow enough to render it (`shell/Layout.kt`, the
 * `mobile` window mode). The dimming belongs to the frame, not to the input device.
 */
fun balanceToggleHoverAlpha(wide: Boolean): Float = if (wide) 0.75f else 1f

/** The balance block, sub line, and actions opening the wallet child pages. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun WalletHomePrimary(
    snapshot: RoundtableSnapshot.Wallet,
    onAction: (RoundtableAction) -> Unit,
    inlineHeading: Boolean,
    openReviewId: String?,
) {
    val colors = roundtableColors
    val wide = isWide()
    var showBtc by LocalWalletBalanceUnit.current
    val figure = if (!snapshot.hasSyncedBalance) "—" else if (showBtc) btcFormat(snapshot.displayBalanceSats) else formatSats(snapshot.displayBalanceSats)
    val unit = if (!snapshot.hasSyncedBalance) "" else if (showBtc) "BTC" else "sats"
    val subLine = balanceSubLine(snapshot)
    val measurer = rememberTextMeasurer()

    Column(Modifier.fillMaxWidth()) {
        if (inlineHeading) {
            TopBar(snapshot, onAction, openReviewId = openReviewId, inlineHeading = true)
            Spacer(Modifier.height(12.dp))
        } else {
            Spacer(Modifier.height(if (wide) 56.dp else 52.dp))
        }
        val balanceInteraction = remember { MutableInteractionSource() }
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val balanceStyle = if (wide) RoundtableType.balance64 else RoundtableType.balance
            val desired = balanceText(figure, unit, colors.ink, colors.ink(45), wide)
            // Keep every digit and the unit in one accessible text node. Search
            // measured sizes rather than assuming host font scaling is linear.
            val fit = remember(desired, balanceStyle, constraints.maxWidth, measurer) {
                if (measurer.measure(desired, balanceStyle, softWrap = false).size.width <= constraints.maxWidth) 1f
                else {
                    var low = 0f
                    var high = 1f
                    repeat(12) {
                        val candidate = (low + high) / 2
                        val text = balanceText(figure, unit, colors.ink, colors.ink(45), wide, candidate)
                        if (measurer.measure(text, balanceStyle, softWrap = false).size.width <= constraints.maxWidth)
                            low = candidate
                        else high = candidate
                    }
                    low
                }
            }
            Text(
                text = balanceText(figure, unit, colors.ink, colors.ink(45), wide, fit),
                style = balanceStyle.copy(lineHeight = balanceStyle.lineHeight * fit),
                color = colors.ink,
                softWrap = false,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier
                    .interactionAlpha(
                        balanceInteraction,
                        pressedAlpha = balanceTogglePressAlpha(wide),
                        hoveredAlpha = balanceToggleHoverAlpha(wide),
                    )
                    .rtClickable(
                        onClick = { showBtc = !showBtc },
                        interactionSource = balanceInteraction,
                        testTag = "wallet_balance",
                    ),
            )
        }
        val lastSync = snapshot.walletFreshness?.completedAtSeconds?.let {
            org.roundtable.ui.platform.formatProposalDate(it.toLong())
        }
        val syncLabel = when {
            !snapshot.hasSyncedBalance -> "Waiting for first sync"
            snapshot.walletFreshness?.state != org.roundtable.RoundtableWalletSyncState.COMPLETE -> lastSync?.let { "Last synced $it" } ?: "Waiting for sync"
            subLine.text.isNotEmpty() -> subLine.text
            else -> lastSync?.let { "Synced $it" }.orEmpty()
        }
        if (syncLabel.isNotEmpty()) {
            Spacer(Modifier.height(if (wide) 16.dp else 12.dp))
            Text(
                text = syncLabel,
                style = if (wide) RoundtableType.body15 else RoundtableType.bodySub13,
                color = colors.ink(45),
                modifier = if (subLine.pendingBalance) Modifier.testTag("wallet_pending_balance") else Modifier,
            )
        }

        Spacer(Modifier.height(if (wide) 30.dp else 26.dp))
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            // Each pill has two 20 dp gutters, a 15 dp icon and a 9 dp gap.
            val minimumPillWidth = with(LocalDensity.current) {
                measurer.measure("Receive", RoundtableType.pill15, softWrap = false).size.width.toDp()
            } + 64.dp
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(if (wide) 10.dp else 9.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                maxItemsInEachRow = if (!wide && minimumPillWidth * 2 + 9.dp > maxWidth) 1 else 2,
            ) {
                // Phone: two equal halves. Wide: content-width, left-aligned (`height:54px;padding:0 34px`).
                PrimaryPill(
                    label = "Send",
                    onClick = { onAction(RoundtableAction.OpenWalletPage(snapshot.identity.walletId, RoundtableWalletPage.SEND)) },
                    modifier = if (wide) Modifier.pillContentWidth(WidePillExtraPadding) else Modifier.weight(1f),
                    height = if (wide) 54 else 56,
                    testTag = "wallet_send",
                    contentDescription = "Send Bitcoin",
                    icon = { ArrowIcon(up = true, color = colors.bg) },
                    // Desktop: `gap:10px` between the arrow and the label, pressed `.985`.
                    iconGap = if (wide) 10.dp else null,
                    pressScale = if (wide) 0.985f else null,
                )
                SecondaryPill(
                    label = "Receive",
                    onClick = { onAction(RoundtableAction.OpenWalletPage(snapshot.identity.walletId, RoundtableWalletPage.RECEIVE)) },
                    modifier = if (wide) Modifier.pillContentWidth(WidePillExtraPadding) else Modifier.weight(1f),
                    height = if (wide) 54 else 56,
                    testTag = "wallet_receive",
                    contentDescription = "Receive Bitcoin",
                    icon = { ArrowIcon(up = false, color = colors.ink) },
                    iconGap = if (wide) 10.dp else null,
                    // Desktop: hover fills ink 5% and there is no pressed state (HTML 2674).
                    pressScale = if (wide) 1f else null,
                    hoverBackground = if (wide) colors.ink(5) else null,
                )
            }
        }
        PaymentsWaitingNotice(snapshot, Modifier.padding(top = if (wide) 22.dp else 18.dp))
    }
}

/**
 * `wallet_balance` as one text node: the figure in the balance style and the unit in
 * monoUnit15 at [unitColor]. The separator space belongs to the unit span (normal tracking, 15 sp)
 * so the gap measures the design's 8 px rather than a 44 sp mono space, and the unit does not
 * inherit the figure's −.045em tracking. The plain text stays the contiguous "12,345 sats".
 * On the wide frame the figure is balance64 and the unit monoUnit20 (its space ≈ the design's
 * 12 px gap).
 */
private fun balanceText(figure: String, unit: String, ink: Color, unitColor: Color, wide: Boolean = false, sizeScale: Float = 1f): AnnotatedString =
    buildAnnotatedString {
        val figureStyle = if (wide) RoundtableType.balance64 else RoundtableType.balance
        val unitStyle = if (wide) RoundtableType.monoUnit20 else RoundtableType.monoUnit15
        withStyle(figureStyle.toSpanStyle().copy(color = ink, fontSize = figureStyle.fontSize * sizeScale)) { append(figure) }
        withStyle(unitStyle.toSpanStyle().copy(color = unitColor, letterSpacing = 0.sp, fontSize = unitStyle.fontSize * sizeScale)) {
            append(' ')
            append(unit)
        }
    }

internal class BalanceSubLine(val text: String, val pendingBalance: Boolean)

/**
 * Open, threshold not met, and this device can still sign: the design's "your review pending".
 * The one definition of "needs me" — the shell's sidebar dot and top-bar chip derive from it too,
 * so the frame never claims an attention state the body and the payment detail contradict.
 */
fun RoundtableMotionSummary.awaitsThisDevice(): Boolean {
    if (unresolvedCommand) return false
    if (needsResume) return true
    val tally = status.tally
    return (needsReview || canApproveAndSign || tally?.approvalAvailable == true) &&
        (!isPrivateDraft || canApproveAndSign) && tally?.approved != true && tally?.approvalAvailable != false
}

/**
 * Only pending funds need a balance subtitle. Proposal attention is shown with the proposals.
 */
internal fun balanceSubLine(snapshot: RoundtableSnapshot.Wallet): BalanceSubLine {
    if (snapshot.pendingBalanceSats > 0) {
        return BalanceSubLine("Includes ${formatSats(snapshot.pendingBalanceSats)} sats pending confirmation", pendingBalance = true)
    }
    return BalanceSubLine("", pendingBalance = false)
}

/**
 * One ACTIVITY row: direction glyph, the abbreviated txid (cd = full txid), a sub row whose
 * label / status / "Fee included" are separate text nodes (tests match them exactly), and the
 * signed amount with its unit. Wide frame: `padding:17px 0; gap:14px`, glyph mono 600 14 in a
 * 12 dp column, txid mono 500 14, sub line 12, amount mono 600 15.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ActivityRow(activity: RoundtableWalletTransaction, onClick: () -> Unit) {
    val colors = roundtableColors
    val wide = isWide()
    val tag = "activity_${activity.transactionId}"
    val incoming = activity.balanceChangeSats > 0
    val outgoing = activity.balanceChangeSats < 0
    val label = when {
        activity.selfTransfer -> "Transferred"
        incoming -> "Received"
        else -> "Sent"
    }
    val status = if (activity.confirmed) "Confirmed" else "Pending"
    val amount = (if (incoming) "+" else "") + formatSats(activity.balanceChangeSats) + " sats"
    val gap = if (wide) 14.dp else 12.dp
    val metaGap = if (wide) 8.dp else 7.dp
    val subStyle = if (wide) RoundtableType.footnote12 else RoundtableType.footnote11
    val amountStyle = (if (wide) RoundtableType.monoValue15 else RoundtableType.monoValue14).copy(fontWeight = FontWeight.W600)
    val directionStyle = RoundtableType.monoDir12.copy(fontWeight = FontWeight.W600,
        fontSize = if (wide) 14.sp else 13.sp, lineHeight = if (wide) 18.sp else 17.sp)
    val measurer = rememberTextMeasurer()
    val density = LocalDensity.current
    val amountWidth = with(density) { measurer.measure(amount, amountStyle, softWrap = false).size.width.toDp() }
    val metadataWidth = with(density) {
        (listOf(label, status).let { if (outgoing) it + "Fee included" else it }
            .sumOf { measurer.measure(it, subStyle, softWrap = false).size.width }).toDp()
    } + (metaGap * 2 + 3.dp) * (if (outgoing) 2 else 1)
    val interaction = remember { MutableInteractionSource() }
    val metadata: @Composable () -> Unit = {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(metaGap),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(label, style = subStyle, color = colors.ink(32), modifier = Modifier.testTag("${tag}_label"))
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(metaGap)) {
                StatusDot(color = colors.ink(32), size = 3)
                Text(status, style = subStyle, color = colors.ink(32), modifier = Modifier.testTag("${tag}_status"))
            }
            if (outgoing) Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(metaGap)) {
                StatusDot(color = colors.ink(32), size = 3)
                Text("Fee included", style = subStyle, color = colors.ink(32))
            }
        }
    }
    val amountLabel: @Composable (Modifier) -> Unit = { modifier ->
        Text(amount, style = amountStyle, color = if (incoming) colors.good else colors.ink,
            modifier = modifier.testTag("${tag}_amount"))
    }
    HairlineRow(
        modifier = Modifier
            .interactionAlpha(interaction, pressedAlpha = if (wide) 1f else 0.6f,
                hoveredAlpha = if (wide) 0.72f else 1f)
            .rtClickable(onClick = onClick, interactionSource = interaction, contentDescription = "Open transaction"),
        verticalPadding = if (wide) 17 else 15,
        verticalAlignment = Alignment.Top,
        testTag = tag,
    ) {
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val directionWidth = maxOf(if (wide) 12.dp else 11.dp, with(density) {
                measurer.measure(if (incoming) "↓" else "↑", directionStyle, softWrap = false).size.width.toDp()
            })
            // The amount must not squeeze identity and status into an unreadable
            // column. Move it below the identity when the measured row cannot fit.
            val stacked = directionWidth + gap * 2 + amountWidth + metadataWidth > maxWidth
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
                Text(if (incoming) "↓" else "↑", style = directionStyle,
                    color = if (incoming) colors.good else colors.ink(40),
                    modifier = Modifier.alignByBaseline().widthIn(min = directionWidth))
                Spacer(Modifier.width(gap))
                Column(Modifier.weight(1f).alignByBaseline()) {
                    Text(abbreviateTxid(activity.transactionId),
                        style = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
                        color = colors.ink, maxLines = 1, overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.testTag("${tag}_transaction_id")
                            .semantics { contentDescription = activity.transactionId })
                    if (stacked) {
                        Spacer(Modifier.height(5.dp))
                        amountLabel(Modifier)
                    }
                    Spacer(Modifier.height(5.dp))
                    metadata()
                }
                if (!stacked) {
                    Spacer(Modifier.width(gap))
                    amountLabel(Modifier.alignByBaseline())
                }
            }
        }
    }
}

/** The pills' 15 dp arrow (design SVG, 16-unit viewBox, 1.7 stroke, round caps). */
@Composable
private fun ArrowIcon(up: Boolean, color: Color) {
    Canvas(Modifier.size(15.dp)) {
        val s = size.minDimension / 16f
        val path = Path().apply {
            if (up) {
                moveTo(8f * s, 13f * s); lineTo(8f * s, 3f * s)
                moveTo(8f * s, 3f * s); lineTo(3.5f * s, 7.5f * s)
                moveTo(8f * s, 3f * s); lineTo(12.5f * s, 7.5f * s)
            } else {
                moveTo(8f * s, 3f * s); lineTo(8f * s, 13f * s)
                moveTo(8f * s, 13f * s); lineTo(12.5f * s, 8.5f * s)
                moveTo(8f * s, 13f * s); lineTo(3.5f * s, 8.5f * s)
            }
        }
        drawPath(
            path = path,
            color = color,
            style = Stroke(width = 1.7f * s, cap = StrokeCap.Round, join = StrokeJoin.Round),
        )
    }
}
