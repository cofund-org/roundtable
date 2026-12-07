/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import org.roundtable.formatSats
import org.roundtable.MINUS_SIGN
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.text
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import kotlin.math.absoluteValue
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableMotionSummary
import org.roundtable.RoundtableMotionReviewFacts
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletTransaction
import org.roundtable.ui.components.CopyGlyph
import org.roundtable.ui.components.FactRow
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.hoverAlpha
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.format.chunkAddress4
import org.roundtable.ui.format.explorerTransactionLabel
import org.roundtable.ui.format.explorerTransactionUrl
import org.roundtable.ui.platform.formatProposalDate
import org.roundtable.ui.platform.copyPlainText
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

private const val COPIED_LABEL_MILLIS = 1_600L
private const val CONFIRMATION_BARS = 6

/**
 * Observed activity plus an optional matching motion. Native history currently carries the
 * transaction id, net change, fee, self-transfer flag, confirmation status, depth, and timestamp.
 * Recipient and payment amount are taken from a motion that shares the
 * transaction id (or, for fixtures, the motion id) when one is present. Inputs, change outs,
 * and per-seat signatures stay off this first cut.
 */
internal data class ActivityDetailPresentation(
    val incoming: Boolean,
    val figure: String,
    val sign: String,
    val label: String,
    val confirmedAt: String?,
    val firstSeenAt: String?,
    val confirmed: Boolean,
    val filledBars: Int?,
    val confirmationLine: String,
    val amount: String,
    val networkFee: String?,
    val totalDebit: String?,
    val destinationAddress: String?,
    val destinationAmount: String?,
    val transactionId: String,
    val inspectionFacts: RoundtableMotionReviewFacts?,
)

internal fun activityMatchingMotion(
    snapshot: RoundtableSnapshot.Wallet,
    transactionId: String,
): RoundtableMotionSummary? {
    val fromList = snapshot.motions.firstOrNull { it.status.transactionId == transactionId }
        ?: snapshot.motions.firstOrNull { it.id == transactionId }
    if (fromList != null) return fromList
    val selected = snapshot.selectedMotion?.summary ?: return null
    return selected.takeIf { it.status.transactionId == transactionId || it.id == transactionId }
}

internal fun activityDetailPresentation(
    activity: RoundtableWalletTransaction,
    motion: RoundtableMotionSummary?,
): ActivityDetailPresentation {
    val incoming = activity.balanceChangeSats > 0
    val outgoing = activity.balanceChangeSats < 0 && !activity.selfTransfer
    val activityFee = activity.feeSats
    val timestampSeconds = activity.timestampSeconds
    val paymentSats = when {
        incoming -> activity.balanceChangeSats
        activity.selfTransfer -> activity.selfTransferSats ?: motion?.selfTransferSats
        motion != null -> motion.amountSats
        activityFee != null -> (activity.balanceChangeSats.absoluteValue - activityFee).coerceAtLeast(0)
        else -> activity.balanceChangeSats.absoluteValue
    }
    val feeSats = activity.feeSats ?: motion?.feeSats?.takeIf { outgoing || activity.selfTransfer }
    val debitSats = activity.balanceChangeSats.absoluteValue.takeIf { outgoing && feeSats != null }
    // Use only the depth reported by wallet history. Older history may know the
    // transaction was confirmed without knowing how many blocks deep it is.
    val confirmations = activity.confirmations?.takeIf { activity.confirmed && it > 0 }
    val filledBars = if (activity.confirmed) confirmations?.coerceAtMost(CONFIRMATION_BARS)
        else activity.confirmations?.let { 0 }
    val destination = (activity.recipientAddress ?: motion?.recipientAddress)?.takeIf {
        it.isNotBlank() && (outgoing || activity.selfTransfer && paymentSats != null)
    }
    return ActivityDetailPresentation(
        incoming = incoming,
        figure = paymentSats?.let(::formatSats) ?: "—",
        sign = when {
            incoming -> "+"
            activity.selfTransfer || paymentSats == 0L -> ""
            else -> MINUS_SIGN.toString()
        },
        label = when {
            activity.selfTransfer -> "Transfer to your own wallet"
            incoming -> "Received"
            else -> "Sent"
        },
        confirmedAt = timestampSeconds?.takeIf { activity.confirmed }?.let(::formatProposalDate),
        firstSeenAt = (activity.firstSeenSeconds ?: timestampSeconds?.takeUnless { activity.confirmed })?.let(::formatProposalDate),
        confirmed = activity.confirmed,
        filledBars = filledBars,
        confirmationLine = when {
            !activity.confirmed -> "Pending confirmation"
            confirmations == null -> "Confirmed"
            confirmations >= CONFIRMATION_BARS -> "Confirmed"
            else -> "$confirmations of $CONFIRMATION_BARS confirmations"
        },
        amount = paymentSats?.let { "${formatSats(it)} sats" } ?: "Amount unavailable",
        networkFee = feeSats?.let { "${formatSats(it)} sats" },
        totalDebit = debitSats?.let { "${formatSats(it)} sats" },
        destinationAddress = destination,
        destinationAmount = paymentSats?.takeIf { destination != null }?.let { "${formatSats(it)} sats" },
        transactionId = activity.transactionId,
        inspectionFacts = motion?.takeIf { it.paymentDetailsAvailable }?.inspectionFacts,
    )
}

/**
 * Activity detail (design-9 screen `tx`, including the 380 / 64 / 320 dp desktop columns):
 * direction, signed amount, chain status, details, optional destination,
 * TRANSACTION ID grid + copy, explorer pill on public networks. Phone chrome (chevron + net) and
 * wide `‹ Wallet` stay in [WalletPageHeader].
 */
@Composable
fun ActivityScreen(
    snapshot: RoundtableSnapshot.Wallet,
    network: String,
    activityId: String?,
    onAction: (RoundtableAction) -> Unit,
    listState: LazyListState,
    gutter: Dp,
    listHeader: LazyListScope.() -> Unit,
    openingActivity: RoundtableWalletTransaction? = null,
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val activity = snapshot.recentTransactions.firstOrNull { it.transactionId == activityId }
        ?: openingActivity?.takeIf { it.transactionId == activityId }
    Box(Modifier.fillMaxSize().navigationBarsPadding().testTag("wallet_activity_page")) {
        LazyColumn(
            modifier = Modifier.fillMaxSize().testTag("wallet_content"),
            state = listState,
            contentPadding = PaddingValues(
                start = gutter,
                end = gutter,
                bottom = if (wide) 72.dp else 40.dp,
            ),
        ) {
            listHeader()
            item(key = "wallet_activity_detail") {
                if (activity == null) {
                    Text(
                        text = "This transaction is no longer in activity.",
                        style = RoundtableType.bodySub13,
                        color = roundtableColors.ink(45),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 24.dp)
                            .testTag("activity_unavailable"),
                    )
                } else {
                    ActivityDetailBody(
                        presentation = activityDetailPresentation(
                            activity,
                            activityMatchingMotion(snapshot, activity.transactionId),
                        ),
                        network = network,
                    )
                }
            }
        }
    }
}

@Composable
private fun ActivityDetailBody(
    presentation: ActivityDetailPresentation,
    network: String,
) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        // The shell becomes wide before this page has room for two columns.
        // Keep the design's proportions only when both columns fit; larger
        // text needs the same protection as a narrower window.
        if (wide && maxWidth >= 764.dp * fontScale) {
            Row(
                modifier = Modifier.fillMaxWidth().testTag("activity_columns"),
                horizontalArrangement = Arrangement.spacedBy(52.dp),
            ) {
                ActivityIdentity(presentation, Modifier.width(330.dp * fontScale))
                ActivityFacts(
                    presentation = presentation,
                    network = network,
                    modifier = Modifier.weight(1f).padding(top = 8.dp),
                )
            }
        } else {
            Column(Modifier.widthIn(max = 540.dp * fontScale).fillMaxWidth().testTag("activity_stacked")) {
                ActivityIdentity(presentation, Modifier.fillMaxWidth())
                Spacer(Modifier.height(if (wide) 32.dp else 26.dp))
                ActivityFacts(presentation, network, Modifier.fillMaxWidth())
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ActivityIdentity(
    presentation: ActivityDetailPresentation,
    modifier: Modifier = Modifier,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val statusColor = if (presentation.confirmed) colors.good else colors.accent
    Column(modifier) {
        Text(
            text = presentation.label,
            style = RoundtableType.displayTitle(RoundtableType.title26.copy(
                fontSize = if (wide) 24.sp else 22.sp,
                lineHeight = if (wide) 28.sp else 26.sp,
            )),
            color = colors.ink,
            modifier = Modifier.semantics { heading() }.testTag("activity_label"),
        )
        Row(
            modifier = Modifier.padding(top = if (wide) 12.dp else 10.dp),
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(if (wide) 10.dp else 8.dp),
        ) {
            Text(
                text = presentation.sign + presentation.figure,
                style = RoundtableType.amountHero.copy(
                    fontSize = if (wide) 46.sp else 36.sp,
                    lineHeight = if (wide) 46.sp else 36.sp,
                    letterSpacing = (-0.035).em,
                ),
                color = if (presentation.incoming) colors.good else colors.ink,
                softWrap = false,
                modifier = Modifier.alignByBaseline().testTag("activity_amount"),
            )
            Text(
                text = "sats",
                style = if (wide) {
                    RoundtableType.monoUnit15.copy(fontSize = 16.sp, lineHeight = 16.sp)
                } else {
                    RoundtableType.monoValue14
                },
                color = colors.ink(45),
                modifier = Modifier.alignByBaseline(),
            )
        }
        Spacer(Modifier.height(if (wide) 22.dp else 18.dp))
        presentation.filledBars?.let { fill ->
            Row(
                modifier = Modifier.fillMaxWidth().testTag("activity_confirmation_meter"),
                horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                repeat(CONFIRMATION_BARS) { index ->
                    Box(
                        Modifier
                            .weight(1f)
                            .height(3.dp)
                            .clip(RoundedCornerShape(3.dp))
                            .background(if (index < fill) statusColor else colors.ink(12)),
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
        }
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp),
            itemVerticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = presentation.confirmationLine,
                style = RoundtableType.textPill13,
                color = statusColor,
                modifier = Modifier.testTag("activity_confirmations"),
            )
            presentation.confirmedAt?.let { time ->
                Text(time, style = RoundtableType.bodySub13, color = colors.ink(65),
                    modifier = Modifier.testTag("activity_when"))
            }
        }
    }
}

@Composable
private fun ActivityFacts(
    presentation: ActivityDetailPresentation,
    network: String,
    modifier: Modifier = Modifier,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val rowHeight = if (wide) 46 else 42
    BoxWithConstraints(modifier) {
        val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
        val stackedFacts = maxWidth < 280.dp * fontScale
        // Preserve eight-character groups even on narrow/large-text screens.
        val txidColumns = if (maxWidth >= (if (wide) 300.dp else 270.dp) * fontScale) 4 else 2
        Column(Modifier.fillMaxWidth().testTag("activity_facts")) {
            Kicker(text = "Details", size = if (wide) 11 else 10)
            FactRow(
                key = "Amount",
                value = presentation.amount,
                minHeight = rowHeight,
                baseline = true,
                stacked = stackedFacts,
                keyStyle = if (wide) RoundtableType.key14 else RoundtableType.bodySub13,
                valueStyle = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
                testTag = "activity_detail_amount",
            )
            if (presentation.networkFee != null) {
                FactRow(
                    key = "Network fee",
                    value = presentation.networkFee,
                    minHeight = rowHeight,
                    baseline = true,
                    stacked = stackedFacts,
                    keyStyle = if (wide) RoundtableType.key14 else RoundtableType.bodySub13,
                    valueStyle = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
                    testTag = "activity_detail_fee",
                )
            }
            if (presentation.totalDebit != null) {
                FactRow(
                    key = "Total debit",
                    value = presentation.totalDebit,
                    minHeight = rowHeight,
                    baseline = true,
                    stacked = stackedFacts,
                    keyStyle = if (wide) RoundtableType.key14 else RoundtableType.bodySub13,
                    valueStyle = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
                    testTag = "activity_detail_debit",
                )
            }
            presentation.firstSeenAt?.let { time ->
                FactRow(
                    key = "First seen",
                    value = time,
                    minHeight = rowHeight,
                    stacked = stackedFacts,
                    keyStyle = if (wide) RoundtableType.key14 else RoundtableType.bodySub13,
                    valueStyle = RoundtableType.bodySub13,
                    testTag = "activity_first_seen",
                )
            }
            val destination = presentation.destinationAddress
            if (destination != null) {
                Kicker(
                    text = "Where it went",
                    size = if (wide) 11 else 10,
                    modifier = Modifier.padding(top = if (wide) 30.dp else 26.dp),
                )
                Column(
                    Modifier
                        .fillMaxWidth()
                        .testTag("activity_destination"),
                ) {
                    HairlineRow(verticalPadding = if (wide) 14 else 13, verticalAlignment = Alignment.Top) {
                        Column(Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(14.dp),
                                verticalAlignment = Alignment.Top,
                            ) {
                                Text(
                                    text = "Recipient",
                                    style = if (wide) RoundtableType.textPill else RoundtableType.textPill13,
                                    color = colors.ink,
                                    modifier = Modifier.weight(1f),
                                )
                                Text(
                                    text = presentation.destinationAmount ?: presentation.amount,
                                    style = (if (wide) RoundtableType.monoValue15 else RoundtableType.monoValue14)
                                        .copy(fontWeight = FontWeight.W600),
                                    color = colors.ink,
                                )
                            }
                            Spacer(Modifier.height(6.dp))
                            CopyableMono(
                                value = destination,
                                label = "Recipient",
                                annotated = chunkAddress4(destination, colors.ink),
                                testTag = "activity_destination_address",
                            )
                        }
                    }
                }
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = if (wide) 30.dp else 26.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Kicker(text = "Transaction id", size = if (wide) 11 else 10, modifier = Modifier.weight(1f))
                CopyAction(value = presentation.transactionId, label = "Transaction id", testTag = "activity_copy_txid")
            }
            Column(
                Modifier
                    .fillMaxWidth()
                    .testTag("activity_txid")
                    .clearAndSetSemantics { text = AnnotatedString(presentation.transactionId) },
            ) {
                HairlineRow(verticalPadding = if (wide) 14 else 13, verticalAlignment = Alignment.Top) {
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(if (wide) 7.dp else 6.dp)) {
                        presentation.transactionId.chunked(8).chunked(txidColumns).forEach { row ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(if (wide) 14.dp else 10.dp)) {
                                row.forEach { chunk ->
                                    Text(
                                        text = chunk,
                                        style = if (wide) {
                                            RoundtableType.monoAddress14.copy(fontSize = 13.sp, lineHeight = 20.sp)
                                        } else {
                                            RoundtableType.monoStatus11.copy(fontSize = 12.sp, lineHeight = 18.sp)
                                        },
                                        color = colors.ink(55),
                                        softWrap = false,
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                                repeat(txidColumns - row.size) { Spacer(Modifier.weight(1f)) }
                            }
                        }
                    }
                }
            }
            val explorerUrl = explorerTransactionUrl(network, presentation.transactionId)
            val explorerLabel = explorerTransactionLabel(network)
            presentation.inspectionFacts?.let { facts ->
                Kicker("Technical details", size = if (wide) 11 else 10,
                    modifier = Modifier.padding(top = if (wide) 30.dp else 26.dp))
                for ((key, value, tag) in listOf(
                    Triple("Max size", "${facts.maximumFinalizedVbytes} vB", "activity_maximum_finalized_size"),
                    Triple("Max fee rate", "${facts.maximumFeeRateSatsPerKwu} sat/kwu", "activity_maximum_fee_rate"),
                    Triple("Lock time", facts.absoluteLockTime.toString(), "activity_lock_time"),
                )) FactRow(key = key, value = value, minHeight = rowHeight, baseline = true,
                    stacked = stackedFacts, keyStyle = if (wide) RoundtableType.key14 else RoundtableType.bodySub13,
                    valueStyle = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13, testTag = tag)
            }
            if (explorerUrl != null && explorerLabel != null) {
                Spacer(Modifier.height(if (wide) 18.dp else 16.dp))
                ExplorerPill(
                    label = explorerLabel,
                    url = explorerUrl,
                    wide = wide,
                )
            }
        }
    }
}

@Composable
private fun CopyableMono(
    value: String,
    label: String,
    annotated: AnnotatedString,
    testTag: String,
) {
    val colors = roundtableColors
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    var copyTick by remember { mutableIntStateOf(0) }
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copyTick) {
        if (copyTick > 0) {
            copied = true
            delay(COPIED_LABEL_MILLIS)
            copied = false
        }
    }
    val interaction = remember { MutableInteractionSource() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .hoverAlpha(interaction, 0.8f)
            .rtClickable(
                onClick = {
                    scope.launch { if (clipboard.copyPlainText(label, value)) copyTick += 1 }
                },
                interactionSource = interaction,
                testTag = testTag,
                contentDescription = "Copy $label",
            ),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = annotated,
            style = RoundtableType.monoStatus11.copy(fontSize = 11.sp, lineHeight = 16.sp),
            color = colors.ink(45),
            modifier = Modifier.weight(1f, fill = false),
        )
        CopyGlyph(color = if (copied) colors.good else colors.ink(28))
        if (copied) {
            Text(
                text = "Copied",
                style = RoundtableType.sideHint10.copy(letterSpacing = 0.1.sp),
                color = colors.good,
            )
        }
    }
}

@Composable
private fun CopyAction(value: String, label: String, testTag: String) {
    val colors = roundtableColors
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    var copyTick by remember(value) { mutableIntStateOf(0) }
    var copied by remember(value) { mutableStateOf(false) }
    LaunchedEffect(value, copyTick) {
        if (copyTick > 0) {
            copied = true
            delay(COPIED_LABEL_MILLIS)
            copied = false
        }
    }
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = Modifier
            .hoverAlpha(interaction, 0.75f)
            .rtClickable(
                onClick = { scope.launch { if (clipboard.copyPlainText(label, value)) copyTick += 1 } },
                interactionSource = interaction,
                testTag = testTag,
                contentDescription = if (copied) "Copied $label" else "Copy $label",
            )
            .heightIn(min = 44.dp)
            .padding(start = 10.dp),
        contentAlignment = Alignment.CenterEnd,
    ) {
        Text(
            text = if (copied) "Copied" else "Copy",
            style = RoundtableType.bodySub13,
            color = if (copied) colors.good else colors.ink(65),
            modifier = if (copied) Modifier.testTag("${testTag}_copied") else Modifier,
        )
    }
}

@Composable
private fun ExplorerPill(label: String, url: String, wide: Boolean) {
    val colors = roundtableColors
    val uriHandler = LocalUriHandler.current
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    Row(
        modifier = Modifier
            .widthIn(max = 234.dp).fillMaxWidth()
            .heightIn(min = 52.dp)
            .clip(CircleShape)
            .border(1.dp, if (hovered) colors.ink else colors.ink(18), CircleShape)
            .rtClickable(
                onClick = { uriHandler.openUri(url) },
                interactionSource = interaction,
                testTag = "activity_explorer",
                contentDescription = label,
            )
            .padding(horizontal = if (wide) 22.dp else 20.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = if (wide) RoundtableType.pill15 else RoundtableType.pill14,
            color = colors.ink,
            modifier = Modifier.weight(1f).padding(vertical = 10.dp),
        )
        Text(
            text = "↗",
            style = RoundtableType.body17.copy(fontSize = 18.sp, lineHeight = 18.sp),
            color = colors.ink(45),
            modifier = Modifier.padding(start = 14.dp),
        )
    }
}
