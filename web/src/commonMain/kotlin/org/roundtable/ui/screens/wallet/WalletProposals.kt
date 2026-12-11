/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import org.roundtable.RoundtableTallyWorkState
import org.roundtable.RoundtableWalletPage
import org.roundtable.RoundtableProposalOperation
import org.roundtable.formatSats
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.PageSize
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import org.roundtable.ui.platform.platformDialogProperties
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.layout
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import org.roundtable.ui.theme.LocalRoundtableColors
import org.roundtable.ui.theme.RoundtableDarkColors
import org.roundtable.ui.theme.frostAccent
import org.roundtable.ui.theme.postQuantumAccent
import org.roundtable.ui.theme.postQuantumBar
import org.roundtable.ui.theme.postQuantumEdge
import org.roundtable.ui.theme.postQuantumTrack
import org.roundtable.ui.theme.postQuantumSurface
import org.roundtable.ui.theme.musigAccent
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.roundtable.*
import org.roundtable.ui.components.ActivitySpinner
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.components.FrostKicker
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.KickerTone
import org.roundtable.ui.components.RoundIconButton
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.StatusDot
import org.roundtable.ui.components.color
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hairlineColor
import org.roundtable.ui.components.interactionAlpha
import org.roundtable.ui.components.pressScale
import org.roundtable.ui.components.musigSurface
import org.roundtable.ui.components.frostSheenSurface
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.components.tint
import org.roundtable.ui.format.receiveAddressText
import org.roundtable.ui.format.abbreviateTxid
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.shell.topBarNeedsChip
import org.roundtable.ui.theme.RoundtableMotion
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.rtIn

/** Legacy preview adapters have no native collection; current V3 always supplies its aggregate. */
fun RoundtableSnapshot.Wallet.currentProposals(): List<RoundtableMotionSummary> =
    // A card is there only while someone can act on it.
    (if (proposalOverview != null) motions else motions.filter {
        it.status.phase !in setOf(RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED, RoundtableMotionPhase.CANNOT_COMPLETE, RoundtableMotionPhase.DECLINED_HERE)
    }).filter { !it.hasNoCard() && !hasObservedPayment(it.id) }
fun RoundtableSnapshot.Wallet.proposalCount(): Int =
    proposalOverview?.totalCurrent?.let { (it - motions.count { m -> m.hasNoCard() || hasObservedPayment(m.id) }).coerceAtLeast(0) } ?: currentProposals().size
/**
 * How many payments wait for this person. The engine's own count still includes an unsent payment
 * that cannot be approved; those this device can see are taken off it here.
 */
private fun RoundtableSnapshot.Wallet.attentionFacts(row: RoundtableMotionSummary): RoundtableMotionSummary =
    selectedMotion?.summary?.takeIf { it.id == row.id && it.incarnation == row.incarnation }
        ?: motions.firstOrNull { it.id == row.id && it.incarnation == row.incarnation } ?: row

fun RoundtableSnapshot.Wallet.proposalAttentionCount(): Int = proposalOverview?.let { overview ->
    val listed = overview.attention.mapTo(mutableSetOf()) { it.id }
    val known = (overview.attention + motions).distinctBy { it.id }
    val actionable = (known + listOfNotNull(selectedMotion?.summary)).distinctBy { it.id }.count {
        !hasObservedPayment(it.id) && attentionFacts(it).awaitsThisDevice()
    }
    val unavailable = known.count {
        (it.id in listed || it.needsReview || it.needsResume) && (hasObservedPayment(it.id) || !attentionFacts(it).awaitsThisDevice())
    }
    maxOf(overview.needsAttention - unavailable, actionable).coerceAtLeast(0)
} ?: currentProposals().count { attentionFacts(it).awaitsThisDevice() }

internal fun RoundtableSnapshot.Wallet.checkingProposalAttention(rows: List<RoundtableMotionSummary> = emptyList()): Boolean =
    proposalOverview?.backfillPending == true || (motions + proposalOverview?.attention.orEmpty() + rows).any { row ->
        val motion = attentionFacts(row)
        val tally = motion.status.tally
        !hasObservedPayment(row.id) && !motion.isPrivateDraft && !motion.unresolvedCommand &&
            tally != null && !tally.approved && !tally.completionKnown && !motion.status.hasPaymentChainOutcome() &&
            (tally.work == RoundtableTallyWorkState.VERIFYING || tally.projectionPending && !tally.approvalAvailable)
    }

fun RoundtableSnapshot.Wallet.proposalAttention(): List<RoundtableMotionSummary> =
    (proposalOverview?.attention ?: currentProposals()).map { attentionFacts(it) }.filter { it.awaitsThisDevice() && !hasObservedPayment(it.id) }.take(8)

/** Preserve exact identity as siblings arrive, or use the closest remaining position on removal. */
fun proposalAnchor(ids: List<String>, selectedId: String?, previousIndex: Int): Int =
    ids.indexOf(selectedId).takeIf { it >= 0 } ?: previousIndex.coerceIn(0, (ids.size - 1).coerceAtLeast(0))

fun LazyListScope.proposalBrowser(snapshot: RoundtableSnapshot.Wallet, ui: RoundtableWalletUiState, onAction: (RoundtableAction) -> Unit) {
    val expanded = ui.reviewId.takeIf { ui.walletId == snapshot.identity.walletId && ui.page == RoundtableWalletPage.REVIEW }
    item("proposal_browser_title") {
        Column(Modifier.fillMaxWidth().testTag("proposal_browser")) {
            BackLink(
                label = if (expanded == null) "‹ Wallet" else "‹ Proposals",
                onClick = { onAction(if (expanded == null) RoundtableAction.CloseProposalBrowser else RoundtableAction.CloseMotion) },
                testTag = "proposal_browser_back",
            )
            Text(if (ui.browseDismissedProposals) "Hidden proposals" else "Proposals · ${snapshot.proposalCount()}",
                style = RoundtableType.displayTitle(RoundtableType.title30), color = roundtableColors.ink)
            Text(if (ui.browseDismissedProposals) "Hidden on this device. Payment and Bitcoin updates continue."
                else if (snapshot.proposalAttentionCount() == 0 && snapshot.checkingProposalAttention(ui.proposalRows)) "Checking which payments need you…"
                else "${snapshot.proposalAttentionCount()} need your attention",
                style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
            Spacer(Modifier.height(12.dp))
            SecondaryPill(if (ui.browseDismissedProposals) "Current proposals" else "Hidden proposals",
                { onAction(if (ui.browseDismissedProposals) RoundtableAction.ShowCurrentProposals else RoundtableAction.ShowDismissedProposals) },
                testTag = "proposals_hidden_toggle")
            Spacer(Modifier.height(24.dp))
        }
    }
    if (ui.previousProposalCursor != null) item("proposal_page_previous") {
        if (!ui.loadingProposals) SecondaryPill("Load previous", { onAction(RoundtableAction.LoadPreviousProposals) }, testTag = "proposals_load_previous")
    }
    val rows = ui.proposalRows.filterNot { snapshot.hasObservedPayment(it.id) }
    if (expanded != null && rows.none { it.id == expanded }) item("proposal:$expanded") {
        ExpandedProposal(snapshot, ui, null, onAction)
    }
    items(rows, key = { "proposal:${it.id}" }) { motion ->
        // HTML 1491 / 3292: a row of the browse list dims under the pointer. The rail's card, the
        // same composable, declares no hover — see [proposalCardPointerAlpha].
        if (ui.browseDismissedProposals) Text(if (motion.dismissedNewActivity) "New payment activity since hidden" else "Hidden on this device",
            style = RoundtableType.bodySub13, color = roundtableColors.ink(55),
            modifier = Modifier.testTag("proposal_hidden_state_${motion.id.take(12)}"))
        if (motion.id == expanded) ExpandedProposal(snapshot, ui, motion, onAction)
        else ProposalCard(motion, onAction, Modifier.fillMaxWidth().padding(bottom = 12.dp), browseRow = true, walletType = snapshot.walletType)
    }
    item("proposal_page_state") {
        Column(Modifier.fillMaxWidth().padding(vertical = 20.dp)) {
            ui.proposalPageError?.let {
                Text(it, color = roundtableColors.dead, style = RoundtableType.bodySub13, modifier = Modifier.testTag("proposal_page_error"))
                SecondaryPill("Try again", { onAction(RoundtableAction.RefreshProposalPage) }, testTag = "proposal_page_retry")
            }
            when {
                ui.loadingProposals -> Text("Loading proposals…", style = RoundtableType.bodySub13, color = roundtableColors.ink(45), modifier = Modifier.testTag("proposals_loading"))
                ui.nextProposalCursor != null -> SecondaryPill("Load more", { onAction(RoundtableAction.LoadMoreProposals) }, testTag = "proposals_load_more")
                ui.proposalRows.isEmpty() && ui.proposalPageError == null -> Text(if (ui.browseDismissedProposals) "No hidden proposals" else "No current proposals",
                    style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
            }
        }
    }
}

/**
 * The proposal rail (design 951-1002 on the phone, 2749-2806 on the wide frame): a `.14em` kicker
 * and the accent "needs you" count over a snapping row of `--pend` cards, then the page dots. The
 * wide frame adds the design's two 32 px circular nudge buttons beside the count (2755-2758); the
 * phone is drag-only, as the design has it.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ProposalCarousel(snapshot: RoundtableSnapshot.Wallet, onAction: (RoundtableAction) -> Unit,
    ui: RoundtableWalletUiState = RoundtableWalletUiState()) {
    val cards = snapshot.currentProposals().take(8)
    val count = snapshot.proposalCount()
    val needs = snapshot.proposalAttentionCount()
    val expanded = ui.reviewId.takeIf { ui.walletId == snapshot.identity.walletId && ui.page == RoundtableWalletPage.REVIEW }
    if (expanded == null && count == 0 && needs == 0 && snapshot.proposalOverview?.backfillPending != true) return
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val scope = rememberCoroutineScope()
    var selectedId by rememberSaveable(snapshot.identity.walletId) { mutableStateOf<String?>(ui.proposalAnchorId) }
    var previousIndex by rememberSaveable(snapshot.identity.walletId) { mutableIntStateOf(ui.proposalAnchorIndex) }
    val pager = rememberPagerState(initialPage = previousIndex.coerceAtMost((cards.size - 1).coerceAtLeast(0))) { cards.size }
    val ids = cards.map { it.id }
    LaunchedEffect(ids, expanded) {
        if (ids.isNotEmpty()) {
            val index = proposalAnchor(ids, expanded ?: selectedId, previousIndex)
            pager.scrollToPage(index)
            selectedId = ids.getOrNull(index)
            previousIndex = index
        }
    }
    LaunchedEffect(pager.settledPage) {
        ids.getOrNull(pager.settledPage)?.let {
            selectedId = it
            previousIndex = pager.settledPage
            if (pager.settledPage != ui.proposalAnchorIndex || (ui.proposalAnchorId != null && ui.proposalAnchorId != it)) {
                onAction(RoundtableAction.SelectProposalPreview(snapshot.identity.walletId, it, pager.settledPage))
            }
        }
    }
    // Design 952 / 2750: the rail opens 22 px under the actions, 26 px on the wide frame.
    Column(Modifier.fillMaxWidth().padding(top = if (wide) 26.dp else 22.dp).testTag("wallet_proposals")) {
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            // Design 5233: a lone proposal is titled "PROPOSAL", not "PROPOSALS · 1".
            Kicker(if (count <= 1) "PROPOSAL" else "PROPOSALS · $count",
                size = if (wide) 11 else 10, tracking = 0.14.em)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                // Design 956 / 2754: mono 500 at `.1em`, accent — not the 400-weight side meta.
                if (needs > 0) {
                    val next = topBarNeedsChip(snapshot.proposalAttention(), expanded)
                    val attention = if (next == null) Modifier.testTag("proposal_attention_count") else Modifier.rtClickable(
                        onClick = { onAction(RoundtableAction.OpenMotion(next)) },
                        testTag = "proposal_attention_count",
                    )
                    Text(
                        "$needs ${if (needs == 1) "needs" else "need"} you",
                        style = (if (wide) RoundtableType.topQuorum11 else RoundtableType.sideHint10).copy(letterSpacing = 0.1.em),
                        // A Post-quantum table's decision cue takes its identity orange.
                        color = if (snapshot.walletType == RoundtableWalletType.POST_QUANTUM) roundtableColors.postQuantumAccent
                            else roundtableColors.accent,
                        modifier = attention,
                    )
                } else if (snapshot.checkingProposalAttention()) Text("Checking approvals…",
                    style = RoundtableType.sideHint10, color = roundtableColors.ink(65))
                if (expanded == null && wide && cards.size > 1) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    CarouselNudge("‹", { scope.launch { pager.animateScrollToPage((pager.currentPage - 1).coerceAtLeast(0)) } },
                        "proposal_previous", "Previous proposal")
                    CarouselNudge("›", { scope.launch { pager.animateScrollToPage((pager.currentPage + 1).coerceAtMost(cards.lastIndex)) } },
                        "proposal_next", "Next proposal")
                }
            }
        }
        // Design 960 / 2763: the rail sits 10 px under its header, cards spaced 10 px.
        Spacer(Modifier.height(10.dp))
        if (expanded != null) key(expanded) {
            ExpandedProposal(snapshot, ui, cards.firstOrNull { it.id == expanded }, onAction)
        } else if (cards.isNotEmpty()) BoxWithConstraints(Modifier.fillMaxWidth()) {
            val width = if (cards.size == 1) maxWidth else if (wide) minOf(324.dp, maxWidth * .84f) else maxWidth * .84f
            HorizontalPager(state = pager, pageSize = PageSize.Fixed(width), pageSpacing = 10.dp,
                // The pager can ask for a page it counted a frame ago. A card that has left since
                // is drawn as nothing; reading it by position stopped the page (30 November).
                key = { cards.getOrNull(it)?.id ?: "gone-$it" }, modifier = Modifier.fillMaxWidth().testTag("proposal_carousel")) { index ->
                // HTML 962 / 2765: the rail's card presses and does not hover — `browseRow = false`.
                cards.getOrNull(index)?.let {
                    ProposalCard(it, onAction, Modifier.fillMaxWidth(), browseRow = false, walletType = snapshot.walletType)
                }
            }
        }
        if (snapshot.proposalOverview?.backfillPending == true) Text("Preparing proposal history…", style = RoundtableType.footnote12,
            color = roundtableColors.ink(45), modifier = Modifier.padding(vertical = 12.dp).testTag("proposal_backfill"))
        // Design 995-1001 / 2798-2804: the page dots, the current one 16 px wide in accent.
        if (expanded == null && cards.size > 1) Row(
            Modifier.fillMaxWidth().padding(top = 12.dp)
                .semantics { contentDescription = "Preview ${pager.currentPage + 1} of ${cards.size}, $count current proposals" },
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            cards.indices.forEach { index ->
                val current = index == pager.currentPage
                Box(Modifier.height(5.dp).width(if (current) 16.dp else 6.dp)
                    .background(if (current) roundtableColors.accent else roundtableColors.ink(18), RoundedCornerShape(3.dp)))
            }
        }
        if (expanded == null) Text("Browse proposals", style = RoundtableType.pill13, color = roundtableColors.accent,
            modifier = Modifier.rtClickable({ onAction(RoundtableAction.BrowseProposals) }, testTag = "proposals_browse").padding(vertical = 14.dp))
    }
}

/**
 * HTML 2757 / 2758: a 32 dp ring with a 17 px chevron at ink 45%, both lighting under the pointer —
 * `color:var(--ink)` on the glyph and the ring from ink 18% to ink 40%. That pairing is
 * [RoundIconButton]'s hover shape, so the nudges are one now rather than a second hand-rolled ring.
 *
 * Neither line declares a `style-active`, so the glyph answers the hover alone. The 0.94 press
 * scale that comes with the component is the kit's and not the design's; these buttons are drawn
 * only on the wide frame, where the pointer that presses them has already lit them.
 */
@Composable
private fun CarouselNudge(glyph: String, onClick: () -> Unit, testTag: String, contentDescription: String) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    RoundIconButton(
        onClick = onClick,
        contentDescription = contentDescription,
        testTag = testTag,
        size = 32.dp,
        border = colors.ink(18),
        hoverBorder = colors.ink(40),
        interactionSource = interaction,
    ) {
        Text(glyph, style = RoundtableType.chevron.copy(fontSize = 17.sp, lineHeight = 17.sp),
            color = interaction.tint(colors.ink(45), colors.ink, respondToPress = false))
    }
}

/**
 * Design 5088-5089. `motionKicker` carries the payment's own phase vocabulary; a draft and a
 * paused send are card-only states, and a payment this device has already signed is not waiting
 * on a human, so the card spends no accent on it — the design's one rule for the accent.
 */
fun proposalCardKicker(motion: RoundtableMotionSummary): MotionKicker {
    if (motion.unresolvedCommand) return MotionKicker("CHECKING SAVED DECISION", KickerTone.MUTED)
    if (motion.localDelivery?.phase == org.roundtable.RoundtablePaymentDeliveryPhase.SHARING &&
        !motion.status.hasPaymentChainOutcome()) return MotionKicker("PROPOSAL", KickerTone.MUTED)
    if (motion.isPrivateDraft) return MotionKicker("UNSENT", KickerTone.MUTED)
    if (motion.needsResume) return MotionKicker("SENDING PAUSED", KickerTone.DEAD)
    val kicker = motionKicker(motion)
    val awaitingOthers = motion.status.signedByThisDevice && !motion.status.thresholdMet() && motion.status.tally?.needsAttention() != true
    return if (awaitingOthers && kicker.tone == KickerTone.ACCENT) kicker.copy(tone = KickerTone.MUTED) else kicker
}

/** Design 5102: the card's closing word. Every one of them opens the same review. */
fun proposalCardAction(motion: RoundtableMotionSummary): String = when {
    motion.unresolvedCommand -> "View recovery"
    motion.status.phase in setOf(RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED,
        RoundtableMotionPhase.DECLINED_HERE) -> "View"
    motion.status.tally?.completionKnown == true -> "View"
    motion.status.tally?.let { !it.approved && it.work == org.roundtable.RoundtableTallyWorkState.UNBOUND } == true ->
        if (motion.canApproveAndSign) "Review" else "Continue"
    motion.status.tally?.needsAttention() == true -> "Review options"
    motion.isPrivateDraft -> "Finish"
    // A payment that waits for this person says so on its button, whether or not this device
    // already holds the review it will open.
    motion.needsReview && motion.awaitsThisDevice() -> "Review"
    motion.needsResume -> "Resume"
    else -> "View"
}

/**
 * The dimming while a pointer rests on a proposal card, and the one place the two design elements
 * this composable serves are told apart.
 *
 * The rail's card declares `style-active:transform:scale(.99)` and no hover (HTML 962 / 2765). The
 * browser's row declares `style-hover:opacity:.75` and no press (HTML 1491 / 3292) — and is a
 * hairline row there rather than a `--pend` card, which is the standing deviation this keeps in
 * sight instead of hiding. So the rail gets no dimming at all, and giving it one to match its
 * sibling would be exactly the uniformity the design withholds.
 *
 * The value goes to both ends of [interactionAlpha] rather than to `hoverAlpha`, whose press branch
 * is 1f: CSS keeps `:hover` applied through `:active`, so a mouse going down on a browse row must
 * not undim it, and one value for both pointers is what `DESIGN_DEVIATIONS.md` X7 asks for under a
 * finger.
 */
fun proposalCardPointerAlpha(browseRow: Boolean): Float? = if (browseRow) 0.75f else null

/**
 * The other half of the same split, withheld in the other direction. `transform:scale(.99)` is the
 * rail card's `style-active` (HTML 962 / 2765) and the browse row declares no press at all (HTML
 * 1491 / 3292) — so the row gets no scale layer, exactly as the card gets no alpha layer.
 *
 * Gating only the alpha would enforce the design's asymmetry in one direction and quietly undo it in
 * the other, and it is the half a touch user sees: a browse row's hover is inert under a finger, so
 * an ungated scale would make a tap on a hairline row animate like the card it is not.
 */
fun proposalCardPressScale(browseRow: Boolean): Float? = if (browseRow) null else 0.99f

/**
 * The `--pend` payment card (design 962-986 on the phone, 2765-2789 on the wide frame): radius 18 /
 * padding 18 (20 / 22 wide), no border, the signature count top right, a mono amount, the chunked
 * "to" line, one bar per required signature, and the status note against the accent action.
 *
 * [browseRow] says which of the design's two elements this instance is — see
 * [proposalCardPointerAlpha], which holds the whole difference.
 */
@Composable
fun ProposalCard(motion: RoundtableMotionSummary, onAction: (RoundtableAction) -> Unit, modifier: Modifier = Modifier,
    browseRow: Boolean = false, walletType: RoundtableWalletType = RoundtableWalletType.SCRIPT_MULTISIG) {
    val interaction = remember { MutableInteractionSource() }
    val scale = proposalCardPressScale(browseRow)
    val alpha = proposalCardPointerAlpha(browseRow)
    val feedback = modifier
        .then(if (scale != null) Modifier.pressScale(interaction, scale) else Modifier)
        .then(if (alpha != null) Modifier.interactionAlpha(interaction, pressedAlpha = alpha, hoveredAlpha = alpha) else Modifier)
    val loading = motion.unresolvedCommand || motion.checkingDraft() || motionStatusLabel(motion) == LOADING_PROPOSAL
    val signing = if (!loading) proposalSigningStatus(motion) else null
    val inset = if (LocalRoundtableLayout.current == RoundtableLayout.WIDE) 22.dp else 18.dp
    ProposalSurface(walletType, feedback, expanded = false, loading = loading) {
        if (signing?.warning != null) SigningWarningBanner(signing, inset)
        ProposalHeader(motion, onAction, walletType, expanded = false, loading = loading,
            interaction = interaction, signingStatus = signing)
    }
}

@Composable
private fun ProposalSurface(type: RoundtableWalletType, modifier: Modifier, expanded: Boolean, loading: Boolean, content: @Composable () -> Unit) {
    val radius = if (LocalRoundtableLayout.current == RoundtableLayout.WIDE) 20.dp else 18.dp
    // One continuous surface owns the header, facts and controls. Hold the sheen still while reading.
    val surface = if (loading) Modifier.clip(RoundedCornerShape(radius)).background(roundtableColors.proposalLoadingSurface) else when (type) {
        RoundtableWalletType.MUSIG2 -> Modifier.musigSurface(radius, animated = !expanded)
        RoundtableWalletType.FROST -> Modifier.frostSheenSurface(radius, animated = !expanded)
        RoundtableWalletType.SCRIPT_MULTISIG ->
            Modifier.clip(RoundedCornerShape(radius)).background(roundtableColors.pend)
        // Ember accent: a warm pending surface with a hairline edge in place of the lavender.
        RoundtableWalletType.POST_QUANTUM -> Modifier.clip(RoundedCornerShape(radius))
            .background(roundtableColors.postQuantumSurface)
            .border(1.dp, roundtableColors.postQuantumEdge, RoundedCornerShape(radius))
    }
    Column(modifier.then(surface)) { content() }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProposalHeader(motion: RoundtableMotionSummary, onAction: (RoundtableAction) -> Unit,
    walletType: RoundtableWalletType, expanded: Boolean, loading: Boolean,
    interaction: MutableInteractionSource = remember { MutableInteractionSource() },
    signingStatus: SigningProposalStatus? = null,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val status = motion.status
    val kicker = if (loading) MotionKicker("PROPOSAL", KickerTone.MUTED) else proposalCardKicker(motion)
    val headingStyle = if (expanded) RoundtableType.displayTitle(RoundtableType.rowName16) else RoundtableType.kicker10
    val signingWarningShown = signingStatus?.warning != null
    val headingText = signingStatus?.label ?: if (expanded) kicker.text.lowercase().replaceFirstChar(Char::uppercaseChar) else kicker.text
    val collected = status.displayedSignatureCount()
    val required = status.displayedThreshold()
    val unapprovedDraft = status.tally?.let { !it.completionKnown && !it.approved && it.work == org.roundtable.RoundtableTallyWorkState.UNBOUND } == true
    val leadingGroup = status.tally?.takeIf {
        expanded && !loading && walletType == RoundtableWalletType.FROST && !it.completionKnown
    }?.displayedGroup()
    val signatureMetric = if (leadingGroup != null) {
        val verified = (leadingGroup.verified and leadingGroup.members).countOneBits()
        "Leading group · $verified of $required verified"
    } else status.cardSignatureLabel().takeUnless { loading && collected == 0 }
    val signatureTag = Modifier.testTag("proposal_signatures_${motion.id.take(12)}")
    val action = if (expanded) RoundtableAction.CloseMotion else RoundtableAction.OpenMotion(motion.id)
    val actionTag = if (expanded) "wallet_page_back" else "open_motion_${motion.id.take(12)}"
    val actionLabel = if (expanded) "Collapse" else if (signingWarningShown) "Review" else proposalCardAction(motion)
    val largeText = LocalDensity.current.fontScale >= 1.5f
    val musig = walletType == RoundtableWalletType.MUSIG2
    val onPurple = musig && !loading
    val foreground = if (onPurple) Color.White else colors.ink
    val secondary = if (onPurple) Color.White.copy(alpha = .92f) else colors.ink(if (status.tally != null) 75 else 55)
    val faint = if (onPurple) Color.White.copy(alpha = .88f) else colors.ink(if (status.tally != null) 75 else 45)
    val accent = if (loading) colors.ink else when (walletType) {
        RoundtableWalletType.MUSIG2 -> Color.White
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.SCRIPT_MULTISIG -> colors.accent
        RoundtableWalletType.POST_QUANTUM -> colors.postQuantumAccent
    }
    Column(
        Modifier.fillMaxWidth()
            .semantics {
                if (unapprovedDraft) stateDescription = "Not sent"
                else if (signatureMetric != null) stateDescription = if (leadingGroup != null) signatureMetric else "$collected of $required signatures"
            }
            .testTag("motion_${motion.id.take(12)}")
            .rtClickable({ onAction(action) }, interactionSource = interaction)
            .padding(
                start = if (wide) 22.dp else 18.dp,
                end = if (wide) 22.dp else 18.dp,
                top = if (signingWarningShown) 14.dp else if (wide) 22.dp else 18.dp,
                bottom = if (wide) 22.dp else 18.dp,
            ),
    ) {
        if (signingWarningShown) {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (walletType == RoundtableWalletType.FROST) {
                    FrostKicker("TAPROOT · FROST", Modifier.padding(end = 12.dp).testTag("proposal_frost_type"), color = accent)
                } else {
                    Text("TAPROOT · MUSIG2", style = RoundtableType.kicker10, color = faint,
                        modifier = Modifier.padding(end = 12.dp).testTag("proposal_musig2_type"))
                }
                if (signatureMetric != null) Text(signatureMetric, style = RoundtableType.monoQuorum12, color = faint, modifier = signatureTag)
            }
        } else Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Column(Modifier.weight(1f)) {
                if (walletType == RoundtableWalletType.FROST) {
                    FrostKicker("TAPROOT · FROST", Modifier.padding(bottom = 12.dp).testTag("proposal_frost_type"), color = accent)
                }
                if (largeText) {
                    Text(headingText, style = headingStyle, color = foreground)
                    if (musig) Text("TAPROOT · MUSIG2", style = RoundtableType.kicker10, color = faint)
                    if (signatureMetric != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(signatureMetric, style = RoundtableType.monoQuorum12, color = faint, modifier = signatureTag)
                    }
                } else if (musig) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(if (expanded) headingText else headingText.uppercase(),
                            style = if (expanded) headingStyle else RoundtableType.kicker10.copy(letterSpacing = .14.em),
                            color = if (kicker.tone == KickerTone.DEAD) Color(0xFFFFD9D4) else foreground)
                        Spacer(Modifier.height(6.dp))
                        Text("TAPROOT · MUSIG2", style = RoundtableType.kicker10.copy(fontSize = 9.sp, letterSpacing = .12.em),
                            color = faint, modifier = Modifier.testTag("proposal_musig2_type"))
                    }
                    if (signatureMetric != null) Text(signatureMetric, style = RoundtableType.monoQuorum12, color = faint, softWrap = false,
                        modifier = signatureTag.padding(start = 10.dp))
                } else FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                    verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    // A narrow multi-card rail can be smaller than the phone width.
                    // Preserve the complete verified count by wrapping the header when
                    // the status plus its minimum gap cannot share the same line.
                    val labelSpacing = Modifier.padding(end = 10.dp)
                    val frostAccentHeading = !loading && walletType == RoundtableWalletType.FROST && kicker.tone == KickerTone.ACCENT
                    if (expanded) {
                        val headingColor = when {
                            frostAccentHeading -> colors.frostAccent
                            status.tally == null && (kicker.tone == KickerTone.GOOD || kicker.tone == KickerTone.DEAD) -> kicker.tone.color()
                            else -> foreground
                        }
                        Text(headingText, style = headingStyle, color = headingColor, modifier = labelSpacing)
                    } else if (frostAccentHeading)
                        Text(headingText.uppercase(), style = RoundtableType.kicker10, color = colors.frostAccent,
                            modifier = labelSpacing)
                    else if (status.tally != null)
                        Text(headingText.uppercase(), style = RoundtableType.kicker10, color = foreground, modifier = labelSpacing)
                    else Kicker(kicker.text, modifier = labelSpacing, tone = kicker.tone, size = 10, tracking = 0.14.em)
                    // The nonce fields are not a count; only verified signatures are counted.
                    if (signatureMetric != null) Text(signatureMetric, style = RoundtableType.monoQuorum12, color = faint, modifier = signatureTag)
                }
            }
            if (loading) ActivitySpinner(colors.ink(75), Modifier.testTag("proposal_loading_spinner"))
        }
        Spacer(Modifier.height(if (wide) 14.dp else 12.dp))
        // Design 962-971 sets `white-space:nowrap` on a slot that only ever holds `p.amt`, a
        // number. Ours also holds the unverified-payment sentence, which at 19 characters of
        // mono 24 is wider than the card's 254 dp of content: the amount keeps the design's
        // single nowrapped line, the sentence wraps rather than reading "Details unavailab…".
        val amountKnown = motion.paymentDetailsAvailable
        Text(if (amountKnown) motion.destinationSats?.let { "${formatSats(it)} sats" } ?: "Self-transfer" else if (loading) "Loading payment details…" else "Details unavailable",
            style = if (wide) RoundtableType.cardAmount28 else RoundtableType.cardAmount, color = foreground,
            softWrap = largeText || !amountKnown, maxLines = if (largeText) Int.MAX_VALUE else if (amountKnown) 1 else 2, overflow = TextOverflow.Ellipsis)
        if (!expanded && amountKnown) {
            val address = motion.recipientAddress
            val preview = if (wide || address.length <= 24) receiveAddressText(address)
                else "${address.take(12)}…${address.takeLast(12)}"
            Spacer(Modifier.height(6.dp))
            Text("to $preview",
                style = if (wide) RoundtableType.monoEvent13.copy(fontWeight = FontWeight.W400, lineHeight = 17.sp)
                    else RoundtableType.monoEvent12.copy(fontWeight = FontWeight.W400),
                color = faint, maxLines = 1, overflow = TextOverflow.MiddleEllipsis)
        }
        Spacer(Modifier.height(if (wide) 16.dp else 14.dp))
        val postQuantumBars = walletType == RoundtableWalletType.POST_QUANTUM && !loading
        if (!unapprovedDraft && signatureMetric != null) SignatureBars(collected,
            required, if (postQuantumBars) colors.postQuantumBar else accent,
            track = if (onPurple) Color.White.copy(alpha = .3f) else if (postQuantumBars) colors.postQuantumTrack else colors.ink(14))
        Spacer(Modifier.height(if (wide) 13.dp else 12.dp))
        val support = when {
            signingWarningShown -> null
            signingStatus != null -> signingStatus.message.takeIf { expanded }
            loading && !motion.unresolvedCommand && !motion.checkingDraft() -> LOADING_PROPOSAL
            else -> motionStatusLabel(motion, LocalTableMembers.current, open = expanded).takeIf { label ->
                !expanded || (!motion.unresolvedCommand &&
                    label !in listOf(WAITING_FOR_YOU, "Review payment", "Review required", "Review and approve payment"))
            }
        }
        val supportSemantics = if (signingStatus != null) Modifier.testTag("signing_status_support")
            .semantics { liveRegion = LiveRegionMode.Polite } else Modifier
        if (largeText) {
            if (support != null) Text(support, style = RoundtableType.bodySub13, color = secondary, modifier = supportSemantics)
            Text(actionLabel, style = RoundtableType.pill13, color = accent,
                modifier = Modifier.fillMaxWidth().rtClickable({ onAction(action) },
                    testTag = actionTag).padding(vertical = 12.dp))
        } else Row(Modifier.fillMaxWidth()) {
            if (support != null) Text(support,
                style = if (wide) RoundtableType.bodySub13.copy(lineHeight = 18.sp) else RoundtableType.footnote12.copy(lineHeight = 17.sp),
                color = secondary, modifier = supportSemantics.weight(1f).alignByBaseline())
            else Spacer(Modifier.weight(1f))
            Spacer(Modifier.width(12.dp))
            Text(actionLabel,
                style = (if (wide) RoundtableType.pill13 else RoundtableType.pill12).copy(lineHeight = if (wide) 18.sp else 17.sp),
                color = accent,
                modifier = Modifier.alignByBaseline()
                    .rtClickable({ onAction(action) }, testTag = actionTag))
        }
    }
}

// When the user is at the end of the wallet list, a shorter proposal reduces the scroll
// range and pulls every control away from the pointer. Retain only layout space during
// review. Each render still uses the current payment facts and action permissions.
@Composable
private fun reviewHeightWhileDeciding(id: String): Modifier = remember(id, LocalDensity.current) {
    var width = -1
    var height = 0
    Modifier.layout { measurable, constraints ->
        val content = measurable.measure(constraints)
        height = if (width == content.width) maxOf(height, content.height) else content.height
        width = content.width
        layout(content.width, height.coerceAtMost(constraints.maxHeight)) { content.placeRelative(0, 0) }
    }
}

/**
 * The question asked when a person leaves a payment they prepared and have not sent.
 *
 * It is placed once, beside the wallet screen, and not inside the proposal it asks about. The
 * proposal is drawn in one place on a wide window and another on a narrow one, so a dialog
 * inside it was taken down and put up again when the window crossed between the two, and taking
 * a dialog down in the middle of a resize stops the page ("RootNodeOwner is already disposed").
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun LeaveUnsentPaymentDialog(snapshot: RoundtableSnapshot.Wallet, ui: RoundtableWalletUiState, onAction: (RoundtableAction) -> Unit) {
    val id = ui.reviewId ?: return
    val request = ui.leaveRequest?.takeIf { it.motionId == id } ?: return
    if (snapshot.hasObservedPayment(id)) return
    val detail = snapshot.selectedMotion?.takeIf { it.summary.id == id }
    val keep = { onAction(RoundtableAction.ResolveLeavePayment(request.requestId, false)) }
    AlertDialog(
        onDismissRequest = keep,
        properties = platformDialogProperties(),
        containerColor = roundtableColors.bg,
        title = { Text("Leave this unsent payment?", color = roundtableColors.ink) },
        text = { Text("Keep the draft to finish it later. Removing it returns the recipient and amount to Send with the default fee rate.",
            color = roundtableColors.ink) },
        // All three choices are one row of this dialog's making. Given to the dialog as two
        // groups, a phone-width dialog stacked the groups, wrapped the first inside its share
        // of the height, and cut the last choice off at the dialog's edge.
        confirmButton = {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = keep) { Text("Keep reviewing") }
                TextButton(onClick = { onAction(RoundtableAction.ResolveLeavePayment(request.requestId, false, leaveWithDraft = true)) }) {
                    Text("Keep draft and leave")
                }
                TextButton(enabled = detail?.canDiscard == true && detail.incarnation == request.incarnation,
                    onClick = { onAction(RoundtableAction.ResolveLeavePayment(request.requestId, true)) }) {
                    Text("Remove and leave")
                }
            }
        },
    )
}

/** The collapsed header stays in the wallet. Only the authenticated, matching review can enable a decision. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ExpandedProposal(snapshot: RoundtableSnapshot.Wallet, ui: RoundtableWalletUiState,
    row: RoundtableMotionSummary?, onAction: (RoundtableAction) -> Unit,
) {
    val id = ui.reviewId ?: return
    if (snapshot.hasObservedPayment(id)) return
    val detail = snapshot.selectedMotion?.takeIf { it.summary.id == id }
    val summary = detail?.summary ?: row?.takeIf { it.id == id } ?: ui.reviewPreview?.takeIf { it.id == id }
    val operation = ui.proposalOperations[id] ?: RoundtableProposalOperation(completionUncertain = summary?.unresolvedCommand == true)
    val type = snapshot.walletType
    val colors = roundtableColors
    val loading = !operation.completionUncertain && (ui.reviewLoading || ui.commandRecoveryPending ||
        summary?.let(::motionStatusLabel) == LOADING_PROPOSAL)
    val settling = snapshot.awaitingReviewActivity(ui)
    val neutralSurface = settling || loading || summary?.checkingDraft() == true || operation.completionUncertain || ui.commandRecoveryUnavailable
    val detailColors = remember(colors, type, neutralSurface) {
        if (neutralSurface) colors.copy(accent = colors.ink) else when (type) {
            RoundtableWalletType.MUSIG2 -> RoundtableDarkColors.copy(
                bg = colors.musigAccent, ink = Color.White, accent = Color.White,
                surf2 = lerp(colors.musigAccent, Color.Black, .16f),
                good = lerp(RoundtableDarkColors.good, Color.White, .7f), dead = Color(0xFFFFD9D4),
                minimumTextOpacity = 88,
            )
            RoundtableWalletType.FROST -> colors.copy(accent = colors.frostAccent, minimumTextOpacity = 72)
            RoundtableWalletType.SCRIPT_MULTISIG -> colors
            RoundtableWalletType.POST_QUANTUM -> colors.copy(accent = colors.postQuantumAccent, minimumTextOpacity = 72)
        }
    }
    val inset = if (LocalRoundtableLayout.current == RoundtableLayout.WIDE) 22.dp else 18.dp
    val decisionMessage = operation.unsavedDecisionMessage(id)
    val signingStatus = if (neutralSurface) null else summary?.let {
        proposalSigningStatus(it, it.localDelivery ?: detail?.delivery)
    }
    val deciding = type != RoundtableWalletType.SCRIPT_MULTISIG && !settling &&
        summary?.status?.hasPaymentChainOutcome() != true && summary?.status?.tally?.approved != true &&
        !approvalSavedForReview(id, operation)
    val reviewHeight = if (deciding) reviewHeightWhileDeciding(id) else Modifier
    ProposalSurface(type, Modifier.fillMaxWidth().testTag("expanded_proposal").then(reviewHeight), expanded = true, loading = neutralSurface) {
        if (signingStatus?.warning != null) {
            val replacement = detail?.replacementAction(snapshot)
            SigningWarningBanner(signingStatus, inset,
                repairOutcome = detail?.summary?.status?.tally?.repair?.let(::tallyRepairLabel),
                reviewReplacement = replacement?.let { action -> { onAction(action) } },
                actionEnabled = !operation.pending)
        }
        if (!settling && !operation.pending && !operation.completionUncertain && !ui.commandRecoveryUnavailable) {
            decisionMessage?.let { message ->
                org.roundtable.ui.components.AlarmBox(modifier = Modifier.padding(start = inset, end = inset, top = inset),
                    block = true, testTag = "proposal_operation_error") {
                    Text(message, style = RoundtableType.bodySub13, color = colors.ink)
                }
            }
        }
        if (summary != null) ProposalHeader(if (operation.completionUncertain) summary.copy(unresolvedCommand = true) else summary, onAction, type, expanded = true, loading = neutralSurface, signingStatus = signingStatus)
        else Text("Collapse proposal", style = RoundtableType.pill13, color = detailColors.accent,
            modifier = Modifier.rtClickable({ onAction(RoundtableAction.CloseMotion) }, testTag = "wallet_page_back").padding(inset))
        CompositionLocalProvider(LocalRoundtableColors provides detailColors, LocalContentColor provides detailColors.ink) {
            Column(Modifier.fillMaxWidth().padding(start = inset, end = inset, bottom = inset)) {
                Spacer(Modifier.fillMaxWidth().height(1.dp).background(detailColors.ink(20)))
                if (operation.completionUncertain && !ui.commandRecoveryUnavailable) {
                    val decision = if (operation.declining) "decline" else "approval"
                    if (operation.recoveryDelayed) {
                        org.roundtable.ui.components.AlarmBox(block = true, testTag = "proposal_recovery_delayed") {
                            Text("Payment decision unverified", style = RoundtableType.rowName15, color = detailColors.alarm)
                            Text("This wallet cannot yet verify your $decision. Signing is paused while RoundTable checks the saved payment history automatically.",
                                style = RoundtableType.bodySub13, color = detailColors.ink)
                        }
                    } else Text("Checking your saved $decision…", style = RoundtableType.bodySub13, color = detailColors.ink,
                        modifier = Modifier.padding(vertical = 14.dp).testTag("proposal_operation_uncertain"))
                }
                if (settling) {
                    Text(if (id in snapshot.sentAwaitingActivity) "Payment sent · updating Activity…" else "Finishing payment · updating Activity…", style = RoundtableType.bodySub13,
                        color = detailColors.ink, modifier = Modifier.padding(vertical = 12.dp).testTag("proposal_awaiting_activity"))
                    summary?.let { ProposalPaymentFacts(it, showAmount = false) }
                } else if (ui.commandRecoveryUnavailable) {
                    org.roundtable.ui.components.AlarmBox(block = true, testTag = "proposal_recovery_unavailable") {
                        Text("Saved payment history unavailable", style = RoundtableType.rowName15, color = detailColors.alarm)
                        Text("Signing is paused. RoundTable will check this device’s records automatically.", style = RoundtableType.bodySub13, color = detailColors.ink)
                    }
                } else if (loading || detail == null) {
                    summary?.let { ProposalPaymentFacts(it, showAmount = false) }
                    val message = operation.error?.takeUnless { decisionMessage != null } ?: when {
                        loading -> null
                        detail == null -> "Payment details unavailable"
                        else -> "Checking payment…"
                    }
                    if (message != null) Text(message, style = RoundtableType.bodySub13, color = detailColors.textInk(75),
                        modifier = Modifier.padding(top = 12.dp))
                } else PaymentDetailCard(snapshot, detail, onAction,
                    operation = operation, related = ui.lastReplacementReview, signingStatus = signingStatus)
            }
        }
    }
}

/** One 3 px bar per required signature; the card supplies its foreground and track colours. */
@Composable
private fun SignatureBars(collected: Int, required: Int, accent: Color, track: Color) {
    if (required <= 0) return
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        repeat(required) { index ->
            Box(Modifier.weight(1f).height(3.dp)
                .background(if (index < collected) accent else track, RoundedCornerShape(3.dp)))
        }
    }
}

/** Design 5412: the header's one-line breakdown of what ended. */
private fun closureSummary(notices: RoundtableProposalNotices): String {
    val declined = notices.details.count { it.reason == RoundtableProposalClosureReason.DECLINED }
    val earlier = notices.unread - notices.details.size
    val parts = buildList {
        if (declined > 0) add("$declined declined")
        if (earlier > 0) add("$earlier earlier")
    }
    if (parts.isNotEmpty()) return parts.joinToString(" · ")
    return if (notices.unread == 1L) "1 payment ended" else "${notices.unread} payments ended"
}

/**
 * The ENDED section (design 1004-1051 on the phone, 2808-2853 on the wide frame): a ruled header
 * carrying a dot, the kicker, the breakdown and a caret, then a row per closure and the Dismiss
 * line. The design starts the section closed; it starts open here so Dismiss stays one tap away
 * (`proposal_closure_dismiss` is scrolled straight to by the Android control suite).
 */
@Composable
fun ProposalClosureNotice(snapshot: RoundtableSnapshot.Wallet, onAction: (RoundtableAction) -> Unit) {
    val notices = snapshot.proposalOverview?.notices ?: return
    if (notices.unread == 0L) return
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    var open by rememberSaveable(notices.highWater) { mutableStateOf(true) }
    Column(
        Modifier.fillMaxWidth().padding(top = if (wide) 30.dp else 26.dp).testTag("proposal_closure_notice"),
    ) {
        HairlineRow(
            modifier = Modifier.rtClickable({ open = !open }, testTag = "proposal_closure_toggle"),
            verticalPadding = 0,
            minHeight = if (wide) 46 else 44,
        ) {
            StatusDot(color = colors.ink(32), size = 6)
            Spacer(Modifier.width(12.dp))
            Kicker("ENDED", size = if (wide) 11 else 10, tracking = 0.14.em)
            Spacer(Modifier.width(12.dp))
            Text(closureSummary(notices),
                style = if (wide) RoundtableType.bodySub13.copy(lineHeight = 17.sp) else RoundtableType.footnote12.copy(lineHeight = 16.sp),
                color = colors.ink(45), maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            Spacer(Modifier.width(12.dp))
            Text(if (open) "▲" else "▼", style = RoundtableType.footnote11.copy(fontSize = 9.sp, lineHeight = 9.sp),
                color = colors.ink(32))
        }
        if (open) Column(Modifier.fillMaxWidth().rtIn(steps = null, durationMillis = RoundtableMotion.IN_FAST_MS)) {
            notices.details.forEach { notice -> ClosureRow(notice, snapshot, wide) }
            // HTML 1046 / 2849: the whole Dismiss row fades to `opacity:.7` under the pointer. The
            // ENDED header above it (HTML 1006 / 2809) takes the cursor and no hover, and keeps
            // none. Both ends of [interactionAlpha] carry the value for the reason [ProposalCard]
            // gives: `:hover` outlives `:active` in the design's own frame.
            val dismissInteraction = remember { MutableInteractionSource() }
            HairlineRow(
                modifier = Modifier
                    .interactionAlpha(dismissInteraction, pressedAlpha = 0.7f, hoveredAlpha = 0.7f)
                    .rtClickable({ onAction(RoundtableAction.AcknowledgeProposalClosures(notices.highWater)) },
                        interactionSource = dismissInteraction, testTag = "proposal_closure_dismiss"),
                verticalPadding = 0,
                minHeight = 44,
            ) {
                Text("Dismiss", style = RoundtableType.pill12, color = colors.ink(45))
                Spacer(Modifier.width(10.dp))
                Text("clears these notes on this device only",
                    style = RoundtableType.footnote11.copy(lineHeight = 11.sp), color = colors.ink(32))
            }
        }
    }
}

/** Design 1019-1041: the closure's own row — recipient over the amount, the tag, then why. */
@Composable
private fun ClosureRow(notice: RoundtableProposalClosureNotice, snapshot: RoundtableSnapshot.Wallet, wide: Boolean) {
    val colors = roundtableColors
    val names = notice.decliningSeats.map { slot -> snapshot.memberSeats.firstOrNull { it.seatNumber == slot }?.label ?: "Seat $slot" }
    val why = when {
        names.isEmpty() -> "It was closed by declines."
        else -> "${names.joinToString(" and ")} declined."
    }
    Column(Modifier.fillMaxWidth().hairline(hairlineColor()).padding(vertical = if (wide) 15.dp else 14.dp)) {
        Row(Modifier.fillMaxWidth()) {
            Text(notice.recipient?.let { abbreviateTxid(it) } ?: "Payment",
                style = if (wide) RoundtableType.rowName16 else RoundtableType.rowName15,
                color = colors.ink, maxLines = 1, overflow = TextOverflow.MiddleEllipsis,
                modifier = Modifier.weight(1f).alignByBaseline())
            Spacer(Modifier.width(14.dp))
            Text(notice.amountSats?.let { "${formatSats(it)} sats" } ?: "—",
                style = (if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13)
                    .copy(fontWeight = FontWeight.W600, lineHeight = if (wide) 17.sp else 16.sp),
                color = colors.ink, softWrap = false, modifier = Modifier.alignByBaseline())
        }
        Spacer(Modifier.height(7.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Kicker("DECLINED", tone = KickerTone.DEAD,
                size = if (wide) 11 else 10, tracking = 0.14.em)
            Spacer(Modifier.width(10.dp))
            Text(abbreviateTxid(notice.motionId), style = RoundtableType.sideMeta10, color = colors.ink(32),
                maxLines = 1, overflow = TextOverflow.MiddleEllipsis)
        }
        Spacer(Modifier.height(8.dp))
        Text(why, style = if (wide) RoundtableType.bodySub13 else RoundtableType.footnote12, color = colors.ink(55))
    }
}
