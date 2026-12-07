/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.shell

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableMotionDirection
import org.roundtable.RoundtableMotionPhase
import org.roundtable.RoundtableMotionSummary
import org.roundtable.RoundtableSnapshot
import org.roundtable.WalletTab
import org.roundtable.ui.screens.LocalRoundtableWorkspace
import org.roundtable.ui.screens.LocalWorkspaceAction
import org.roundtable.ui.screens.tableAttention
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hoverTint
import org.roundtable.ui.components.isHovered
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.screens.wallet.awaitsThisDevice
import org.roundtable.ui.screens.wallet.proposalAttention
import org.roundtable.ui.screens.wallet.proposalAttentionCount
import org.roundtable.ui.screens.wallet.walletRoleLabel
import org.roundtable.ui.screens.wallet.walletTableTitle
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** The design's top bar height (`height:48px` in the HTML; the README's 56 lost). */
val TopBarHeight: Dp = 48.dp

/**
 * The needs-chip label for THIS table. The design's chips (HTML 1862) name a table and carry the
 * count in a badge beside the name; with one table per install the top bar's own title already
 * names it, so the label says what the chip is for and the badge says how many.
 *
 * The design has no chip for the table you are looking at — `needsChips` is
 * `.filter((t) => t.id !== s.activeId)` (HTML 4415), i.e. OTHER tables only. This chip is the app's
 * own, wearing the design's chip styling; only the sibling chip above it is the design's element.
 */
const val TOP_BAR_NEEDS_CHIP_LABEL: String = "Needs you"

/**
 * The motion the needs-chip opens, or null when the chip is hidden: the first proposal that
 * [awaitsThisDevice] — the wallet body's own "needs me" predicate.
 *
 * That predicate is `needsReview || needsResume`, which the contract describes as "Passive native
 * eligibility; unlike canApproveAndSign these require no cached review" (RoundtableContract:234).
 * `needsReview` only *defaults* to `canApproveAndSign`, so this is native's eligibility verdict and
 * not a guarantee that this device still holds a signable review handle.
 *
 * The payment already being reviewed is excluded; other payments can still need attention.
 */
fun topBarNeedsChip(motions: List<RoundtableMotionSummary>, openReviewId: String? = null): String? {
    return motions.firstOrNull { it.awaitsThisDevice() && it.id != openReviewId }?.id
}

/**
 * The number in this table's needs-chip badge, never below the number of proposals the chip's own
 * visibility was decided from.
 *
 * The chip appears on `proposalOverview.attention` being non-empty and numbers itself from
 * `proposalOverview.needsAttention` — two fields of one native aggregate, with nothing in the type
 * system tying them together. Native does keep them consistent: every row of the `NeedsAttention`
 * page is also counted by `proposal_counts` (a row with `quorum_complete=0 AND own_complete=0` is a
 * `needs_review`, and any other row on that page must have `dispatch_paused=1`, making it a
 * `needs_resume`). But the count moved out of the chip's label and into its badge, so a disagreement
 * would now paint a bare "Needs you" with no number at all. `attention` is capped at 8 and the
 * aggregate is not, so the aggregate normally wins and the floor never applies.
 */
fun topBarNeedsChipCount(snapshot: RoundtableSnapshot.Wallet, openReviewId: String? = null): Int {
    val attention = snapshot.proposalAttention()
    val openCount = if (attention.any { it.id == openReviewId }) 1 else 0
    return maxOf(snapshot.proposalAttentionCount(), attention.size) - openCount
}

/**
 * The pinned 48 dp top bar (DESKTOP_SYNTHESIS §1.1): the derived table title (`topTitle13`), the
 * slot the phone header fills with this device's role (`topQuorum11` accent), a spacer, and the
 * needs-chip when [topBarNeedsChip] names a motion — one tap dispatches `SelectTab(MOTIONS)` then
 * `OpenMotion(id)`, exactly like the wallet's pending card. No search box (the palette is not
 * built). Not clickable otherwise: there is no table switcher.
 */
@Composable
fun TopBar(
    snapshot: RoundtableSnapshot.Wallet,
    onAction: (RoundtableAction) -> Unit,
    modifier: Modifier = Modifier,
    openReviewId: String? = null,
    inlineHeading: Boolean = false,
    showLocalAttention: Boolean = !inlineHeading,
) {
    val colors = roundtableColors
    val frame = if (inlineHeading) Modifier.heightIn(min = 20.dp) else Modifier
        .height(TopBarHeight)
        .background(colors.bg)
        .hairline(colors.ink(9), top = false, bottom = true)
        .padding(start = 26.dp, end = 20.dp)
    Row(
        modifier = modifier.fillMaxWidth().then(frame),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(if (inlineHeading) 7.dp else 12.dp)) {
            Text(
                text = snapshot.tableName,
                style = RoundtableType.displayTitle(if (inlineHeading) RoundtableType.rowName15 else RoundtableType.topTitle13),
                color = colors.ink,
                modifier = Modifier.weight(1f, fill = false),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = if (inlineHeading) "·  ${snapshot.threshold} of ${snapshot.participantCount}"
                    else "${snapshot.threshold}-of-${snapshot.participantCount}",
                style = if (inlineHeading) RoundtableType.monoStatus12 else RoundtableType.topQuorum11,
                color = if (inlineHeading) colors.ink(63) else colors.accent,
                softWrap = false,
            )
        }
        val workspace = LocalRoundtableWorkspace.current
        val globalAction = LocalWorkspaceAction.current
        val otherAttention = tableAttention(workspace.tables).filter { it.tableId != workspace.selectedTableId }
        val otherNeeds = otherAttention.firstOrNull()
        if (otherNeeds != null) NeedsChip(
            label = otherNeeds.tableName,
            count = otherAttention.count { it.tableId == otherNeeds.tableId },
        ) {
            globalAction(RoundtableAction.OpenTableMotion(otherNeeds.tableId, otherNeeds.motion.id))
        }
        val needs = if (showLocalAttention) topBarNeedsChip(snapshot.proposalAttention(), openReviewId) else null
        if (needs != null) {
            NeedsChip(
                label = TOP_BAR_NEEDS_CHIP_LABEL,
                count = topBarNeedsChipCount(snapshot, openReviewId),
                onClick = {
                    // One user tap, two commands: land on the Payments tab with this payment open.
                    onAction(RoundtableAction.OpenMotion(needs))
                },
            )
        }
    }
}

/**
 * The chip's border: accent 22% at rest, accent 45% under the pointer (HTML 1862,
 * `style-hover="border-color: accent 45%"`). The border is the whole of that hover — the `pend`
 * fill, the accent label and the badge all hold — and the design declares no `style-active` on the
 * chip, so a press changes nothing either.
 */
internal fun needsChipBorder(colors: RoundtableColors, hovered: Boolean): Color =
    hoverTint(resting = colors.accent(22), hover = colors.accent(45), enabled = true, hovered = hovered)

/**
 * The design's needs-chip (HTML 1862): h 30, radius 9, `pend` fill, a 1 dp [needsChipBorder],
 * `padding: 0 8px 0 12px`, chip12 accent label and an 18 dp accent-on-`bg` count badge 8 dp to its
 * right in mono 600 10 ([RoundtableType.badgeCount10]). The design puts no dot in this chip — the
 * badge is what carries the number, so the label no longer has to.
 */
@Composable
private fun NeedsChip(label: String, count: Int, onClick: () -> Unit) {
    val colors = roundtableColors
    val shape = RoundedCornerShape(9.dp)
    val interaction = remember { MutableInteractionSource() }
    Row(
        modifier = Modifier
            .height(30.dp)
            .clip(shape)
            .background(colors.pend)
            .border(1.dp, needsChipBorder(colors, interaction.isHovered()), shape)
            .rtClickable(onClick = onClick, interactionSource = interaction)
            .padding(start = 12.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(text = label, style = RoundtableType.chip12, color = colors.accent)
        if (count > 0) Box(
            modifier = Modifier
                .heightIn(min = 18.dp)
                .widthIn(min = 18.dp)
                .background(colors.accent, CircleShape)
                .padding(horizontal = 5.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = count.toString(),
                style = RoundtableType.badgeCount10,
                color = colors.bg,
            )
        }
    }
}
