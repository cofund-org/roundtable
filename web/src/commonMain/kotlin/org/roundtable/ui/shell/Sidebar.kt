/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.shell

import org.roundtable.formatSats
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import org.roundtable.ui.screens.LocalRoundtableWorkspace
import org.roundtable.ui.screens.LocalWorkspaceAction
import org.roundtable.ui.screens.TableCollectionRow
import org.roundtable.ui.screens.SidebarDeveloperLog
import org.roundtable.ui.screens.WorkspaceSidebarControls
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableMotionPhase
import org.roundtable.RoundtableMotionSummary
import org.roundtable.RoundtableSnapshot
import org.roundtable.WalletTab
import org.roundtable.ui.components.BusyDot
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.hoverTint
import org.roundtable.ui.components.interactionTint
import org.roundtable.ui.components.isHovered
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.components.rtSelectable
import org.roundtable.ui.screens.wallet.awaitsThisDevice
import org.roundtable.ui.screens.wallet.proposalAttentionCount
import org.roundtable.ui.screens.wallet.walletTableTitle
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

internal val LocalPageHasWalletHeader = androidx.compose.runtime.staticCompositionLocalOf { false }

val SidebarWidth: Dp = 256.dp
internal val SidebarInset = 20.dp
internal val sidebarRowHeight: Dp
    @Composable get() = 56.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)

private val SidebarRail = 2.dp

/** One VIEW row: its label, single-key hint, the tab it selects and the navigation tag it carries. */
data class SidebarViewRow(
    val label: String,
    val hint: String,
    val tab: WalletTab,
    val testTag: String,
)

/**
 * The three VIEW rows, in design order. They carry the `navigation_*` tags the tests look for: in
 * the wide layout the bottom `TabBar` is not rendered, so each tag stays exactly one node.
 */
val SidebarViewRows: List<SidebarViewRow> = listOf(
    SidebarViewRow(label = "Wallet", hint = "W", tab = WalletTab.WALLET, testTag = "navigation_wallet"),
    SidebarViewRow(label = "Members", hint = "M", tab = WalletTab.TABLE, testTag = "navigation_table"),
)

/**
 * The header dot runs `rtBusy` while the wallet is pushing something to the network: any motion
 * `FINALIZING` or `BROADCAST` (the wallet's logo-dot rule, SYNTHESIS §2). Never `dead` inside a
 * formed wallet.
 */
fun sidebarBusy(motions: List<RoundtableMotionSummary>): Boolean =
    motions.any { it.status.phase == RoundtableMotionPhase.FINALIZING || it.status.phase == RoundtableMotionPhase.BROADCAST }

/** The table row's meta line, always in sats (the design's `quorum · balance` minus the quorum, which the title already is). */
fun sidebarTableMeta(balanceSats: Long): String = "${formatSats(balanceSats)} sats"

/**
 * How many motions await THIS device — the number the design paints in the row's count badge
 * (`count: tNeedCount(t) ? String(tNeedCount(t)) : ''`, HTML 4738), and the only attention
 * derivation the sidebar has: the row shows a badge exactly when this returns more than zero.
 *
 * Two sources, in preference order, and they are NOT the same quantity:
 *  - `proposalOverview.needsAttention`, which native computes over the complete current collection
 *    ("Native aggregates cover the complete current collection, independently of loaded pages",
 *    RoundtableContract:59) as `needs_review + needs_resume`;
 *  - failing that, [awaitsThisDevice] over the loaded `motions` only, which under-counts whenever
 *    the collection is larger than the loaded page.
 *
 * Neither branch is a signing-authority guarantee. [awaitsThisDevice] is `needsReview ||
 * needsResume`, and the contract calls those "Passive native eligibility; unlike canApproveAndSign
 * these require no cached review" (RoundtableContract:234) — `needsReview` merely *defaults* to
 * `canApproveAndSign`. So the badge says "native thinks this device is eligible to act", not "this
 * device holds a review handle it can sign with".
 */
fun sidebarAttentionCount(snapshot: RoundtableSnapshot.Wallet): Int =
    snapshot.proposalAttentionCount()

/**
 * The desktop sidebar (DESKTOP_SYNTHESIS §1.1): header (busy dot, "RoundTable", the
 * network), `TABLES` with the workspace collection (or the one always-active table row), and —
 * once the table is a wallet — `VIEW`. Forming and the collection
 * keep the same chrome; they just have no wallet view yet. Never scrolls; fills the height it
 * is given.
 */
@Composable
fun Sidebar(
    snapshot: RoundtableSnapshot?,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    modifier: Modifier = Modifier,
    showView: Boolean = snapshot is RoundtableSnapshot.Wallet,
) {
    val colors = roundtableColors
    val borderColor = colors.ink(8)
    val workspace = LocalRoundtableWorkspace.current
    val workspaceAction = LocalWorkspaceAction.current
    val wallet = snapshot as? RoundtableSnapshot.Wallet
    Column(
        modifier = modifier
            .width(SidebarWidth)
            .fillMaxHeight()
            .background(colors.bg)
            .drawBehind {
                val stroke = 1.dp.toPx()
                drawLine(
                    borderColor,
                    Offset(size.width - stroke / 2f, 0f),
                    Offset(size.width - stroke / 2f, size.height),
                    stroke,
                )
            },
    ) {
        Column(Modifier.fillMaxWidth().weight(1f)) {
            if (!LocalPageHasWalletHeader.current) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 64.dp)
                        .padding(horizontal = SidebarInset),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(9.dp),
                ) {
                    BusyDot(size = 20, busy = sidebarHeaderBusy(snapshot))
                    Text(text = "RoundTable", style = RoundtableType.rowName17, color = colors.ink)
                    Spacer(Modifier.weight(1f))
                    // HTML 1817 sets the sidebar's network label at `600 9px/1 mono .14em`, which is what
                    // `sideNet` already is: the mono family ships 400/500/700, so a 600 request resolves to
                    // the Bold face and the scale encodes every design-600 mono as W700 (Type.kt:32).
                    Text(
                        text = network.uppercase(),
                        style = RoundtableType.sideNet,
                        color = colors.ink(32),
                    )
                }
            }

            if (LocalPageHasWalletHeader.current) Spacer(Modifier.height(24.dp))
            Row(Modifier.fillMaxWidth().heightIn(min = 32.dp).padding(horizontal = SidebarInset),
                horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Kicker(text = "Tables", size = 10)
                if (workspace.supportsMultipleTables) Text("${workspace.occupiedMemberSlots} of ${workspace.memberLimit}",
                    style = RoundtableType.sideNet, color = colors.ink(55))
            }
            if (workspace.supportsMultipleTables) {
                LazyColumn(Modifier.weight(1f, fill = false)) {
                    items(workspace.tables, key = { it.id }) { TableCollectionRow(it, workspaceAction, compact = true, sidebar = true) }
                }
                WorkspaceSidebarControls(workspaceAction)
            } else if (wallet != null) {
                SidebarTableRow(
                    name = wallet.tableName,
                    meta = if (wallet.hasSyncedBalance) sidebarTableMeta(wallet.displayBalanceSats) else "Awaiting sync",
                    attentionCount = sidebarAttentionCount(wallet),
                    onClick = { onAction(RoundtableAction.SelectTab(WalletTab.WALLET)) },
                )
            }

            if (showView && wallet != null) {
                Box(Modifier.heightIn(min = 32.dp).padding(horizontal = SidebarInset), contentAlignment = Alignment.CenterStart) {
                    Kicker(text = "View", size = 10)
                }
                SidebarViewRows.forEach { row ->
                    SidebarViewRowItem(
                        row = row,
                        selected = wallet.selectedTab == row.tab,
                        onClick = { onAction(RoundtableAction.SelectTab(row.tab)) },
                    )
                }

            }
        }
        if (workspace.supportsMultipleTables) SidebarDeveloperLog(workspaceAction)
    }
}

/** Header-dot busy for any on-screen table: wallet broadcast, or formation still in flight. */
fun sidebarHeaderBusy(snapshot: RoundtableSnapshot?): Boolean = when (snapshot) {
    is RoundtableSnapshot.Opening -> snapshot.waiting
    is RoundtableSnapshot.Wallet -> sidebarBusy(snapshot.motions)
    null -> false
    else -> snapshot.pendingWork.let { it.formation || it.publication || it.broadcast }
}

/**
 * The table row's hover fill: HTML 1824, `style-hover="background: ink 4%"`, the design's largest
 * sidebar affordance and one of its five background hovers. Transparent at rest, so a row that is
 * not under the pointer paints nothing over the sidebar's `bg`.
 *
 * No press branch: HTML 1824 declares no `style-active`, and a tap on this row switches the table,
 * which is its own answer. `hoverTint` takes no press for exactly that reason.
 */
internal fun sidebarTableRowBackground(colors: RoundtableColors, hovered: Boolean): Color =
    hoverTint(resting = Color.Transparent, hover = colors.ink(4), enabled = true, hovered = hovered)

/**
 * A VIEW row's label colour: ink 42% at rest, full ink when the row is the selected view or the
 * pointer is on it. Both halves are the design's — `fg: on ? CREAM : 'ink 42%'` (HTML 4408) and
 * `style-hover="color:var(--ink)"` (HTML 1838) — and they resolve to the same colour, so a hovered
 * row previews exactly what selecting it will look like.
 *
 * Hover only, no press: HTML 1838 declares no `style-active`, and selection is the tap's feedback.
 */
internal fun sidebarViewRowColor(colors: RoundtableColors, selected: Boolean, hovered: Boolean): Color =
    if (selected) colors.ink else interactionTint(resting = colors.ink(42), lit = colors.ink, hovered = hovered)

/** A 2 dp rail on the row's left edge (`border-left: 2px solid`). */
private fun Modifier.sidebarRail(color: Color): Modifier = drawBehind {
    val width = SidebarRail.toPx()
    drawLine(color, Offset(width / 2f, 0f), Offset(width / 2f, size.height), width)
}

/**
 * The one table row, always active: accent rail, `sideName13` ink name (ellipsised), `sideMeta10`
 * ink 32% meta 5 dp below, and the design's count badge at the right edge (HTML 1829 —
 * `min-width:18px;height:18px;border-radius:999px`, accent on `bg` in mono 600 10, padding `0 5px`).
 * Zero paints the badge fully transparent, exactly as the design does (`countBg`/`countFg`
 * `'transparent'`), so the row never shifts as a proposal arrives. Under a pointer it fills ink 4%
 * ([sidebarTableRowBackground], HTML 1824) and shows the hand `rtClickable` gives every click
 * target.
 */
@Composable
private fun SidebarTableRow(
    name: String,
    meta: String,
    attentionCount: Int,
    onClick: () -> Unit,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(sidebarTableRowBackground(colors, interaction.isHovered()))
            .sidebarRail(colors.accent)
            .rtClickable(onClick = onClick, interactionSource = interaction)
            .height(sidebarRowHeight)
            .padding(horizontal = SidebarInset),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = name,
                style = RoundtableType.sideName13,
                color = colors.ink,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(5.dp))
            Text(text = meta, style = RoundtableType.sideMeta10, color = colors.ink(32))
        }
        SidebarCountBadge(attentionCount)
    }
}

/**
 * The sidebar row's count pill (HTML 1829). A zero count keeps the same 18 dp box in fully
 * transparent paint, which is what the design specifies and what stops the name column from
 * re-measuring the moment a proposal lands.
 */
@Composable
private fun SidebarCountBadge(count: Int) {
    val colors = roundtableColors
    val on = count > 0
    Box(
        modifier = Modifier
            .heightIn(min = 18.dp)
            .widthIn(min = 18.dp)
            .background(if (on) colors.accent else Color.Transparent, CircleShape)
            .padding(horizontal = 5.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = if (on) count.toString() else "",
            style = RoundtableType.badgeCount10,
            color = if (on) colors.bg else Color.Transparent,
        )
    }
}

/**
 * A VIEW row: rail + ink + 600 when [selected], transparent + ink 42% + 500 otherwise, the
 * key hint right-aligned. A pointer on an unselected row lights its label to ink
 * ([sidebarViewRowColor], HTML 1838). Carries the row's `navigation_*` tag with the same `selected`
 * semantics as the phone tab bar.
 */
@Composable
private fun SidebarViewRowItem(
    row: SidebarViewRow,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val labelColor = sidebarViewRowColor(colors, selected = selected, hovered = interaction.isHovered())
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(sidebarRowHeight)
            .sidebarRail(if (selected) colors.accent else Color.Transparent)
            .rtSelectable(
                selected = selected,
                onClick = onClick,
                interactionSource = interaction,
                testTag = row.testTag,
            )
            .padding(start = SidebarInset, end = SidebarInset),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = row.label,
            style = if (selected) RoundtableType.rowName14 else RoundtableType.bodySub14,
            color = labelColor,
            modifier = Modifier.weight(1f),
        )
        Text(text = row.hint, style = RoundtableType.sideHint10, color = colors.ink(32))
    }
}
