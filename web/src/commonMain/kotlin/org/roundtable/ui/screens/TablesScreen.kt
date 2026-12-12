/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import org.roundtable.formatSats
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.roundtable.*
import org.roundtable.ui.components.*
import org.roundtable.ui.screens.wallet.cardSignatureLabel
import org.roundtable.ui.screens.wallet.motionStatusLabel
import org.roundtable.ui.screens.wallet.proposalAttention
import org.roundtable.ui.screens.wallet.proposalAttentionCount
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.shell.Sidebar
import org.roundtable.ui.shell.SidebarInset
import org.roundtable.ui.shell.sidebarRowHeight
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.colorsForTable
import org.roundtable.ui.theme.LocalRoundtableColors

val LocalRoundtableWorkspace = staticCompositionLocalOf { RoundtableWorkspaceUiState() }
internal val LocalFormationRecoveryKit = staticCompositionLocalOf<RoundtableRecoveryKit?> { null }
val LocalWorkspaceAction = staticCompositionLocalOf<(RoundtableAction) -> Unit> { {} }

data class TableRowFacts(
    val name: String,
    val quorum: String?,
    val status: String,
    val balanceSats: Long?,
    val seats: Int = 0,
    val seated: Int = 0,
    val closed: Boolean = false,
    val attention: Int = 0,
    val forming: Boolean = false,
)

/** Display metadata is derived from authenticated runtime snapshots, never used to open a store. */
fun tableRowFacts(table: RoundtableTableSummary, recoveryKit: RoundtableRecoveryKit? = null): TableRowFacts {
    // Unresolved device work belongs to the table, not to whichever table is on screen, so it is
    // kept in the row facts from the workspace summary rather than from the panel state. Forming
    // rows suppress the badge; the collection still lists unresolved device results separately.

    val snapshotFacts = tableSnapshotFacts(table)
    val recovery = recoveryKit?.takeIf { it.tableId == table.id &&
        (snapshotFacts.forming || table.snapshot is RoundtableSnapshot.Wallet) }
    val facts = if (recovery == null) snapshotFacts else {
        val forming = snapshotFacts.forming || !recovery.canOpenWallet
        snapshotFacts.copy(status = if (forming) "Forming" else "Wallet ready", balanceSats = null, forming = forming)
    }
    // On a page that holds two networks, a Shrincsnet (Post-quantum) table says so beside its quorum.
    return table.networkTag?.let { tag -> facts.copy(quorum = listOfNotNull(facts.quorum, tag).joinToString(" · ")) } ?: facts
}

/** Setup is one lifecycle state in navigation. Its individual actions live on the setup screen. */
private fun formationTableRow(
    name: String, threshold: Int?, seats: Int, seated: Int,
    type: RoundtableWalletType, progress: RoundtableFormationProgress?,
): TableRowFacts {
    val setup = formationSetupPresentation(type, progress)
    val forming = !setup.stopped && !setup.blocked
    return TableRowFacts(name, threshold?.takeIf { seats > 0 }?.let { "$it-of-$seats" },
        if (forming) "Forming" else setup.status, null, seats, seated, forming = forming)
}

private fun tableSnapshotFacts(table: RoundtableTableSummary): TableRowFacts = when (val s = table.snapshot) {
    is RoundtableSnapshot.Opening -> TableRowFacts(s.tableName ?: "Saved table · ${table.id.take(8)}",
        if (s.threshold != null && s.participantCount != null) "${s.threshold}-of-${s.participantCount}" else null,
        if (s.recoveryStatusUnreadable) "Backup status unavailable" else if (s.waiting) "Opening" else "Opening paused · try again", null)
    is RoundtableSnapshot.SetupPending -> TableRowFacts(pendingSetupName(s.context),
        s.context.participantCount?.takeIf { it > 0 }?.let { n ->
            s.context.threshold?.takeIf { it in 1..n }?.let { "$it-of-$n" }
        }, pendingSetupPresentation(s.phase).status, null, forming = true)
    is RoundtableSnapshot.Wallet -> TableRowFacts(s.tableName, "${s.threshold}-of-${s.participantCount}",
        "", s.displayBalanceSats.takeIf { s.hasSyncedBalance }, s.participantCount, s.participantCount,
        attention = s.proposalAttentionCount())
    is RoundtableSnapshot.CreatorFormation -> formationTableRow(s.tableName, s.threshold,
        s.participantCount, s.progress?.claimedSeats ?: (s.admittedJoinCount + 1), s.walletType, s.progress)
    is RoundtableSnapshot.Joining -> formationTableRow(s.tableName, s.threshold,
        s.progress?.participantCount ?: 0, s.progress?.claimedSeats ?: 0, s.walletType, s.progress)
    is RoundtableSnapshot.FormationFailed -> TableRowFacts(s.tableName,
        s.threshold?.let { "$it-of-${s.progress.participantCount}" }, "Could not form", null,
        s.progress.participantCount, s.progress.claimedSeats)
    is RoundtableSnapshot.Canceled -> TableRowFacts(s.cancellation.tableName,
        s.cancellation.threshold?.let { m -> s.cancellation.participantCount?.let { "$m-of-$it" } },
        "Table canceled", null, closed = true)
    is RoundtableSnapshot.Unavailable -> if (s.reason == org.roundtable.RoundtableUnavailableReason.SETUP_ENDED)
        TableRowFacts(s.tableName ?: "Saved table · ${table.id.take(8)}", null, "Setup ended", null, closed = true)
        else TableRowFacts("Saved table · ${table.id.take(8)}", null, "Unavailable · open for details", null)
    is RoundtableSnapshot.InvitationReview -> TableRowFacts(s.facts.tableName,
        "${s.facts.threshold}-of-${s.facts.participantCount}", "Invitation to review", null)
    is RoundtableSnapshot.Welcome -> s.canceledAttempts.firstOrNull()?.let {
        TableRowFacts(it.tableName, it.threshold?.let { m -> it.participantCount?.let { n -> "$m-of-$n" } },
            "Table canceled", null, closed = true)
    } ?: TableRowFacts("Saved table · ${table.id.take(8)}", null, "Setup pending", null)
}

data class TableAttention(val tableId: String, val tableName: String, val motion: RoundtableMotionSummary, val network: String? = null)
fun tableAttention(tables: List<RoundtableTableSummary>): List<TableAttention> = tables.flatMap { table ->
    val wallet = table.snapshot as? RoundtableSnapshot.Wallet
    wallet?.proposalAttention().orEmpty().map { TableAttention(table.id, wallet!!.tableName, it, table.network) }
}

@Composable
internal fun AttentionCard(entry: TableAttention, onAction: (RoundtableAction) -> Unit) {
    // In its own table's network colours, whichever table is on screen.
    val colors = colorsForTable(entry.network)
    val motion = entry.motion
    val open = { onAction(RoundtableAction.OpenTableMotion(entry.tableId, motion.id)) }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(colors.pend)
        .rtClickable(open, testTag = "table_attention_${entry.tableId}_${motion.id}").padding(18.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically) {
            Text(entry.tableName, style = RoundtableType.pill14, color = colors.ink, modifier = Modifier.weight(1f))
            motion.status.cardSignatureLabel()?.let { label ->
                Text(label, style = RoundtableType.topQuorum11, color = colors.accent)
            }
        }
        Spacer(Modifier.height(14.dp))
        Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(7.dp)) {
            Text(formatSats(motion.amountSats), style = RoundtableType.cardAmount30, color = colors.ink)
            Text("sats", style = RoundtableType.monoAccent13, color = colors.ink(45))
        }
        Spacer(Modifier.height(8.dp))
        Text("to ${motion.recipientAddress}", style = RoundtableType.monoStatus11, color = colors.ink(32),
            maxLines = 1, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(16.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Text(motionStatusLabel(motion), style = RoundtableType.footnote12, color = colors.ink(45),
                modifier = Modifier.weight(1f))
            Text("Review", style = RoundtableType.pill14, color = colors.bg,
                modifier = Modifier.clip(RoundedCornerShape(999.dp)).background(colors.ink)
                    .rtClickable(open, testTag = "table_attention_open_${entry.tableId}_${motion.id}")
                    .heightIn(min = 40.dp).padding(horizontal = 22.dp).wrapContentHeight())
        }
    }
}

/** Selection belongs to the catalog. The selected wallet may still be checking its backup status. */
fun tableIsActive(tableId: String, workspace: RoundtableWorkspaceUiState): Boolean =
    tableId == workspace.selectedTableId

/**
 * Formation continues after every seat is filled, through approval and handoff. Selecting the
 * setup does not make it an open wallet. Null means there is no badge to draw.
 */
fun tableRowBadge(facts: TableRowFacts, active: Boolean): String? = when {
    facts.forming -> "FORMING"
    active -> "SELECTED"
    else -> null
}

/**
 * Whether the row's figure is drawn dim (HTML 4694: `forming || !t.balance` → ink 30%). A table
 * with no balance to state and a table holding nothing both read as "no money here"; only a funded
 * table earns full ink.
 */
fun tableRowBalanceIsDim(facts: TableRowFacts): Boolean = (facts.balanceSats ?: 0L) <= 0L

/**
 * `600 18px/1 mono −.03em` — the collection row's balance figure (HTML 1683). The scale has no
 * mono 18; this is the one style the token pass did not stage, and it belongs in `RoundtableType`.
 */
private val CollectionBalance: TextStyle = RoundtableType.monoValue15.copy(
    fontWeight = FontWeight.W600, fontSize = 18.sp, lineHeight = 18.sp, letterSpacing = (-0.03).em,
)

/**
 * One row of the collection (HTML 1662-1688): `padding:17px 0; gap:14px` under an ink 7% hairline;
 * the name at `600 16/1.2` with the accent quorum and the 9 px badge on its baseline; seat dots and
 * the status 9 px below; the mono balance figure and its dimmer unit right-aligned; a chevron.
 *
 * [compact] is the sidebar / switcher row. During setup it shows the Forming status without a
 * wallet attention count or completion tick.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TableCollectionRow(table: RoundtableTableSummary, onAction: (RoundtableAction) -> Unit, compact: Boolean = false, sidebar: Boolean = false) {
    // Each row in its own network's colours: a Mutinynet row stays violet beside a Shrincsnet table.
    CompositionLocalProvider(LocalRoundtableColors provides colorsForTable(table.network)) {
        TableCollectionRowContent(table, onAction, compact, sidebar)
    }
}

@Composable
private fun TableCollectionRowContent(table: RoundtableTableSummary, onAction: (RoundtableAction) -> Unit, compact: Boolean, sidebar: Boolean) {
    val facts = tableRowFacts(table, LocalFormationRecoveryKit.current)
    val colors = roundtableColors
    val frost = when (val snapshot = table.snapshot) {
        is RoundtableSnapshot.SetupPending -> snapshot.context.walletType == RoundtableWalletType.FROST
        is RoundtableSnapshot.Wallet -> snapshot.walletType == RoundtableWalletType.FROST
        is RoundtableSnapshot.CreatorFormation -> snapshot.walletType == RoundtableWalletType.FROST
        is RoundtableSnapshot.Joining -> snapshot.walletType == RoundtableWalletType.FROST
        is RoundtableSnapshot.InvitationReview -> snapshot.facts.walletType == RoundtableWalletType.FROST
        else -> false
    }
    val workspace = LocalRoundtableWorkspace.current
    val active = tableIsActive(table.id, workspace)
    // The compact row's tick and tint answer a different question — "is this what the pane beside
    // the switcher is showing" — so they keep the collection out of it.
    val selected = active && !workspace.showTables
    val duplicateName = workspace.tables.count { tableRowFacts(it).name == facts.name } > 1
    val interaction = remember { MutableInteractionSource() }
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    Row(Modifier.fillMaxWidth()
        .background(tableRowBackground(colors, compact, selected, wide, interaction.isHovered()))
        // Only the collection's row is ruled: HTML 1662 gives it a `border-top`, while the switcher
        // row (1701) is a rounded plate in a gapped column and the sidebar row (1824) carries a
        // `border-left` rail instead. Drawn after the fill — draw modifiers paint in chain order, so
        // a fill placed second would cover the rule, which is how this rule went missing.
        .hairline(colors.ink(7), top = !compact, bottom = false)
        .rtClickable({ onAction(RoundtableAction.SelectTable(table.id)) }, interactionSource = interaction,
            testTag = "table_row_${table.id}")
        .then(if (sidebar) Modifier.height(sidebarRowHeight).padding(horizontal = SidebarInset)
            else Modifier.padding(horizontal = if (compact) 22.dp else 0.dp, vertical = if (compact) 13.dp else 17.dp)),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(if (compact) 12.dp else 14.dp)) {
        Column(Modifier.weight(1f)) {
            if (frost && !sidebar) FrostKicker("FROST", Modifier.padding(bottom = 7.dp).testTag("table_frost_type"))
            val id = if (duplicateName) table.id.take(8) else null
            if (sidebar) {
                Text(facts.name, style = RoundtableType.rowName14, color = colors.ink,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.height(3.dp))
                val status = if (table.snapshot is RoundtableSnapshot.Canceled || facts.status == "Table canceled")
                    "Setup canceled" else facts.status
                val details = listOfNotNull(
                    facts.quorum?.replace("-of-", " of ")?.takeIf { status.isEmpty() },
                    "FROST".takeIf { frost && !facts.closed }, id,
                ).joinToString(" · ")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (status.isNotEmpty()) Text(status, style = RoundtableType.sideMeta10, color = colors.ink(65),
                        maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.testTag("table_status_${table.id}"))
                    if (details.isNotEmpty()) Text(if (status.isEmpty()) details else " · $details",
                        style = RoundtableType.sideMeta10, color = colors.ink(65), maxLines = 1,
                        overflow = TextOverflow.Ellipsis, modifier = Modifier.optionalTestTag("table_frost_type".takeIf { frost }))
                }
            } else if (compact) {
                Text(facts.name, style = RoundtableType.sideName13, color = colors.ink,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.height(7.dp))
                val meta = listOfNotNull(facts.quorum, id).joinToString(" · ")
                if (meta.isNotEmpty()) {
                    Text(meta, style = RoundtableType.sideMeta10, color = colors.accent)
                    if (facts.status.isNotEmpty()) Spacer(Modifier.height(7.dp))
                }
            } else {
                // The design's name line (HTML 1664-1668) is a `flex:1;min-width:0` name beside a
                // `flex:none` quorum and badge. A Compose Row measures its unweighted children
                // first, so those two — plus the duplicate-name id, which the design has no
                // counterpart for — took the whole line: at 320 dp the name was left as `S…`, and
                // at a large font scale it was measured away entirely. A FlowRow keeps the one line
                // wherever it fits and wraps the metadata under the name where it does not, so the
                // one thing the row must never lose is the one thing it keeps.
                FlowRow(horizontalArrangement = Arrangement.spacedBy(9.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    itemVerticalAlignment = Alignment.CenterVertically) {
                    Text(facts.name, style = RoundtableType.rowName16, color = colors.ink,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                    if (facts.quorum != null) {
                        Text(facts.quorum, style = RoundtableType.topQuorum11, color = colors.accent)
                    }
                    val badge = tableRowBadge(facts, active)
                    if (badge != null) {
                        Text(badge, style = RoundtableType.badge,
                            color = if (active) colors.accent else colors.ink(30))
                    }
                    if (id != null) Text(id, style = RoundtableType.sideMeta10, color = colors.ink(32))
                }
                Spacer(Modifier.height(9.dp))
            }
            if (!sidebar) FlowRow(horizontalArrangement = Arrangement.spacedBy(9.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
                itemVerticalAlignment = Alignment.CenterVertically) {
                if (!compact && facts.seats > 0) Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    repeat(facts.seats) { index -> Box(Modifier.size(6.dp).clip(CircleShape)
                        .background(if (index < facts.seated) colors.accent else colors.ink(16))) }
                }
                if (facts.status.isNotEmpty()) Text(facts.status, style = RoundtableType.footnote12,
                    color = if (facts.attention > 0 && !facts.forming) colors.accent else colors.ink(45),
                    modifier = Modifier.testTag("table_status_${table.id}"))
            }
        }
        if (compact) {
            if (!facts.forming) {
                if (facts.attention > 0) {
                    val pending =
                        tableAttention(listOf(table)).map { RoundtableAction.OpenTableMotion(table.id, it.motion.id) }
                    Text(if (sidebar) facts.attention.toString() else if (facts.attention == 1) "1 needs you" else "${facts.attention} need you", style = RoundtableType.topQuorum11, color = colors.accent,
                        modifier = Modifier.rtClickable({
                            onAction(when (pending.size) {
                                0 -> RoundtableAction.SelectTable(table.id)
                                1 -> pending.single()
                                else -> RoundtableAction.OpenTableMenu(RoundtableTableMenu.Attention(table.id))
                            })
                        }, testTag = "table_attention_${table.id}", contentDescription = "${facts.name}: ${facts.attention} need attention")
                            .heightIn(min = 44.dp).widthIn(min = if (sidebar) 28.dp else 0.dp).wrapContentSize())
                }
            }
            if (selected && (sidebar || !facts.forming && facts.attention == 0)) {
                Box(Modifier.width(16.dp), contentAlignment = Alignment.Center) {
                    Text("✓", style = RoundtableType.rowName15, color = colors.accent)
                }
            }
        } else {
            Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(facts.balanceSats?.let { formatSats(it) } ?: "—", style = CollectionBalance,
                    color = if (tableRowBalanceIsDim(facts)) colors.ink(30) else colors.ink)
                if (facts.balanceSats != null) {
                    Text("sats", style = RoundtableType.topQuorum11, color = colors.ink(32))
                }
            }
            RowChevron(colors.ink(32))
        }
    }
}

/**
 * A table row's fill, resolved outside a composition so a test can read it.
 *
 * One composable draws three of the design's rows, and only one of them declares a hover. A
 * [compact] row on the [wide] frame is the sidebar's (HTML 1824), which fills with ink 4% under the
 * pointer; a compact row on the phone is the switcher's (HTML 1701), which declares none; and the
 * full row is the collection's (HTML 1662), which declares a `style-active` and no hover either. A
 * [selected] compact row already sits above ink 4% in its own tint, so lighting it would dim it.
 *
 * Every other branch rests transparent, which is what all three design tags say: the switcher row's
 * fill comes from HTML 4753, `t.active ? 'accent 10%' : 'transparent'`, and 1824 and 1662 declare no
 * background at all. Resting on the opaque `colors.bg` instead — as this did — is invisible only
 * where the ground happens to be `bg`: in the switcher, whose `Sheet` ground is `colors.panel`, it
 * painted a black plate per row, and everywhere it covered the row's own hairline.
 */
internal fun tableRowBackground(
    colors: RoundtableColors,
    compact: Boolean,
    selected: Boolean,
    wide: Boolean,
    hovered: Boolean,
): Color = hoverTint(
    resting = if (compact && selected) colors.ink(5) else Color.Transparent,
    hover = colors.ink(4).takeIf { compact && !selected && wide },
    enabled = true,
    hovered = hovered,
)

/**
 * The sidebar's new-table row (HTML 1833): `color: ink 32%`, lighting to `var(--ink)` under the
 * pointer. It declares no `style-active`, so the press is not folded in here — pressing it navigates
 * away, and a flash on the way out says nothing.
 *
 * The resting paint stays this app's ink 55% rather than the design's 32%: `sideName13` rows here
 * are read at a desk beside an accent "All tables" that the design's sidebar has no counterpart for.
 */
internal fun sidebarNewTableColor(colors: RoundtableColors, hovered: Boolean): Color =
    interactionTint(resting = colors.ink(55), lit = colors.ink, hovered = hovered)

/** The collection row's `7×12` chevron (HTML 1687): `M1 1l5 5-5 5`, 1.6 px, round joins. */
@Composable
private fun RowChevron(color: Color) {
    Canvas(Modifier.size(7.dp, 12.dp)) {
        val stroke = 1.6.dp.toPx()
        val inset = stroke / 2f
        val path = Path().apply {
            moveTo(inset, inset)
            lineTo(size.width - inset, size.height / 2f)
            lineTo(inset, size.height - inset)
        }
        drawPath(path, color, style = Stroke(width = stroke, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
fun WorkspaceSidebar(network: String, onAction: (RoundtableAction) -> Unit) {
    val workspace = LocalRoundtableWorkspace.current
    val selected = workspace.tables.firstOrNull { it.id == workspace.selectedTableId }?.snapshot
    Sidebar(
        snapshot = selected,
        network = network,
        onAction = onAction,
        showView = false,
    )
}

@Composable
fun WorkspaceSidebarControls(onAction: (RoundtableAction) -> Unit) {
    val anchor = LocalAddTableAnchor.current
    DisposableEffect(anchor) { onDispose { anchor?.value = null } }
    SidebarAddTable(
        selected = LocalRoundtableWorkspace.current.activeMenu == RoundtableTableMenu.Add,
        onClick = { onAction(RoundtableAction.OpenTableMenu(RoundtableTableMenu.Add)) },
        modifier = Modifier.onGloballyPositioned { anchor?.value = it.boundsInWindow() },
    )
}

@Composable
internal fun SidebarDeveloperLog(onAction: (RoundtableAction) -> Unit) {
    if (LocalDeveloperLogAvailable.current) {
        Box(Modifier.fillMaxWidth().height(sidebarRowHeight)
            .rtClickable({ onAction(RoundtableAction.DeveloperLog(RoundtableDeveloperLogCommand.Open)) },
                testTag = "sidebar_developer_log").padding(horizontal = SidebarInset), contentAlignment = Alignment.CenterStart) {
            Text("Dev logs", style = RoundtableType.footnote12, color = roundtableColors.ink(60))
        }
    }
}
