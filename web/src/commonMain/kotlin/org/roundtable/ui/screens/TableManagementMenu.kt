/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.remember
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntRect
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.window.Popup
import androidx.compose.ui.window.PopupPositionProvider
import androidx.compose.ui.window.PopupProperties
import org.roundtable.ui.shell.SidebarInset
import org.roundtable.ui.shell.sidebarRowHeight
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.*
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

internal val LocalAddTableAnchor = staticCompositionLocalOf<MutableState<Rect?>?> { null }

private class AddTablePosition(private val button: Rect) : PopupPositionProvider {
    override fun calculatePosition(anchorBounds: IntRect, windowSize: IntSize, layoutDirection: LayoutDirection,
        popupContentSize: IntSize): IntOffset {
        val x = if (layoutDirection == LayoutDirection.Ltr) button.right.toInt() else button.left.toInt() - popupContentSize.width
        return IntOffset(x.coerceIn(0, (windowSize.width - popupContentSize.width).coerceAtLeast(0)),
            (button.center.y.toInt() - popupContentSize.height / 3).coerceIn(0, (windowSize.height - popupContentSize.height).coerceAtLeast(0)))
    }
}

private enum class TableGlyph { Plus, Join, File, Close }

@Composable
private fun TableIcon(glyph: TableGlyph, color: Color, modifier: Modifier = Modifier.size(20.dp)) {
    Canvas(modifier) {
        val u = size.minDimension / 20f
        fun line(x: Int, y: Int, endX: Int, endY: Int) =
            drawLine(color, Offset(x * u, y * u), Offset(endX * u, endY * u), 1.8f * u, StrokeCap.Round)
        when (glyph) {
            TableGlyph.Plus -> { line(5, 10, 15, 10); line(10, 5, 10, 15) }
            TableGlyph.Join -> { line(4, 4, 15, 15); line(6, 15, 15, 15); line(15, 6, 15, 15) }
            TableGlyph.File -> {
                val page = Path().apply {
                    moveTo(4 * u, 2 * u)
                    lineTo(11.5f * u, 2 * u)
                    lineTo(16 * u, 6.5f * u)
                    lineTo(16 * u, 18 * u)
                    lineTo(4 * u, 18 * u)
                    close()
                    moveTo(11.5f * u, 2 * u)
                    lineTo(11.5f * u, 6.5f * u)
                    lineTo(16 * u, 6.5f * u)
                    moveTo(7 * u, 13 * u)
                    lineTo(12 * u, 13 * u)
                }
                drawPath(page, color, style = Stroke(1.6f * u, cap = StrokeCap.Round, join = StrokeJoin.Round))
            }
            TableGlyph.Close -> { line(5, 5, 15, 15); line(15, 5, 5, 15) }
        }
    }
}

@Composable
private fun tableActionColor(): Color {
    val colors = roundtableColors
    return if (colors.bg.luminance() > .5f) lerp(colors.accent, colors.ink, .34f) else colors.accent
}

@Composable
internal fun SidebarAddTable(selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val colors = roundtableColors
    val interaction = remember { androidx.compose.foundation.interaction.MutableInteractionSource() }
    val fill = when {
        selected -> colors.accent.copy(alpha = .10f)
        interaction.isHovered() -> colors.ink(4)
        else -> Color.Transparent
    }
    val ink = if (selected) tableActionColor() else colors.ink
    Row(modifier.fillMaxWidth().height(sidebarRowHeight).background(fill)
        .hairline(colors.ink(15), top = true, bottom = true)
        .rtSelectable(selected, onClick, interactionSource = interaction, testTag = "sidebar_new_table")
        .padding(horizontal = SidebarInset), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween) {
        Text("Add table", style = RoundtableType.rowName14, color = ink)
        TableIcon(TableGlyph.Plus, if (selected) ink else colors.ink(65), Modifier.size(16.dp))
    }
}

@Composable
internal fun AddTableLink(onClick: () -> Unit, tag: String, modifier: Modifier = Modifier) {
    val accent = tableActionColor()
    Row(modifier.fillMaxWidth().rtClickable(onClick, testTag = tag).heightIn(min = 46.dp).padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        TableIcon(TableGlyph.Plus, accent, Modifier.size(18.dp))
        Text("Add table", style = RoundtableType.rowName15, color = accent)
    }
}

@Composable
private fun AddTableChoices(onAction: (RoundtableAction) -> Unit) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp)) {
        EntryRow(TableGlyph.Plus, "Start a table", "Create a wallet and invite members.", "tables_new") {
            onAction(RoundtableAction.StartTable)
        }
        EntryRow(TableGlyph.Join, "Join a table", "Open an invitation from a member.", "tables_join") {
            onAction(RoundtableAction.JoinTable)
        }
        EntryRow(TableGlyph.File, "Open recovery file…", "Use your .table file and seed phrase.", "tables_restore") {
            onAction(RoundtableAction.OpenRestore)
            onAction(RoundtableAction.PickRestoreFile)
        }
    }
}

@Composable
private fun EntryRow(glyph: TableGlyph, title: String, detail: String, tag: String, click: () -> Unit) {
    val colors = roundtableColors
    Row(Modifier.fillMaxWidth().hairline(colors.ink(15), top = true, bottom = false)
        .rtClickable(click, testTag = tag).heightIn(min = 92.dp).padding(vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(40.dp).background(colors.ink(5), RoundedCornerShape(10.dp)), contentAlignment = Alignment.Center) {
            TableIcon(glyph, colors.ink(90))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = RoundtableType.rowName16, color = colors.ink)
            Text(detail, style = RoundtableType.bodySub14, color = colors.ink(65))
        }
        TableSwitcherChevron(colors.ink(60), Modifier.rotate(-90f))
    }
}

@Composable
internal fun SavedTableLoadSheet(table: RoundtableSavedTableFile, draft: RoundtableRestoreDraft,
    workspace: RoundtableWorkspaceUiState, message: String?, onAction: (RoundtableAction) -> Unit) {
    val browser = LocalBrowserViewLayers.current != null
    val close = { onAction(if (browser) RoundtableAction.ClearMatchedRestoreFile(table.tableId, table.revision) else RoundtableAction.CancelRestore) }
    val slots = workspace.memberLimit - workspace.occupiedMemberSlots
    Sheet(onDismiss = close, scrimColor = roundtableColors.sheetScrim, dismissOnScrim = !draft.saving, testTag = "load_saved_table") {
        Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp)) {
            MenuHeading(if (table.loaded) "Open ${table.name}?" else "Load ${table.name}?", close,
                !draft.saving, titleTag = "restore_headline")
            Column(Modifier.fillMaxWidth().hairline(roundtableColors.ink(15), top = true, bottom = false).padding(vertical = 14.dp)) {
                draft.fileName?.let { Text(it, style = RoundtableType.bodySub14, color = roundtableColors.ink(75)) }
            }
            val scheme = when (table.walletType) {
                RoundtableWalletType.FROST -> "FROST"
                RoundtableWalletType.MUSIG2 -> "MuSig2"
                RoundtableWalletType.SCRIPT_MULTISIG -> "Script multisig"
                null -> null
            }
            if (table.threshold != null && table.members != null && scheme != null)
                Text("${table.threshold} of ${table.members} · $scheme", style = RoundtableType.bodySub14, color = roundtableColors.ink(65))
            if (table.walletType == RoundtableWalletType.FROST) table.localSeat?.let {
                Text("Your seat on this device: $it", style = RoundtableType.bodySub14, color = roundtableColors.ink(65))
            }
            if (!table.loaded) Text(if (slots == 1) "1 slot available on this device." else "${slots.coerceAtLeast(0)} slots available on this device.",
                style = RoundtableType.bodySub14, color = roundtableColors.ink(65))
            message?.let { Text(it, style = RoundtableType.bodySub14, color = roundtableColors.dead) }
            Row(Modifier.fillMaxWidth().padding(vertical = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SecondaryPill("Cancel", close, modifier = Modifier.weight(1f), height = 48, enabled = !draft.saving, testTag = "cancel_reload")
                val full = !table.loaded && slots <= 0
                PrimaryPill(when { draft.saving -> "Opening…"; full -> "Make room"; table.loaded -> "Open wallet"; else -> "Load table" },
                    { onAction(if (full) RoundtableAction.OpenTableMenu(RoundtableTableMenu.MakeRoom) else RoundtableAction.SubmitRestore) },
                    modifier = Modifier.weight(1.6f), height = 48, enabled = !draft.saving, testTag = "restore_submit")
            }
        }
    }
}

@Composable
private fun MenuHeading(title: String, close: () -> Unit, enabled: Boolean, titleTag: String? = null) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(title, style = RoundtableType.title26.copy(fontSize = 22.sp), color = roundtableColors.ink,
            modifier = Modifier.weight(1f).then(if (titleTag != null) Modifier.testTag(titleTag) else Modifier))
        Box(Modifier.size(44.dp).rtClickable(close, enabled = enabled, contentDescription = "Close",
            testTag = "close_table_menu"), contentAlignment = Alignment.CenterEnd) {
            TableIcon(TableGlyph.Close, roundtableColors.ink(70))
        }
    }
}

@Composable
private fun ChoiceRow(title: String, detail: String?, tag: String, enabled: Boolean = true, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().rtClickable(onClick, enabled = enabled, testTag = tag)
        .heightIn(min = 48.dp).padding(horizontal = 20.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.Center) {
        Text(title, style = RoundtableType.rowName15, color = roundtableColors.ink(if (enabled) 100 else 55))
        detail?.let { Text(it, style = RoundtableType.bodySub13, color = roundtableColors.ink(60)) }
    }
}

private fun RoundtableSnapshot.isOngoingSetup(): Boolean =
    this is RoundtableSnapshot.CreatorFormation || this is RoundtableSnapshot.Joining || this is RoundtableSnapshot.SetupPending

private fun unavailable(row: RoundtableTableSummary): String? {
    val wallet = row.snapshot as? RoundtableSnapshot.Wallet ?: return "Finish opening or setting up this table."
    if (wallet.storagePending || wallet.requiresReopen) return "Waiting for the local wallet store."
    if (wallet.pendingWork.broadcast) return "Finishing a payment."

    return null
}

@Composable
fun TableManagementMenu(workspace: RoundtableWorkspaceUiState, onAction: (RoundtableAction) -> Unit) {
    val menu = workspace.activeMenu ?: return
    val close = { onAction(RoundtableAction.CloseTableMenu) }
    val row = (menu as? RoundtableTableMenu.Unload)?.let { target ->
        workspace.tables.firstOrNull { it.id == target.tableId && it.loadRevision == target.revision }
    }
    val title = when (menu) {
        RoundtableTableMenu.Switch -> "Switch table"
        RoundtableTableMenu.Add -> "Add table"
        RoundtableTableMenu.MakeRoom -> "Make room for a table"
        is RoundtableTableMenu.Attention -> "Needs your attention"
        is RoundtableTableMenu.Unload -> if (workspace.unloading) "Unloading table…" else row?.let { "Unload ${tableRowFacts(it).name}?" } ?: "Table unavailable"
    }
    val content: @Composable () -> Unit = {
        Column {
            Box(Modifier.fillMaxWidth().padding(horizontal = 20.dp)) { MenuHeading(title, close, !workspace.unloading) }
            workspace.menuMessage?.let { Text(it, style = RoundtableType.bodySub14, color = roundtableColors.dead,
                modifier = Modifier.padding(horizontal = 20.dp).testTag("table_menu_error")) }
            when (menu) {
                RoundtableTableMenu.Switch -> {
                    Text("${workspace.occupiedMemberSlots} of ${workspace.memberLimit} loaded", style = RoundtableType.bodySub13,
                        color = roundtableColors.ink(55), modifier = Modifier.padding(horizontal = 20.dp))
                    workspace.tables.forEach { TableCollectionRow(it, onAction, compact = true) }
                    AddTableLink({ onAction(RoundtableAction.OpenTableMenu(RoundtableTableMenu.Add)) }, "switcher_add_table",
                        Modifier.padding(horizontal = 12.dp))
                    if (LocalDeveloperLogAvailable.current) ChoiceRow("Dev logs", null, "switcher_developer_log") {
                        onAction(RoundtableAction.DeveloperLog(RoundtableDeveloperLogCommand.Open))
                    }
                }
                is RoundtableTableMenu.Attention -> {
                    val rows = workspace.tables.filter { it.id == menu.tableId }

                    val proposals = tableAttention(rows)

                    proposals.forEach { AttentionCard(it, onAction) }
                    if (proposals.isEmpty()) Text("This table is up to date.",
                        style = RoundtableType.bodySub14, color = roundtableColors.ink(65), modifier = Modifier.padding(20.dp))
                }
                RoundtableTableMenu.Add -> AddTableChoices(onAction)
                RoundtableTableMenu.MakeRoom -> {
                    val needed = (workspace.occupiedMemberSlots - workspace.memberLimit + 1).coerceAtLeast(0)
                    val occupied = workspace.tables.filter { it.occupied }
                    val onlySetups = occupied.isNotEmpty() && occupied.all { it.snapshot.isOngoingSetup() }
                    Text(when {
                        needed == 0 -> "A slot is available."
                        onlySetups -> "All ${occupied.size} loaded tables are in setup. To free a slot, finish a setup and unload its wallet."
                        occupied.none { unavailable(it) == null } -> "All slots are in use. A table must finish its current work before you can unload it."
                        needed == 1 -> "All ${workspace.memberLimit} slots are in use. Choose a table to unload."
                        else -> "${workspace.occupiedMemberSlots} loaded · limit ${workspace.memberLimit}. Unload $needed tables to add another."
                    }, style = RoundtableType.bodySub14, color = roundtableColors.ink(65), modifier = Modifier.padding(horizontal = 20.dp))
                    if (needed == 0) ChoiceRow("Add table", null, "room_add_table") { onAction(RoundtableAction.OpenTableMenu(RoundtableTableMenu.Add)) }
                    occupied.forEach { item ->
                        val facts = tableRowFacts(item)
                        if (item.snapshot.isOngoingSetup()) {
                            ChoiceRow(facts.name, "View setup", "room_${item.id}") { onAction(RoundtableAction.SelectTable(item.id)) }
                        } else {
                            val reason = unavailable(item)
                            ChoiceRow(facts.name, reason ?: facts.quorum, "room_${item.id}", reason == null) {
                                onAction(RoundtableAction.OpenTableMenu(RoundtableTableMenu.Unload(item.id, item.loadRevision)))
                            }
                        }
                    }
                }
                is RoundtableTableMenu.Unload -> if (row != null) {
                    val reason = unavailable(row)
                    if (reason != null) Text(reason, style = RoundtableType.bodySub14, color = roundtableColors.ink(65),
                        modifier = Modifier.padding(horizontal = 20.dp))
                    else if (!row.recoveryFileVerified) {
                        ChoiceRow("Save recovery file", "Save and verify a copy before unloading this table.", "unload_save_file") {
                            onAction(RoundtableAction.SaveRecoveryForUnload(row.id, row.loadRevision))
                        }
                    } else {
                        Text("${tableRowFacts(row).name} will stop syncing on this device. You keep your seat. Open its .table recovery file to load it here again.",
                            style = RoundtableType.bodySub14, color = roundtableColors.ink(65), modifier = Modifier.padding(horizontal = 20.dp))
                        Row(Modifier.fillMaxWidth().padding(16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SecondaryPill("Cancel", close, modifier = Modifier.weight(1f), height = 48, enabled = !workspace.unloading, testTag = "cancel_unload")
                            SecondaryPill(if (workspace.unloading) "Unloading…" else "Unload ${tableRowFacts(row).name}",
                                { onAction(RoundtableAction.ConfirmUnload(row.id, row.loadRevision)) },
                                modifier = Modifier.weight(1.8f), danger = true, filled = true, height = 48, horizontalPadding = 12.dp, enabled = !workspace.unloading, testTag = "confirm_unload")
                        }
                    }
                }
            }
        }
    }
    val anchor = LocalAddTableAnchor.current?.value
    if (menu == RoundtableTableMenu.Add && LocalRoundtableLayout.current == RoundtableLayout.WIDE && anchor != null) {
        Popup(remember(anchor) { AddTablePosition(anchor) }, onDismissRequest = close,
            properties = PopupProperties(focusable = true)) {
            val shape = RoundedCornerShape(16.dp)
            Box(Modifier.width(352.dp).heightIn(max = 480.dp).background(roundtableColors.panel, shape)
                .border(1.dp, roundtableColors.ink(14), shape).padding(vertical = 12.dp)
                .dismissOnEscape(close).testTag("table_management").verticalScroll(rememberScrollState())) { content() }
        }
    } else Sheet(onDismiss = close, scrimColor = roundtableColors.sheetScrim, testTag = "table_management", dismissOnScrim = !workspace.unloading) { content() }

}
