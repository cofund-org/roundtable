/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableRestoreDraft
import org.roundtable.RoundtableSavedTableFile
import org.roundtable.RoundtableTableMenu
import org.roundtable.RoundtableWalletType
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.RelayTextArea
import org.roundtable.ui.components.ScreenHeader
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.SmallPill
import org.roundtable.ui.components.TextPill
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hairlineColor
import org.roundtable.ui.shell.ContentColumn
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.forSymbols
import org.roundtable.ui.theme.roundtableColors

object RestoreCopy {
    const val Headline = "Open or restore a table"
    const val Body = "Choose your table file. If your seat is saved on this device, you can open the table. Otherwise, you’ll need your recovery phrase."
    const val FileTitle = RecoveryKitCopy.FileTitle
    const val FileEmpty = "From your recovery kit."
    const val Choose = "Choose file"
    const val Change = "Change file"
    const val RestoreHeadline = "Restore your seat"
    const val RestoreBody = "Enter the recovery phrase for your seat."
    const val KeyTitle = RecoveryKitCopy.KeyTitle
    const val KeyBody = "The words stay on this device."
    const val WordsPlaceholder = "Enter your words in order"
    const val Submit = "Restore table"
    const val FrostNote = "For FROST, you can use any member’s valid table file with your own recovery phrase."
}

/** A matching local seat can reopen directly. Only a backup restore needs words. */
@Composable
fun RestoreScreen(
    draft: RoundtableRestoreDraft,
    onAction: (RoundtableAction) -> Unit,
    network: String,
    message: String? = null,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val savedTable = draft.savedTable
    val back = {
        onAction(if (savedTable == null) RoundtableAction.BackToWelcome
            else RoundtableAction.ClearMatchedRestoreFile(savedTable.tableId, savedTable.revision))
    }

    Box(
        Modifier.fillMaxSize().background(colors.bg)
            .verticalScroll(rememberScrollState()).testTag("restore_table"),
    ) {
        ContentColumn(
            width = 560.dp,
            modifier = Modifier.statusBarsPadding().navigationBarsPadding()
                .padding(start = 24.dp, end = 24.dp, top = if (wide) 48.dp else 14.dp, bottom = 40.dp),
        ) {
            if (wide) {
                BackLink(onClick = back, enabled = !draft.saving,
                    testTag = "back_to_welcome", contentDescription = "Back")
            } else {
                ScreenHeader(onBack = back, backEnabled = !draft.saving, netLabel = network,
                    backTestTag = "back_to_welcome")
            }
            if (savedTable == null) {
                RestoreBody(wide, draft, onAction, message)
            } else {
                OpenSavedTable(wide, savedTable, draft, onAction, message)
            }
        }
    }
}

@Composable
private fun RestoreBody(
    wide: Boolean,
    draft: RoundtableRestoreDraft,
    onAction: (RoundtableAction) -> Unit,
    message: String?,
) {
    val colors = roundtableColors
    val needsPhrase = draft.hasFile && !draft.identifyingFile
    Spacer(Modifier.height(if (wide) 24.dp else 20.dp))
    ScreenTitle(
        text = if (needsPhrase) RestoreCopy.RestoreHeadline else RestoreCopy.Headline,
        bodySub = if (needsPhrase) RestoreCopy.RestoreBody else RestoreCopy.Body,
        bodySubStyle = if (wide) RoundtableType.body16 else RoundtableType.bodySub14,
        style = RoundtableType.displayTitle(if (wide) RoundtableType.title38 else RoundtableType.title32),
        heading = true,
        testTag = "restore_headline",
    )
    RestoreError(message)

    Spacer(Modifier.height(if (wide) 28.dp else 24.dp))
    RestoreFileRow(draft, onChoose = { onAction(RoundtableAction.PickRestoreFile) })
    if (!needsPhrase) return

    Spacer(Modifier.height(22.dp))
    RestoreWordsField(draft, onWords = { onAction(RoundtableAction.EditRestoreWords(it)) })
    Spacer(Modifier.height(22.dp))
    PrimaryPill(
        label = if (draft.saving) "Restoring…" else RestoreCopy.Submit,
        onClick = { onAction(RoundtableAction.SubmitRestore) },
        enabled = draft.canRestore,
        testTag = "restore_submit",
        height = 52,
        modifier = if (wide) Modifier.width(210.dp) else Modifier.fillMaxWidth(),
    )
    Spacer(Modifier.height(14.dp))
    Text(RestoreCopy.FrostNote, style = RoundtableType.footnote13, color = colors.ink(65))
}

@Composable
private fun OpenSavedTable(
    wide: Boolean,
    table: RoundtableSavedTableFile,
    draft: RoundtableRestoreDraft,
    onAction: (RoundtableAction) -> Unit,
    message: String?,
) {
    val workspace = LocalRoundtableWorkspace.current
    val full = !table.loaded && workspace.occupiedMemberSlots >= workspace.memberLimit
    Spacer(Modifier.height(if (wide) 24.dp else 20.dp))
    ScreenTitle(
        text = "Open ${table.name}",
        bodySub = "Your seat is saved on this device.",
        bodySubStyle = if (wide) RoundtableType.body16 else RoundtableType.bodySub14,
        style = RoundtableType.displayTitle(if (wide) RoundtableType.title38 else RoundtableType.title32),
        heading = true,
        testTag = "restore_headline",
    )
    RestoreError(message)
    Spacer(Modifier.height(if (wide) 28.dp else 24.dp))
    val scheme = when (table.walletType) {
        RoundtableWalletType.FROST -> "Taproot · FROST"
        RoundtableWalletType.MUSIG2 -> "Taproot · MuSig2"
        RoundtableWalletType.SCRIPT_MULTISIG -> "Script multisig"
        RoundtableWalletType.POST_QUANTUM -> "Post-quantum · P2MR"
        null -> null
    }
    Column(Modifier.fillMaxWidth().hairline(hairlineColor(), top = false, bottom = true)) {
        scheme?.let { SavedTableDetail("Wallet type", it) }
        if (table.threshold != null && table.members != null) {
            SavedTableDetail("Spending policy", "${table.threshold} of ${table.members}")
        }
        table.localSeat?.let { SavedTableDetail("Your seat", "Seat $it") }
    }

    if (full) {
        Spacer(Modifier.height(12.dp))
        Text("Make room to open this table.", style = RoundtableType.bodySub14, color = roundtableColors.ink(65))
    }
    Spacer(Modifier.height(22.dp))
    PrimaryPill(
        label = when {
            draft.saving -> "Opening…"
            full -> "Make room"
            else -> "Open table"
        },
        onClick = { onAction(if (full) RoundtableAction.OpenTableMenu(RoundtableTableMenu.MakeRoom) else RoundtableAction.SubmitRestore) },
        enabled = draft.canRestore,
        testTag = "restore_submit",
        trailingArrow = !draft.saving && !full,
        height = 52,
        modifier = if (wide) Modifier.width(210.dp) else Modifier.fillMaxWidth(),
    )
}

@Composable
private fun SavedTableDetail(label: String, value: String) {
    val colors = roundtableColors
    Row(
        Modifier.fillMaxWidth().hairline(hairlineColor(), top = true, bottom = false).padding(vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(label, Modifier.weight(1f), style = RoundtableType.bodySub14, color = colors.ink(65))
        Text(value, style = RoundtableType.rowName14, color = colors.ink)
    }
}

@Composable
private fun RestoreError(message: String?) {
    if (message != null) {
        Spacer(Modifier.height(14.dp))
        Text(message, style = RoundtableType.bodySub13, color = roundtableColors.dead,
            modifier = Modifier.testTag("command_error"))
    }
}

@Composable
private fun RestoreFileRow(draft: RoundtableRestoreDraft, onChoose: () -> Unit) {
    val colors = roundtableColors
    val ready = draft.hasFile && !draft.identifyingFile
    Row(
        Modifier.fillMaxWidth().hairline(hairlineColor(), top = true, bottom = true).padding(vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier.size(36.dp).background(
                if (ready) colors.good.copy(alpha = .12f) else colors.ink(5),
                RoundedCornerShape(9.dp),
            ),
            contentAlignment = Alignment.Center,
        ) {
            if (ready) Text("✓", style = RoundtableType.rowName16.forSymbols(), color = colors.good)
            else TableFileIcon(colors.ink)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(RestoreCopy.FileTitle, style = RoundtableType.rowName15, color = colors.ink)
            Spacer(Modifier.height(3.dp))
            if (draft.hasFile) {
                Text(draft.fileName.orEmpty(), style = RoundtableType.monoValue13, color = colors.ink(65),
                    maxLines = 2, overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.testTag("restore_file_name"))
            } else {
                Text(RestoreCopy.FileEmpty, style = RoundtableType.bodySub13, color = colors.ink(65))
            }
        }
        Spacer(Modifier.width(8.dp))
        when {
            draft.identifyingFile -> Text("Checking file…", style = RoundtableType.footnote12, color = colors.ink(65))
            ready -> TextPill(RestoreCopy.Change, onChoose, enabled = !draft.saving,
                height = 44, testTag = "restore_change_file")
            else -> SmallPill(RestoreCopy.Choose, onChoose, enabled = !draft.saving,
                horizontalPadding = 12.dp, testTag = "restore_choose_file")
        }
    }
}

@Composable
private fun RestoreWordsField(draft: RoundtableRestoreDraft, onWords: (String) -> Unit) {
    val colors = roundtableColors
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(RestoreCopy.KeyTitle, style = RoundtableType.rowName15, color = colors.ink, modifier = Modifier.weight(1f))
        if (draft.wordCount > 0) {
            Text(
                "${draft.wordCount} of ${if (draft.wordCount > 12) 24 else 12}",
                style = RoundtableType.kicker10,
                color = if (draft.wordCount == 12 || draft.wordCount == 24) colors.good else colors.ink(65),
                modifier = Modifier.testTag("restore_word_count"),
            )
        }
    }
    Spacer(Modifier.height(4.dp))
    Text(RestoreCopy.KeyBody, style = RoundtableType.bodySub13, color = colors.ink(65))
    Spacer(Modifier.height(12.dp))
    RelayTextArea(
        value = draft.words,
        onValueChange = onWords,
        placeholder = RestoreCopy.WordsPlaceholder,
        enabled = !draft.saving,
        testTag = "restore_words",
        modifier = Modifier.semantics { contentDescription = RestoreCopy.KeyTitle },
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Ascii,
        ),
    )
}
