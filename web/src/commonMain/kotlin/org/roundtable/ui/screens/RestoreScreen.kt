/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.isSpecified
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableRestoreDraft

import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.RelayTextArea
import org.roundtable.ui.components.ScreenHeader
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.SmallPill
import org.roundtable.ui.components.SmallPillVariant
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hairlineColor
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.shell.ContentColumn
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.forSymbols
import org.roundtable.ui.theme.roundtableColors

/** Every literal on the restore screen, so a copy change is a test change. */
object RestoreCopy {
    const val Kicker: String = "Restore a table"
    const val Headline: String = "Bring a table back."
    const val Body: String =
        "Use your recovery phrase and the RoundTable recovery file. For FROST, any member’s valid copy works; your phrase alone cannot restore the table."
    const val FileTitle: String = "The RoundTable file"
    const val FileEmpty: String = "A .table file you saved when the table formed."
    const val Choose: String = "Choose"
    const val ChooseDescription: String = "Choose a RoundTable recovery file"
    const val KeyTitle: String = "Your key"
    const val KeyBody: String =
        "The twelve recovery words for your seat. They never leave this device."

    const val WordsPlaceholder: String = "ridge gasp velvet …"
    const val Submit: String = "Restore table"
    const val Footer: String =
        "Restoring recovers your table identity and wallet key, then checks wallet activity. Other members do not need to be online to recover from a valid FROST file. ${RecoveryKitCopy.FrostMissingFileNote}"

    val All: List<String> = listOf(
        Kicker, Headline, Body, FileTitle, FileEmpty, Choose, ChooseDescription,
        KeyTitle, KeyBody, WordsPlaceholder, Submit, Footer,
    )
}

/** HTML 1916: the wide frame is one centred 560 px column. */
private val RestoreColumnWidth: Dp = 560.dp

/**
 * Welcome Restore: pick a `.table` recovery file, then the twelve-word software
 * phrase. Words stay on the host draft.
 */
@Composable
fun RestoreScreen(
    draft: RoundtableRestoreDraft,
    onAction: (RoundtableAction) -> Unit,
    network: String,
    message: String? = null,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val back = { onAction(RoundtableAction.BackToWelcome) }

    Box(
        Modifier
            .fillMaxSize()
            .background(colors.bg)
            .testTag("restore_table"),
    ) {
        if (wide) {
            Box(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                ContentColumn(
                    width = RestoreColumnWidth,
                    modifier = Modifier.padding(top = 56.dp, bottom = 72.dp),
                ) {
                    BackLink(
                        onClick = back,
                        testTag = "back_to_welcome",
                        contentDescription = "Back to welcome screen",
                    )
                    RestoreBody(wide = true, draft = draft, onAction = onAction, message = message)
                }
            }
        } else {
            BoxWithConstraints(Modifier.fillMaxSize()) {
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
                    ScreenHeader(
                        onBack = back,
                        backTestTag = "back_to_welcome",
                        backContentDescription = "Back to welcome screen",
                        netLabel = network,
                    )
                    RestoreBody(wide = false, draft = draft, onAction = onAction, message = message)
                }
            }
        }
    }
}

@Composable
private fun ColumnScope.RestoreBody(
    wide: Boolean,
    draft: RoundtableRestoreDraft,
    onAction: (RoundtableAction) -> Unit,
    message: String?,
) {
    val colors = roundtableColors
    Spacer(Modifier.height(if (wide) 32.dp else 14.dp))
    if (draft.identifyingFile) {
        Text("Opening recovery file…", style = RoundtableType.bodySub14, color = colors.ink(65))
        return
    }
    Kicker(text = RestoreCopy.Kicker, testTag = "restore_kicker")
    Spacer(Modifier.height(if (wide) 14.dp else 12.dp))
    ScreenTitle(
        text = RestoreCopy.Headline,
        style = if (wide) RoundtableType.title38 else null,
        heading = true,
    )
    Spacer(Modifier.height(if (wide) 12.dp else 10.dp))
    Text(
        text = RestoreCopy.Body,
        style = if (wide) RoundtableType.body16 else RoundtableType.bodySub13,
        color = colors.ink(55),
    )
    if (message != null) {
        Spacer(Modifier.height(14.dp))
        Text(
            text = message,
            style = RoundtableType.bodySub13,
            color = colors.dead,
            modifier = Modifier.testTag("command_error"),
        )
    }
    Spacer(Modifier.height(if (wide) 36.dp else 30.dp))
    RestoreFileStep(wide = wide, draft = draft, onChoose = { onAction(RoundtableAction.PickRestoreFile) })
    RestoreWordsStep(wide = wide, draft = draft, onWords = { onAction(RoundtableAction.EditRestoreWords(it)) })

    if (wide) {
        Spacer(Modifier.height(36.dp))
        PrimaryPill(
            label = RestoreCopy.Submit,
            onClick = { onAction(RoundtableAction.SubmitRestore) },
            enabled = draft.canRestore,
            testTag = "restore_submit",
            height = 58,
            modifier = Modifier.width(260.dp),
        )
        Spacer(Modifier.height(14.dp))
        Text(
            text = RestoreCopy.Footer,
            style = RoundtableType.footnote13,
            color = colors.ink(32),
            modifier = Modifier.widthIn(max = 440.dp).testTag("restore_footer"),
        )
    } else {
        Spacer(Modifier.height(26.dp))
        Spacer(Modifier.weight(1f))
        PrimaryPill(
            label = RestoreCopy.Submit,
            onClick = { onAction(RoundtableAction.SubmitRestore) },
            enabled = draft.canRestore,
            testTag = "restore_submit",
        )
        Spacer(Modifier.height(12.dp))
        Text(
            text = RestoreCopy.Footer,
            style = RoundtableType.footnote12,
            color = colors.ink(32),
            modifier = Modifier.testTag("restore_footer"),
        )
    }
}

@Composable
private fun RestoreFileStep(wide: Boolean, draft: RoundtableRestoreDraft, onChoose: () -> Unit) {
    val colors = roundtableColors
    val picked = draft.hasFile
    Column(
        Modifier
            .fillMaxWidth()
            .hairline(hairlineColor(), top = true, bottom = true)
            .padding(vertical = if (wide) 20.dp else 16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            RestoreStepMark(done = picked, label = "1")
            Spacer(Modifier.width(if (wide) 16.dp else 14.dp))
            Column(Modifier.weight(1f)) {
                Text(text = RestoreCopy.FileTitle, style = if (wide) RoundtableType.textPill17 else RoundtableType.textPill16, color = colors.ink)
                if (picked) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = draft.fileName.orEmpty(),
                        style = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue14,
                        color = colors.ink,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.testTag("restore_file_name"),
                    )
                    draft.fileMeta?.let { meta ->
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = meta,
                            style = if (wide) RoundtableType.footnote12 else RoundtableType.footnote11,
                            color = colors.accent,
                            modifier = Modifier.testTag("restore_file_meta"),
                        )
                    }
                } else {
                    Spacer(Modifier.height(5.dp))
                    Text(
                        text = RestoreCopy.FileEmpty,
                        style = if (wide) RoundtableType.bodySub13 else RoundtableType.footnote12,
                        color = colors.ink(45),
                    )
                }
            }
            if (!picked) {
                Spacer(Modifier.width(12.dp))
                SmallPill(
                    label = RestoreCopy.Choose,
                    onClick = onChoose,
                    variant = SmallPillVariant.OUTLINE,
                    testTag = "restore_choose_file",
                    contentDescription = RestoreCopy.ChooseDescription,
                    icon = { RestoreFolderGlyph(size = 19.dp) },
                )
            }
        }
    }
}

@Composable
private fun RestoreWordsStep(
    wide: Boolean,
    draft: RoundtableRestoreDraft,
    onWords: (String) -> Unit,
) {
    val colors = roundtableColors
    val complete = draft.wordCount == 12 || draft.wordCount == 24
    Column(
        Modifier
            .fillMaxWidth()
            .hairline(hairlineColor(), top = false, bottom = true)
            .padding(vertical = if (wide) 20.dp else 16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            RestoreStepMark(done = complete, label = "2")
            Spacer(Modifier.width(if (wide) 16.dp else 14.dp))
            Column(Modifier.weight(1f)) {
                Text(text = RestoreCopy.KeyTitle, style = if (wide) RoundtableType.textPill17 else RoundtableType.textPill16, color = colors.ink)
                Spacer(Modifier.height(5.dp))
                Text(
                    text = RestoreCopy.KeyBody,
                    style = if (wide) RoundtableType.bodySub13 else RoundtableType.footnote12,
                    color = colors.ink(45),
                )
            }
            Text(
                text = if (draft.wordCount > 12) "${draft.wordCount} of 24" else "${draft.wordCount} of 12",
                style = RoundtableType.kicker10,
                color = if (complete) colors.good else colors.ink(32),
                modifier = Modifier.testTag("restore_word_count"),
            )
        }
        Spacer(Modifier.height(14.dp))
        RelayTextArea(
            value = draft.words,
            onValueChange = { if (!draft.saving) onWords(it) },
            placeholder = RestoreCopy.WordsPlaceholder,
            enabled = !draft.saving,
            testTag = "restore_words",
            minLines = 3,
            maxLines = 5,
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.None,
                autoCorrectEnabled = false,
                keyboardType = KeyboardType.Ascii,
            ),
            modifier = Modifier.padding(start = if (wide) 30.dp else 28.dp),
        )
    }
}

@Composable
private fun RestoreStepMark(done: Boolean, label: String) {
    val colors = roundtableColors
    Text(
        text = if (done) "✓" else label,
        // JetBrains Mono has no ✓, so the tick is set in Inter; the step number stays mono.
        style = if (done) RoundtableType.kicker10.forSymbols() else RoundtableType.kicker10,
        color = if (done) colors.good else colors.ink(32),
        modifier = Modifier.width(14.dp),
    )
}

@Composable
private fun RestoreFolderGlyph(size: Dp) {
    val color = roundtableColors.ink
    Canvas(Modifier.size(size)) {
        val u = this.size.width / 20f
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
        drawPath(path, color, style = Stroke(width = 1.5f * u, join = StrokeJoin.Round))
    }
}
