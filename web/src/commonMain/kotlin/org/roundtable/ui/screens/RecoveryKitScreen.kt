/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.*
import org.roundtable.ui.shell.*
import org.roundtable.ui.theme.*

/** Recovery wording shared by the Members page, the phrase sheet and restore. */
object RecoveryKitCopy {
    const val KeyTitle: String = "Recovery phrase"
    const val Reveal: String = "Reveal"
    const val PaperNote: String = "Paper or metal. Never a photo."
    const val FileTitle: String = "Table file (.table)"
    const val SaveFile: String = "Save file"
    const val FrostMissingFileNote: String = "If this device is lost and no valid recovery file remains, this setup cannot be restored. If enough members can still sign, move funds to a new wallet."
    const val CopyDescriptor: String = "Copy descriptors"
    const val SettingsKicker: String = KeyTitle
    const val SettingsTitle: String = "Twelve words"
    const val SettingsClose: String = "Hide words"

    val All: List<String> = listOf(
        KeyTitle, Reveal, PaperNote, FileTitle, SaveFile, FrostMissingFileNote, CopyDescriptor,
        SettingsKicker, SettingsTitle, SettingsClose,
    )
}

/**
 * A FROST setup finishing on this device. It checks its own copy of the recovery information, then
 * the wallet opens. Nobody is asked to back anything up here: the recovery phrase and the table
 * file stay available on the wallet's Members page.
 */
@Composable
fun RecoveryKitScreen(
    kit: RoundtableRecoveryKit,
    onAction: (RoundtableAction) -> Unit,
    message: String? = null,
    network: String = "",
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val workspace = LocalRoundtableWorkspace.current
    val state = recoverySetupPresentation(kit)
    val scroll = rememberScrollState()
    val accent = when (kit.walletType) {
        RoundtableWalletType.MUSIG2 -> colors.musigAccent
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.SCRIPT_MULTISIG -> colors.accent
        RoundtableWalletType.POST_QUANTUM -> colors.postQuantumAccent
    }
    val navigate: (RoundtableAction) -> Unit = { action -> if (!kit.backupBusy) onAction(action) }
    CompositionLocalProvider(LocalFormationRecoveryKit provides kit) {
        Row(Modifier.fillMaxSize().background(colors.bg).testTag("recovery_kit")) {
            if (wide && workspace.supportsMultipleTables && workspace.selectedTableId == kit.tableId) {
                val workspaceAction = LocalWorkspaceAction.current
                val navigation: (RoundtableAction) -> Unit = { if (!kit.backupBusy) workspaceAction(it) }
                CompositionLocalProvider(LocalWorkspaceAction provides navigation) { WorkspaceSidebar(network, navigation) }
            }
            Box(Modifier.weight(1f).fillMaxHeight().verticalScroll(scroll).testTag("recovery_content"), contentAlignment = Alignment.TopCenter) {
                Column(Modifier.padding(horizontal = if (wide) 48.dp else 24.dp)
                    .widthIn(max = 960.dp).fillMaxWidth().statusBarsPadding().navigationBarsPadding()) {
                    Spacer(Modifier.height(if (wide) 24.dp else 12.dp))
                    if (workspace.supportsMultipleTables) {
                        ScreenHeader(onBack = { navigate(RoundtableAction.BackToWelcome) }, backTestTag = "back_to_welcome",
                            backContentDescription = "Back to tables", backEnabled = !kit.backupBusy,
                            netLabel = network.takeIf { !wide })
                    } else if (!wide) ScreenHeader(onBack = null, netLabel = network)
                    Spacer(Modifier.height(if (wide) 28.dp else 16.dp))
                    Text("WALLET SETUP · ${formationProtocolLabel(kit.walletType).uppercase()}", style = RoundtableType.kicker,
                        color = accent, modifier = Modifier.testTag("recovery_kit_formed"))
                    Spacer(Modifier.height(12.dp))
                    Text(kit.tableName, style = RoundtableType.displayTitle(if (wide) RoundtableType.title34 else RoundtableType.title28), color = colors.ink,
                        modifier = Modifier.testTag("recovery_kit_table_name").semantics { heading() })
                    Spacer(Modifier.height(20.dp))
                    FormationSetupSteps(state, kit.walletType)
                    Spacer(Modifier.height(28.dp))
                    Column(Modifier.widthIn(max = 640.dp).fillMaxWidth()) {
                        Text(state.title, style = RoundtableType.displayTitle(if (wide) RoundtableType.title32 else RoundtableType.title26),
                            color = colors.ink, modifier = Modifier.testTag("recovery_kit_title").semantics { heading() })
                        Spacer(Modifier.height(10.dp))
                        Text(state.detail, style = RoundtableType.bodySub13, color = colors.ink(65))
                        Spacer(Modifier.height(16.dp))
                        Text(state.instruction, style = RoundtableType.bodySub13, color = colors.ink(65),
                            modifier = Modifier.testTag("recovery_kit_instruction"))
                        if (message != null) {
                            Spacer(Modifier.height(12.dp))
                            Text(message, style = RoundtableType.bodySub13, color = colors.dead, modifier = Modifier.testTag("command_error"))
                        }
                        if (state.needsAction) {
                            Spacer(Modifier.height(20.dp))
                            PrimaryPill("Try again", { onAction(RoundtableAction.SaveRecoveryFile) },
                                enabled = !kit.backupBusy, testTag = "recovery_kit_retry")
                        }
                    }

                    Spacer(Modifier.height(40.dp))
                }
            }
        }
    }
}

@Composable
internal fun SeedWordGrid(
    words: List<String>,
    revealed: Boolean,
    wide: Boolean,
    modifier: Modifier = Modifier,
    inset: Boolean = true,
) {
    val colors = roundtableColors
    val fontScale = LocalDensity.current.fontScale
    val columns = if (!wide || fontScale > 1.2f) 2 else 3
    val grid = Modifier.then(if (revealed) Modifier else Modifier.blur(6.dp))
    Column(
        modifier
            .fillMaxWidth()
            .then(
                if (inset) Modifier.padding(start = if (wide) 30.dp else 28.dp, top = if (wide) 18.dp else 14.dp)
                else Modifier,
            )
            .then(grid)
            .testTag("recovery_kit_words"),
    ) {
        words.chunked(columns).forEachIndexed { row, group ->
            if (row > 0) Spacer(Modifier.height(if (wide) 10.dp else 8.dp))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                group.forEachIndexed { column, word ->
                    val index = row * columns + column
                    Row(Modifier.weight(1f), verticalAlignment = Alignment.Bottom) {
                        Text(
                            text = (index + 1).toString(),
                            style = if (wide) RoundtableType.footnote11 else RoundtableType.kicker10,
                            color = colors.ink(32),
                            maxLines = 1,
                            softWrap = false,
                            modifier = Modifier.width(22.dp * fontScale),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = if (revealed) word else "••••",
                            style = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
                            color = colors.ink,
                            modifier = Modifier.testTag("recovery_word_${index + 1}"),
                        )
                    }
                }
            }
        }
    }
}

/** Host-owned settings phrase reveal over the Members tab. */
@Composable
internal fun SettingsSeedSheet(
    seed: RoundtableSettingsSeed,
    onAction: (RoundtableAction) -> Unit,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val close = { onAction(RoundtableAction.CloseSettingsSeed) }
    Sheet(onDismiss = close, testTag = "settings_seed") {
        Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp)) {
            Kicker(text = RecoveryKitCopy.SettingsKicker, testTag = "settings_seed_kicker")
            Spacer(Modifier.height(10.dp))
            Text(
                text = RecoveryKitCopy.SettingsTitle,
                style = RoundtableType.displayTitle(RoundtableType.title28),
                color = colors.ink,
                modifier = Modifier.testTag("settings_seed_title").semantics { heading() },
            )
            Spacer(Modifier.height(10.dp))
            Text(RecoveryKitCopy.PaperNote, style = RoundtableType.bodySub13, color = colors.textInk(65))
            Spacer(Modifier.height(18.dp))
            Box(Modifier.fillMaxWidth().border(1.dp, colors.ink(10), RoundedCornerShape(16.dp)).padding(16.dp)) {
                SeedWordGrid(seed.words, revealed = seed.revealed, wide = wide, inset = false)
            }
            Spacer(Modifier.height(18.dp))
            if (!seed.revealed) {
                PrimaryPill(RecoveryKitCopy.Reveal, { onAction(RoundtableAction.ConfirmSettingsSeedReveal) },
                    testTag = "settings_seed_reveal", height = 50)
                Spacer(Modifier.height(8.dp))
            }
            SecondaryPill(if (seed.revealed) RecoveryKitCopy.SettingsClose else "Close", close,
                testTag = "settings_seed_close", height = 50)
        }
    }
}

@Composable
fun VerifyReexportedRecoverySheet(onChooseFile: () -> Unit, onClose: () -> Unit) {
    val colors = roundtableColors
    Sheet(onDismiss = onClose, testTag = "members_recovery_verify") {
        Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp)) {
            Text("Verify the saved table file", style = RoundtableType.displayTitle(RoundtableType.title26),
                color = colors.ink, modifier = Modifier.semantics { heading() })
            Spacer(Modifier.height(12.dp))
            Text("Choose the .table file you just downloaded. RoundTable will check that it can restore your part of this table.",
                style = RoundtableType.bodySub13, color = colors.textInk(65))
            Spacer(Modifier.height(20.dp))
            PrimaryPill("Choose saved file", onChooseFile, testTag = "members_recovery_choose_file", height = 50)
            Spacer(Modifier.height(8.dp))
            SecondaryPill("Cancel", onClose, testTag = "members_recovery_cancel", height = 50)
        }
    }
}
