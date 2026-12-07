/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.*
import org.roundtable.ui.shell.*
import org.roundtable.ui.theme.*

/** The browser can reopen the saved-file picker separately from a download. */
val LocalVerifyDownloadedRecovery = androidx.compose.runtime.staticCompositionLocalOf<(() -> Unit)?> { null }

/** Shared recovery wording also used by the settings and wallet screens. */
object RecoveryKitCopy {
    const val Formed: String = "Formed"
    const val Kicker: String = "Recovery kit"
    const val Title: String = "Two things bring this wallet back"
    const val KeyTitle: String = "Your key"
    const val Reveal: String = "Reveal"
    const val WrittenDown: String = "I wrote them down"
    const val WrittenDone: String = "✓ Written down"
    const val PaperNote: String = "Paper or metal. Never a photo."
    const val FileTitle: String = "The RoundTable file"
    const val SaveFile: String = "Save file"
    const val Saved: String = "✓ Saved"
    const val FileNote: String = "The wallet configuration and connection information. Save it along with your key backup so you can restore this table."
    const val FrostMissingFileNote: String = "If this device is lost and no valid recovery file remains, this setup cannot be restored. If enough members can still sign, move funds to a new wallet."
    const val FrostFileNote: String = "Save this file. RoundTable checks the saved copy automatically. Keep it with your recovery phrase: the phrase alone cannot restore this table. Every member’s file works with your own phrase. Keep the file private."
    const val CopyDescriptor: String = "Copy descriptors"
    const val DescriptorCopied: String = "Copied"
    const val OpenWallet: String = "Open wallet"
    const val SettingsKicker: String = "Your key"
    const val SettingsTitle: String = "Twelve words"
    const val SettingsClose: String = "Hide words"

    val All: List<String> = listOf(
        Formed, Kicker, Title, KeyTitle, Reveal, WrittenDown, WrittenDone, PaperNote,
        FileTitle, SaveFile, Saved, FileNote, CopyDescriptor, DescriptorCopied, OpenWallet,
        SettingsKicker, SettingsTitle, SettingsClose,
    )
}

/** The final setup stage. Host-owned phrase, file verification and opening gates are preserved. */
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
    var details by rememberSaveable(kit.tableId, kit.tableName) { mutableStateOf(false) }
    LaunchedEffect(kit.tableId, kit.keyBackupDone, kit.fileBackupDone) { scroll.scrollTo(0) }
    val accent = when (kit.walletType) {
        RoundtableWalletType.MUSIG2 -> colors.musigAccent
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.SCRIPT_MULTISIG -> colors.accent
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
                        Spacer(Modifier.height(22.dp))
                        RecoveryPhraseStep(kit, wide, onAction)
                        Spacer(Modifier.height(20.dp))
                        RecoveryFileStep(kit, onAction)
                        if (message != null) {
                            Spacer(Modifier.height(12.dp))
                            Text(message, style = RoundtableType.bodySub13, color = colors.dead, modifier = Modifier.testTag("command_error"))
                        }
                        if (kit.keyBackupDone && kit.fileBackupDone) {
                            Spacer(Modifier.height(24.dp))
                            PrimaryPill("Open wallet", { onAction(RoundtableAction.OpenFormedWallet) },
                                enabled = kit.canOpenWallet, testTag = "recovery_kit_open_wallet")
                        } else if (kit.keyBackupDone && kit.walletType != RoundtableWalletType.FROST) {
                            Spacer(Modifier.height(12.dp))
                            TextPill("Open wallet · save file later", { onAction(RoundtableAction.OpenFormedWallet) },
                                enabled = kit.canOpenWallet, testTag = "recovery_kit_open_wallet")
                        }
                        Spacer(Modifier.height(12.dp))
                        TextPill(if (details) "Hide recovery details" else "Recovery details", { details = !details }, testTag = "recovery_details_toggle")
                        if (details) {
                            Text(if (kit.walletType == RoundtableWalletType.FROST)
                                "You can use any member’s table file with your own phrase. Keep the file private."
                            else "The file contains the wallet configuration and connection information. A descriptor can also be used to watch the wallet in compatible software.",
                                style = RoundtableType.footnote12, color = colors.ink(65))
                            if (kit.walletType == RoundtableWalletType.FROST && !kit.frostActivated) {
                                Text("Descriptors will be available when the wallet activates after table file verification.",
                                    style = RoundtableType.footnote12, color = colors.ink(65))
                            } else {
                                Text("Receive descriptor first, change descriptor second. Each is on its own line.",
                                    style = RoundtableType.footnote12, color = colors.ink(65))
                                TextPill(if (kit.descriptorCopied) RecoveryKitCopy.DescriptorCopied else RecoveryKitCopy.CopyDescriptor,
                                    { onAction(RoundtableAction.CopyRecoveryDescriptor) }, testTag = "recovery_kit_copy_descriptor")
                            }
                        }
                    }

                    Spacer(Modifier.height(40.dp))
                }
            }
        }
    }
}

@Composable
private fun RecoveryPhraseStep(kit: RoundtableRecoveryKit, wide: Boolean, onAction: (RoundtableAction) -> Unit) {
    val colors = roundtableColors
    var reviewWords by remember(kit.tableId, kit.tableName) { mutableStateOf(false) }
    val shown = kit.revealed && (!kit.keyBackupDone || reviewWords)
    Column(Modifier.fillMaxWidth().testTag("recovery_phrase_step")) {
        Text(when {

            kit.wordsConfirmed -> "✓  Recovery phrase backed up"
            else -> "1  Back up your recovery phrase"
        }, style = RoundtableType.rowName16, color = colors.ink)
        Spacer(Modifier.height(8.dp))
        if (kit.keyBackupDone && !shown) TextPill("View phrase again", { reviewWords = true; onAction(RoundtableAction.RevealRecoveryWords) },
            testTag = "recovery_kit_reveal")
        else {
            Text("Write the words in order on paper or metal. Keep them private.",
                style = RoundtableType.bodySub13, color = colors.ink(65))
            Spacer(Modifier.height(14.dp))
            if (!shown) PrimaryPill("Show recovery phrase", { onAction(RoundtableAction.RevealRecoveryWords) },
                enabled = kit.words.size == 12 && !kit.backupBusy, testTag = "recovery_kit_reveal")
            else {
                Box(Modifier.fillMaxWidth().border(1.dp, colors.ink(14), RoundedCornerShape(16.dp)).padding(16.dp)) {
                    SeedWordGrid(kit.words, revealed = true, wide = wide, inset = false)
                }
                Spacer(Modifier.height(16.dp))
                if (!kit.wordsConfirmed) PrimaryPill("I wrote down my recovery phrase", {
                    reviewWords = false
                    onAction(RoundtableAction.ConfirmRecoveryWords)
                }, enabled = kit.words.size == 12 && !kit.backupBusy, testTag = "recovery_kit_written")
                else TextPill("Hide phrase", { reviewWords = false }, testTag = "recovery_kit_hide_words")
            }
        }
    }
}

@Composable
private fun RecoveryFileStep(kit: RoundtableRecoveryKit, onAction: (RoundtableAction) -> Unit) {
    val colors = roundtableColors
    Column(Modifier.fillMaxWidth().testTag("recovery_file_step")) {
        Text(when {
            kit.fileBackupDone -> "✓  Table file saved and verified"
            kit.keyBackupDone -> "2  Table file"
            else -> "Next · Save your table file"
        }, style = RoundtableType.rowName16, color = if (kit.keyBackupDone) colors.ink else colors.ink(55))
        if (!kit.keyBackupDone) return@Column
        Spacer(Modifier.height(8.dp))
        Text(kit.fileName, style = RoundtableType.monoValue13, color = colors.ink(65),
            maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.testTag("recovery_kit_file_name"))
        if (!kit.fileBackupDone) {
            Spacer(Modifier.height(10.dp))
            val verifyExisting = LocalVerifyDownloadedRecovery.current
            if (verifyExisting != null || kit.walletType == RoundtableWalletType.FROST) {
                Text(
                    if (verifyExisting != null) "Saved file needs verification."
                    else "Verify the file to open the wallet. Keep it with your phrase.",
                    style = RoundtableType.bodySub13, color = colors.ink(65),
                )
            }
            Spacer(Modifier.height(16.dp))
            if (verifyExisting != null) {
                PrimaryPill("Verify existing file", verifyExisting, enabled = !kit.backupBusy, testTag = "recovery_kit_verify_existing")
                TextPill("Download again", { onAction(RoundtableAction.SaveRecoveryFile) }, enabled = !kit.backupBusy,
                    testTag = "recovery_kit_download_again")
            } else PrimaryPill(when {
                kit.backupBusy -> if (kit.frostBackupState == RoundtableFrostBackupState.VERIFYING) "Checking saved file…" else "Saving file…"
                else -> "Save & verify file"
            }, { onAction(RoundtableAction.SaveRecoveryFile) }, enabled = !kit.backupBusy && !kit.fileSaved,
                testTag = "recovery_kit_save")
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
