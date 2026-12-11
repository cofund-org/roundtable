package org.roundtable.ui.screens.wallet

import org.roundtable.ui.components.SecondaryPill

import org.roundtable.ui.screens.LocalRoundtableWorkspace
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.roundtable.RoundtableRecoveryScanState
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableDeliveryPhase
import org.roundtable.RoundtableDeliveryProgress
import org.roundtable.RoundtableFormationStage
import org.roundtable.RoundtableLocalReceiptStatus
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableMemberSeat
import org.roundtable.RoundtableWalletType
import org.roundtable.ui.components.FactRow
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.SeatGlyphLinear
import org.roundtable.ui.components.SegmentedOption
import org.roundtable.ui.components.SegmentedRow
import org.roundtable.ui.components.StatusDot
import org.roundtable.ui.mark.Mark
import org.roundtable.ui.mark.MarkConfigs
import org.roundtable.ui.mark.rememberMarkFrame
import org.roundtable.ui.screens.RecoveryKitCopy
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.ThemePreference
import org.roundtable.ui.theme.roundtableColors

/** True on the design's `DESKTOP & TABLET` frame (the shell's 620 dp members column). */
@Composable
private fun isWide(): Boolean = LocalRoundtableLayout.current == RoundtableLayout.WIDE

/** The signing-device note (`hwConnNote`): `400 11px/1.5` on the phone, `400 12px/1.5` wide. */
private fun deviceNote(wide: Boolean) = if (wide) RoundtableType.footnote12 else RoundtableType.footnote11

/**
 * The Members tab (design screen 12, "Members & relays", with the Formed hero folded in).
 *
 * Rendered as items of the `wallet_content` list that [WalletScreen] owns. Top of list: kicker
 * `THE TABLE`, the authenticated table name, the quorum line and
 * the formed line, then the mini mark running its full loop. Below it, when READY-stage delivery
 * evidence exists, the delivery block (`formation_delivery_phase` with `stateDescription` = phase,
 * `formation_delivery_count` "Wallet setup saved by X of Y participants"), then the replay-evidence
 * note, the MEMBERS roster (verified seats, names and keys), the WALLET facts, the DISPLAY row whose segmented control writes
 * [themePreference], and the network footnote.
 *
 * On the wide layout (DESKTOP_SYNTHESIS §1.3 "Members tab") the same items sit in the shell's
 * centred 620 dp column at the desktop sizes: title 34, quorum mono 14, formed line 15 (max
 * 480), the mark at [MarkConfigs.MiniWide] in a 300 dp box, MEMBERS 40 dp below with 15 dp rows
 * (initial mono 11 in a 30 dp column, name 15), every later section 38 dp below. Same nodes, same
 * copy.
 *
 * Backup/Security rows re-export the recovery file, reveal the software phrase, and copy the
 * descriptor. The theme control is UI-local. Relay configuration has no editing action on this
 * screen.
 */
@Suppress("UNUSED_PARAMETER")
fun LazyListScope.membersTab(
    snapshot: RoundtableSnapshot.Wallet,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    themePreference: MutableState<ThemePreference>,
    recoveryScan: RoundtableRecoveryScanState = RoundtableRecoveryScanState(),
) {
    val threshold = snapshot.threshold
    val seats = snapshot.participantCount
    val walletKey = snapshot.identity.walletId

    item(key = "members_hero_$walletKey") {
        MembersHero(threshold = threshold, seats = seats, title = snapshot.tableName, walletType = snapshot.walletType)
    }

    // READY-stage evidence only: the block's own sentences ("Everyone saved the wallet setup",
    // "Your wallet is ready to use") describe a finished formation, so they are never rendered
    // against a delivery record from another stage.
    val delivery = snapshot.formationProgress
        ?.takeIf { it.stage == RoundtableFormationStage.READY }
        ?.delivery
    delivery?.let {
        item(key = "members_delivery_$walletKey") {
            Column(Modifier.fillMaxWidth()) {
                Spacer(Modifier.height(32.dp))
                Kicker("Wallet setup")
                Spacer(Modifier.height(12.dp))
                FormationDelivery(it)
            }
        }
    }

    if (snapshot.formationProgress?.replayEvidenceComplete == false) {
        item(key = "members_replay_evidence_$walletKey") {
            Column(Modifier.fillMaxWidth()) {
                Spacer(Modifier.height(if (delivery == null) 32.dp else 14.dp))
                Text(
                    text = "This wallet is ready. Some older setup evidence is unavailable, so complete " +
                        "setup delivery cannot yet be confirmed.",
                    style = RoundtableType.footnote12,
                    color = roundtableColors.ink(45),
                )
            }
        }
    }

    item(key = "members_roster_$walletKey") {
        Column(Modifier.fillMaxWidth()) {
            // Design: MEMBERS `margin-top:32px` on the phone, 40 on the wide frame.
            Spacer(Modifier.height(if (isWide()) 40.dp else 32.dp))
            Kicker("Members")
            for (seat in 1..seats) {
                MemberRow(member = snapshot.memberSeats.firstOrNull { it.seatNumber == seat } ?: RoundtableMemberSeat(seat), localSeat = snapshot.mySeatNumber,
                    awaited = seat in snapshot.sendWaitingSeats)
            }
            snapshot.postQuantum?.let { facts ->
                PostQuantumSigningNote(walletKey, facts)
                PostQuantumAlarms(snapshot, Modifier.padding(top = 14.dp))
            }
        }
    }

    item(key = "members_wallet_$walletKey") {
        Column(Modifier.fillMaxWidth()) {
            // Design section rhythm below MEMBERS: `margin-top:30px` phone / 38 wide.
            Spacer(Modifier.height(if (isWide()) 38.dp else 30.dp))
            Kicker("Wallet")
            FactRow(key = "Wallet id", value = snapshot.identity.walletId, stacked = true)
            val postQuantum = snapshot.postQuantum
            if (snapshot.walletType == RoundtableWalletType.POST_QUANTUM) {
                FactRow(key = "Receive address position", value = (postQuantum?.receivePosition ?: 0).toString())
            } else {
                FactRow(key = "External descriptor", value = "#${snapshot.identity.externalDescriptorChecksum}")
                FactRow(key = "Internal descriptor", value = "#${snapshot.identity.internalDescriptorChecksum}")
            }
        }
    }

    item(key = "members_backup_$walletKey") {
        val colors = roundtableColors
        val wide = isWide()

        Column(Modifier.fillMaxWidth()) {
            Spacer(Modifier.height(if (wide) 38.dp else 30.dp))
            Kicker("Backup")
            Spacer(Modifier.height(if (wide) 6.dp else 4.dp))
            BackupRow(
                label = RecoveryKitCopy.FileTitle,
                action = RecoveryKitCopy.SaveFile,
                onClick = { onAction(RoundtableAction.ReexportRecoveryKit) },
                testTag = "members_reexport_kit",
            )
            BackupRow(
                    label = RecoveryKitCopy.KeyTitle,
                    value = "12 words",
                    action = "Reveal",
                    onClick = { onAction(RoundtableAction.RevealSettingsSeed) },
                    testTag = "members_reveal_seed",
                )
            if (snapshot.walletType == RoundtableWalletType.POST_QUANTUM) {
                var warning by rememberSaveable(walletKey) { mutableStateOf(false) }
                BackupRow(
                    label = "Watch-only file",
                    action = "Export",
                    onClick = { warning = true },
                    testTag = "members_export_watch_only",
                )
                if (warning) org.roundtable.ui.components.NoteBox(Modifier.padding(vertical = 10.dp), gap = 6.dp,
                    testTag = "members_watch_only_warning") {
                    Text("This file reveals every address of this table",
                        style = RoundtableType.rowName14, color = colors.ink)
                    Text("Anyone holding it can see the table’s balance and payments, now and later. It cannot spend.",
                        style = RoundtableType.footnote12, color = colors.ink(65))
                    Row(horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(16.dp)) {
                        org.roundtable.ui.components.TextPill("Export anyway", {
                            warning = false
                            onAction(RoundtableAction.ExportWatchOnly(acknowledgedWarning = true))
                        }, testTag = "members_watch_only_confirm")
                        org.roundtable.ui.components.TextPill("Cancel", { warning = false },
                            testTag = "members_watch_only_cancel")
                    }
                }
            } else BackupRow(
                label = "Wallet descriptors",
                action = RecoveryKitCopy.CopyDescriptor,
                onClick = { onAction(RoundtableAction.CopyCoinEscapeDescriptor) },
                testTag = "members_copy_descriptor",
            )
            Text(
                text = if (snapshot.walletType == RoundtableWalletType.POST_QUANTUM) "Restoring your seat requires your recovery phrase and the table file. Save the file again whenever a member’s key changes. The watch-only file lets another wallet watch this table without spending." else if (snapshot.walletType == RoundtableWalletType.FROST) "The first line watches receive addresses and the second watches change. Restoring your seat requires your recovery phrase and a valid table file. ${RecoveryKitCopy.FrostMissingFileNote}" else "Restoring your seat requires your recovery phrase and the table file. Import both descriptors to watch this wallet. The first line is for receive addresses and the second is for change.",
                style = deviceNote(wide),
                color = colors.ink(32),
            )
        }
    }

    if (snapshot.walletType == RoundtableWalletType.FROST) item(key = "members_recovery_scan_$walletKey") {
        FrostRecoveryScan(recoveryScan, onAction)
    }

    item(key = "members_developer_log") {
        if (org.roundtable.ui.screens.LocalDeveloperLogAvailable.current) Column(Modifier.fillMaxWidth()) {
            Spacer(Modifier.height(30.dp))
            Kicker("Developer")
            BackupRow(label = "Dev logs", action = "Open",
                onClick = { onAction(RoundtableAction.DeveloperLog(org.roundtable.RoundtableDeveloperLogCommand.Open)) },
                testTag = "members_developer_log")
        }
    }

    item(key = "members_appearance") {
        val colors = roundtableColors
        val wide = isWide()
        Column(Modifier.fillMaxWidth()) {
            // Design section rhythm below MEMBERS: `margin-top:30px` phone / 38 wide.
            Spacer(Modifier.height(if (wide) 38.dp else 30.dp))
            // The design keeps this control in SETTINGS, under a DISPLAY kicker, as an "Appearance"
            // row whose options sit in a `surf3` segmented track (HTML 1384-1394 phone, 3193-3203
            // wide; `settingsSections` builds the row at 4486). There is no settings screen, so the
            // row lives here — but it is the design's row, not the September port's free-standing
            // pills. "System" is ours: the design offers Dark / Light only, and following the OS is
            // something the app really does.
            //
            // The design's settings sections — unlike MEMBERS, which butts its first row straight
            // against the kicker — inset their rows from the kicker by 4 px on the phone (HTML 1363)
            // and 6 px wide (HTML 3172). This is the one section here ported from that screen, so
            // it is the one section that carries the gap.
            //
            // The options take no hover: HTML 1392 / 3201 give each one `cursor:pointer` and no
            // `style-hover` — the selected option is already painted differently from the other
            // two, so lighting one under the pointer would compete with that.
            Kicker("Display")
            Spacer(Modifier.height(if (wide) 6.dp else 4.dp))
            HairlineRow(verticalPadding = 0, minHeight = if (wide) 60 else 56) {
                Text(
                    text = "Appearance",
                    style = if (wide) RoundtableType.key15 else RoundtableType.key14,
                    color = colors.ink(45),
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(14.dp))
                SegmentedRow {
                    SegmentedOption(
                        label = "Dark",
                        selected = themePreference.value == ThemePreference.DARK,
                        onClick = { themePreference.value = ThemePreference.DARK },
                        wide = wide,
                    )
                    SegmentedOption(
                        label = "Light",
                        selected = themePreference.value == ThemePreference.LIGHT,
                        onClick = { themePreference.value = ThemePreference.LIGHT },
                        wide = wide,
                    )
                    SegmentedOption(
                        label = "System",
                        selected = themePreference.value == ThemePreference.SYSTEM,
                        onClick = { themePreference.value = ThemePreference.SYSTEM },
                        wide = wide,
                    )
                }
            }
            // The closing network line is the app's own — the design's Members screen ends at
            // RELAYS, which we do not draw — so it takes this file's section rhythm, 30 / 38.
            Spacer(Modifier.height(if (wide) 38.dp else 30.dp))
            Text(
                text = "This table lives on Bitcoin ${networkName(network)}. Its keys stay on each member's device.",
                style = RoundtableType.footnote12,
                color = colors.ink(45),
            )
            // No tab-bar allowance: the TabBar is the Scaffold's bottomBar, so the list is
            // already inset by it (plus the list's own bottom padding).
        }
    }
    item("table_management") {
        val workspace = LocalRoundtableWorkspace.current
        val table = workspace.tables.firstOrNull { it.id == workspace.selectedTableId && it.occupied }
        if (workspace.supportsMultipleTables && table != null) {
            val dispatch = org.roundtable.ui.screens.LocalWorkspaceAction.current
            Spacer(Modifier.height(24.dp))
            Kicker("On this device")
            BackupRow(label = "Unload table…", action = "Unload", onClick = {
                dispatch(RoundtableAction.OpenTableMenu(org.roundtable.RoundtableTableMenu.Unload(table.id, table.loadRevision)))
            }, testTag = "unload_table")
        }
    }

}

/**
 * Kicker, table title, quorum line, formed line, and the mini mark on its full loop. Wide
 * frame: title 34 (14 dp under the kicker), quorum mono 500 14 accent, formed line 15/1.5 ink 55%
 * at most 480 dp wide, the mark at [MarkConfigs.MiniWide].
 */
@Composable
private fun MembersHero(
    threshold: Int,
    seats: Int,
    title: String,
    walletType: RoundtableWalletType,
) {
    val colors = roundtableColors
    val wide = isWide()
    val quorum = "$threshold-of-$seats"
    val formedLine = when (walletType) {
        RoundtableWalletType.MUSIG2 -> "P2TR · MuSig2 · all seats. Every member must approve a payment."
        RoundtableWalletType.FROST -> "P2TR · FROST. ${org.roundtable.frostSigningRule(threshold, seats)}."
        RoundtableWalletType.SCRIPT_MULTISIG -> "$seats keys, $threshold needed to spend. Every member holds their own."
        RoundtableWalletType.POST_QUANTUM -> "P2MR · SHRINCS. $seats keys, $threshold needed to spend. Experimental, test coins only."
    }
    Column(Modifier.fillMaxWidth()) {
        Kicker("The table")
        if (wide) {
            Spacer(Modifier.height(14.dp))
            Text(text = title, style = RoundtableType.displayTitle(RoundtableType.title34), color = colors.ink)
            Spacer(Modifier.height(12.dp))
            Text(text = quorum, style = RoundtableType.monoValue14, color = colors.accent)
            Spacer(Modifier.height(12.dp))
            Text(
                text = formedLine,
                style = RoundtableType.body15,
                color = colors.ink(55),
                modifier = Modifier.widthIn(max = 480.dp),
            )
        } else {
            Spacer(Modifier.height(12.dp))
            ScreenTitle(
                text = title,
                style = RoundtableType.displayTitle(RoundtableType.title28),
                accentLine = quorum,
                bodySub = formedLine,
            )
        }
        Spacer(Modifier.height(24.dp))
        val frame = rememberMarkFrame()
        val config = if (wide) MarkConfigs.MiniWide else MarkConfigs.Mini
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            Mark(
                frame = frame,
                config = config,
                modifier = Modifier.height(config.boxHeight),
                seatN = seats,
                contentDescription = "$quorum table mark",
                walletType = walletType,
            )
        }
    }
}

/**
 * READY-stage delivery evidence. The column carries `formation_delivery_phase` with the phase as
 * its state description; the count sentence is the `formation_delivery_count` node. Copy is
 * ported from the previous Details tab.
 */
@Composable
private fun FormationDelivery(progress: RoundtableDeliveryProgress) {
    val colors = roundtableColors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("formation_delivery_phase")
            .semantics { stateDescription = progress.phase.name.lowercase() },
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SeatGlyphLinear(n = progress.total, litCount = progress.received.coerceIn(0, progress.total))
            Spacer(Modifier.width(10.dp))
            Text(
                text = "Wallet setup saved by ${progress.received} of ${progress.total} participants",
                style = RoundtableType.rowName14,
                color = colors.ink,
                modifier = Modifier.testTag("formation_delivery_count"),
            )
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = deliveryMessage(progress),
            style = RoundtableType.footnote12,
            color = colors.ink(45),
        )
    }
}

private fun deliveryMessage(progress: RoundtableDeliveryProgress): String = when {
    progress.complete && progress.phase == RoundtableDeliveryPhase.STOPPED ->
        "Everyone saved the wallet setup. Formation updates have stopped. Your wallet remains ready."
    progress.complete && progress.phase == RoundtableDeliveryPhase.FINALIZING ->
        "Everyone saved the wallet setup. Finishing delivery."
    progress.localReceipts.any { it.status == RoundtableLocalReceiptStatus.AUTHORITY_UNAVAILABLE } ->
        "This wallet is ready. This installation cannot send its acknowledgment for the older setup."
    else -> "Participants confirm saved setup automatically when they reconnect. Your wallet is ready to use."
}

/**
 * One MEMBERS row, at the design's two sizes (HTML 1559-1566 phone, 3354-3361 wide): the seat
 * initial in accent mono 600 (10 px in a 26 dp column / 11 px in 30 dp, `.04em`), a 12 / 14 dp gap,
 * the name at 600 14 / 15, the key 5 dp under it in mono 400 11 / 12 at ink 32%, and the design's
 * 6 dp dot at the right edge.
 *
 * The dot means the seat's key is established — [RoundtableMemberSeat.sealPublic] is exactly the
 * key rendered on the line above — and a seat without one leaves the same 6 dp box transparent, so
 * the roster never re-measures. The design paints every dot a flat `var(--good)` with nothing
 * behind it; a `good` dot on a seat whose key this device has never seen would claim a liveness
 * signal the snapshot does not carry.
 *
 * Only the actual native local seat receives the You label; conflicting names fall back to that
 * seat's key.
 */
@Composable
private fun MemberRow(member: RoundtableMemberSeat, localSeat: Int?, awaited: Boolean = false) {
    val colors = roundtableColors
    val wide = isWide()
    val seat = member.seatNumber
    HairlineRow(verticalPadding = if (wide) 15 else 14, verticalAlignment = Alignment.CenterVertically) {
        Text(
            text = if (seat == localSeat) "YOU" else "P$seat",
            // `initial` is already the design's phone initial (mono W700 10/10 `.04em`, which is
            // how a `600 … mono` style renders against the three static faces — see Type.kt). Only
            // the size changes on the wide frame.
            style = RoundtableType.initial.copy(
                fontSize = if (wide) 11.sp else 10.sp,
                lineHeight = if (wide) 11.sp else 10.sp,
            ),
            color = colors.accent,
            modifier = Modifier.width(if (wide) 30.dp else 26.dp),
        )
        Spacer(Modifier.width(if (wide) 14.dp else 12.dp))
        Column(Modifier.weight(1f).testTag("member_seat_$seat")) {
        Text(
            text = member.labelFor(localSeat),
            style = if (wide) RoundtableType.rowName15 else RoundtableType.rowName14,
            color = colors.ink,
        )
        member.sealPublic?.let { publicKey ->
            Spacer(Modifier.height(5.dp))
            Text(
                publicKey,
                style = (if (wide) RoundtableType.monoStatus12 else RoundtableType.monoDevice11)
                    .copy(textDirection = androidx.compose.ui.text.style.TextDirection.Ltr),
                color = colors.ink(32),
                modifier = Modifier.testTag("member_key_$seat"),
            )
        }
        (member.bitcoinKey as? org.roundtable.RoundtableMemberBitcoinKey.PostQuantum)?.let { key ->
            Spacer(Modifier.height(4.dp))
            Text(
                "Device ${key.deviceId.take(12)} · Key ${key.staticKeyFingerprint}",
                style = (if (wide) RoundtableType.monoStatus12 else RoundtableType.monoDevice11)
                    .copy(textDirection = androidx.compose.ui.text.style.TextDirection.Ltr),
                color = colors.ink(45),
                modifier = Modifier.testTag("member_post_quantum_key_$seat"),
            )
        }
        if (member.nameConflict) Text("Conflicting names received; this key identifies the seat.",
            style = RoundtableType.footnote12, color = colors.ink(45))
        // The same fact the wallet states under Send, beside the member it is about.
        if (awaited) Text("Needs to open RoundTable before you can send from this table.",
            style = RoundtableType.footnote12, color = colors.ink(55),
            modifier = Modifier.testTag("member_awaited_$seat"))
        }
        Spacer(Modifier.width(if (wide) 14.dp else 12.dp))
        StatusDot(color = if (awaited) colors.accent else if (member.sealPublic != null) colors.good else Color.Transparent, size = 6)
    }
}

@Composable
private fun BackupRow(
    label: String,
    action: String,
    onClick: () -> Unit,
    value: String? = null,
    testTag: String,
) {
    val colors = roundtableColors
    val wide = isWide()
    HairlineRow(verticalPadding = 0, minHeight = if (wide) 56 else 52) {
        Text(
            text = label,
            style = if (wide) RoundtableType.key15 else RoundtableType.key14,
            color = colors.ink(45),
            modifier = Modifier.weight(1f),
        )
        if (value != null) {
            Text(
                text = value,
                style = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
                color = colors.ink,
            )
            Spacer(Modifier.width(12.dp))
        }
        Text(
            text = action,
            style = RoundtableType.pill12,
            color = colors.accent,
            modifier = Modifier
                .testTag(testTag)
                .rtClickable(onClick = onClick, contentDescription = "$action $label"),
        )
    }
}

private fun networkName(network: String): String =
    network.trim().ifEmpty { "signet" }.replaceFirstChar(Char::uppercase)
