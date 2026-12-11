package org.roundtable.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.roundtable.RoundtableMemberSeat
import org.roundtable.RoundtableMemberBitcoinKey
import org.roundtable.ui.components.CopyGlyph
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.platform.copyPlainText
import org.roundtable.ui.theme.RoundtableType

/** A disclosure belongs to this exact candidate and seat identity, never to an old review. */
@Composable
internal fun FormationReviewMember(member: RoundtableMemberSeat?, seat: Int, localSeat: Int?, candidateId: String?,
    ink: Color, secondary: Color, accent: Color, detailBackground: Color, last: Boolean, compact: Boolean = false) {
    val key = member?.bitcoinKey?.takeIf { candidateId != null && it.candidateId == candidateId }
    var expanded by rememberSaveable(candidateId, seat, key) { mutableStateOf(false) }
    val name = formationMemberName(member, seat, localSeat)
    Column(Modifier.fillMaxWidth().hairline(ink.copy(alpha = .18f), top = false, bottom = !last)) {
        Column(Modifier.fillMaxWidth().testTag("formation_review_member_$seat")
            .semantics { stateDescription = if (expanded) "Expanded" else "Collapsed" }
            .rtClickable({ expanded = !expanded }, enabled = key != null,
                contentDescription = "Seat $seat, $name, ${if (expanded) "hide" else "show"} Bitcoin details")
            .heightIn(min = if (compact) 44.dp else 60.dp).padding(vertical = if (compact) 9.dp else 12.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Seat $seat", style = RoundtableType.body14, color = secondary, modifier = Modifier.weight(1f))
                Text(name, style = RoundtableType.rowName15, color = ink, textAlign = TextAlign.End, modifier = Modifier.weight(1.3f))
                Canvas(Modifier.size(16.dp).rotate(if (expanded) 180f else 0f).clearAndSetSemantics { }) {
                    val a = Offset(size.width * .25f, size.height * .375f)
                    val b = Offset(size.width * .5f, size.height * .625f)
                    val c = Offset(size.width * .75f, size.height * .375f)
                    drawLine(accent, a, b, 1.5.dp.toPx(), cap = StrokeCap.Round)
                    drawLine(accent, b, c, 1.5.dp.toPx(), cap = StrokeCap.Round)
                }
            }
            if (!compact || key == null || expanded) {
                Spacer(Modifier.height(5.dp))
                Text(when { key == null -> "Preparing Bitcoin details"; expanded -> "Hide Bitcoin details"; else -> "View Bitcoin details" },
                    style = RoundtableType.footnote12, color = accent)
            }
        }
        if (expanded && key != null) Column(Modifier.fillMaxWidth().padding(bottom = 16.dp).testTag("formation_member_details_$seat")) {
            Text(if (seat == 1) "Started this table" else "Joined this table", style = RoundtableType.bodySub13, color = secondary)
            if (member.nameConflict) {
                Spacer(Modifier.height(8.dp))
                Text("Different names were received for this seat. Check the Bitcoin details with the intended member.",
                    style = RoundtableType.bodySub13, color = secondary, modifier = Modifier.testTag("formation_member_name_conflict_$seat"))
            }
            Spacer(Modifier.height(12.dp))
            val fields = when (key) {
                is RoundtableMemberBitcoinKey.Hd -> listOf(
                    BitcoinReviewField("Master fingerprint", key.masterFingerprint, "formation_member_fingerprint_$seat"),
                    BitcoinReviewField("Account derivation path", key.derivationPath, "formation_member_derivation_$seat"),
                    BitcoinReviewField("Account public key", key.publicKey, "formation_member_public_key_$seat"),
                    BitcoinReviewField("Extended public key", key.extendedPublicKey, "formation_member_xpub_$seat"),
                )
                is RoundtableMemberBitcoinKey.Frost -> listOf(
                    BitcoinReviewField("Public signing share", key.publicShare, "formation_member_public_share_$seat"),
                    BitcoinReviewField("Shared group public key", key.groupPublicKey, "formation_member_group_key_$seat"),
                )
                is RoundtableMemberBitcoinKey.PostQuantum -> listOf(
                    BitcoinReviewField("Device id", key.deviceId, "formation_member_device_id_$seat"),
                    BitcoinReviewField("Static key fingerprint", key.staticKeyFingerprint, "formation_member_static_key_$seat"),
                    BitcoinReviewField("Identity key fingerprint", key.identityKeyFingerprint, "formation_member_identity_key_$seat"),
                )
            }
            Column(Modifier.fillMaxWidth().background(detailBackground, RoundedCornerShape(10.dp))
                .padding(horizontal = 12.dp, vertical = 2.dp)) {
                fields.forEachIndexed { index, field ->
                    BitcoinDetail(field, ink, secondary, accent, last = index == fields.lastIndex)
                }
            }
            if (key is RoundtableMemberBitcoinKey.Frost) {
                Spacer(Modifier.height(8.dp))
                Text("The signing share belongs to this member. The group key is shared by everyone.",
                    style = RoundtableType.footnote12, color = secondary)
            }
        }
    }
}

private data class BitcoinReviewField(val label: String, val value: String, val tag: String)

@Composable
private fun BitcoinDetail(field: BitcoinReviewField, ink: Color, secondary: Color, accent: Color, last: Boolean) {
    val (label, value, tag) = field
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val focused by interaction.collectIsFocusedAsState()
    val pressed by interaction.collectIsPressedAsState()
    val copyColor = if (hovered || focused || pressed) accent else ink.copy(alpha = .5f)
    var copyTick by remember(value) { mutableIntStateOf(0) }
    var copied by remember(value) { mutableStateOf(false) }
    var copyFailed by remember(value) { mutableStateOf(false) }
    LaunchedEffect(value, copyTick) {
        if (copyTick > 0) { copied = true; delay(1800); copied = false }
    }
    Column(Modifier.fillMaxWidth().hairline(ink.copy(alpha = .12f), top = false, bottom = !last).padding(vertical = 10.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.weight(1f)) {
                Text(label.uppercase(), style = RoundtableType.kicker10, color = secondary)
                Spacer(Modifier.height(6.dp))
                SelectionContainer {
                    Text(value, style = RoundtableType.monoValue13.copy(textDirection = TextDirection.Ltr),
                        color = ink, modifier = Modifier.fillMaxWidth().testTag(tag))
                }
            }
            Box(Modifier.size(44.dp)
                .rtClickable({ scope.launch {
                    copyFailed = false
                    if (clipboard.copyPlainText(label, value)) copyTick++ else copyFailed = true
                } }, interactionSource = interaction, testTag = "${tag}_copy", contentDescription = "Copy $label")
                .semantics { stateDescription = if (copied) "Copied" else ""; liveRegion = LiveRegionMode.Polite },
                contentAlignment = Alignment.Center) {
                if (copied) Canvas(Modifier.size(16.dp).clearAndSetSemantics { }) {
                    val a = Offset(size.width * .15f, size.height * .5f)
                    val b = Offset(size.width * .4f, size.height * .75f)
                    val c = Offset(size.width * .85f, size.height * .25f)
                    drawLine(accent, a, b, 1.5.dp.toPx(), cap = StrokeCap.Round)
                    drawLine(accent, b, c, 1.5.dp.toPx(), cap = StrokeCap.Round)
                } else CopyGlyph(copyColor, Modifier.size(16.dp).clearAndSetSemantics { })
            }
        }
        if (copyFailed) Text("Couldn’t copy. You can select the value to copy it.", style = RoundtableType.footnote12,
            color = secondary, modifier = Modifier.padding(top = 6.dp).semantics { liveRegion = LiveRegionMode.Polite })
    }
}
