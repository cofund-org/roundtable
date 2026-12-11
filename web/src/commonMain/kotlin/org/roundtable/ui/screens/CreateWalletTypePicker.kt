/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.roundtable.RoundtableQuorum
import org.roundtable.RoundtableTableDraft
import org.roundtable.RoundtableWalletType
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.drawSnowflake
import org.roundtable.ui.components.Sheet
import org.roundtable.ui.components.SheetVariant
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hoverAlpha
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.components.rtSelectable
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.frostAccent
import org.roundtable.ui.theme.musigAccent
import org.roundtable.ui.theme.postQuantumAccent
import org.roundtable.ui.theme.postQuantumBadgeSurface
import org.roundtable.ui.theme.postQuantumHairline
import org.roundtable.ui.theme.postQuantumIcon
import org.roundtable.ui.theme.postQuantumTileBottom
import org.roundtable.ui.theme.postQuantumTileTop
import org.roundtable.ui.theme.roundtableColors

private val RoundtableWalletType.pickerLabel: String get() = when (this) {
    RoundtableWalletType.SCRIPT_MULTISIG -> "Script multisig"
    RoundtableWalletType.MUSIG2 -> "Taproot · MuSig2"
    RoundtableWalletType.FROST -> "Taproot · FROST"
    RoundtableWalletType.POST_QUANTUM -> "Post-quantum"
}

/** Keep the seat count where supported, and never carry a script-only signer into Taproot. */
internal fun RoundtableTableDraft.withWalletType(type: RoundtableWalletType): RoundtableTableDraft =
    if (type == walletType) this else copy(
        walletType = type,
        quorum = RoundtableQuorum.coerce(type, quorum),
    )

/** Design-9: a ruled field opens a centred desktop chooser or a phone bottom sheet. */
@Composable
internal fun CreateWalletTypePicker(
    draft: RoundtableTableDraft,
    onDraft: (RoundtableTableDraft) -> Unit,
    enabled: Boolean,
    canCreateFrost: Boolean,
    wide: Boolean,
    canCreatePostQuantum: Boolean = false,
) {
    val colors = roundtableColors
    var open by remember(enabled) { mutableStateOf(false) }
    org.roundtable.ui.components.BrowserViewLayer("wallet-type", open, enabled) { open = it }
    val interaction = remember { MutableInteractionSource() }
    Row(
        Modifier.fillMaxWidth()
            .hairline(colors.ink(7), top = false, bottom = true)
            .hoverAlpha(interaction, .8f)
            .rtClickable({ open = true }, enabled, interaction, "create_wallet_type")
            .heightIn(min = if (wide) 62.dp else 58.dp)
            .padding(vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text("Wallet type", style = if (wide) RoundtableType.key15 else RoundtableType.key14, color = colors.ink(45))
        Text(draft.walletType.pickerLabel,
            style = (if (wide) RoundtableType.rowName17 else RoundtableType.rowName16).copy(fontWeight = FontWeight.W500),
            color = colors.ink(if (enabled) 100 else 45), textAlign = TextAlign.End, modifier = Modifier.weight(1f))
        Text("›", fontSize = 18.sp, color = colors.ink(32))
    }
    if (open && enabled) {
        // A choice applies at once and keeps the seat count: MuSig2 makes the rule all seats
        // (2 of 3 becomes 3 of 3), which the create screen's chips and rule line then show.
        fun choose(type: RoundtableWalletType) {
            if (type != draft.walletType) onDraft(draft.withWalletType(type))
            open = false
        }
        Sheet(onDismiss = { open = false }, testTag = "create_wallet_type_picker", variant = SheetVariant.WALLET_TYPE) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ScreenTitle(
                    text = "Wallet type",
                    style = RoundtableType.displayTitle(RoundtableType.title26),
                    modifier = Modifier.weight(1f),
                    heading = true,
                )
                Box(
                    Modifier.size(44.dp).rtClickable({ open = false },
                        testTag = "create_wallet_type_close", contentDescription = "Close wallet type chooser"),
                    contentAlignment = Alignment.Center,
                ) {
                    Text("×", fontSize = 22.sp, color = colors.ink(65))
                }
            }
            Spacer(Modifier.height(10.dp))
            Column(Modifier.fillMaxWidth().selectableGroup(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                val types = listOf(RoundtableWalletType.SCRIPT_MULTISIG, RoundtableWalletType.MUSIG2) +
                    (if (canCreateFrost) listOf(RoundtableWalletType.FROST) else emptyList()) +
                    if (canCreatePostQuantum) listOf(RoundtableWalletType.POST_QUANTUM) else emptyList()
                types.forEach { type ->
                    WalletTypeOption(type, selected = draft.walletType == type) { choose(type) }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun WalletTypeOption(type: RoundtableWalletType, selected: Boolean, onClick: () -> Unit) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val tag = when (type) {
        RoundtableWalletType.SCRIPT_MULTISIG -> "create_wallet_script"
        RoundtableWalletType.MUSIG2 -> "create_wallet_musig2"
        RoundtableWalletType.FROST -> "create_wallet_frost"
        RoundtableWalletType.POST_QUANTUM -> "create_wallet_post_quantum"
    }
    Row(
        Modifier.fillMaxWidth()
            .border(1.dp, if (selected) colors.ink else colors.ink(14), RoundedCornerShape(14.dp))
            .hoverAlpha(interaction, .85f)
            .rtSelectable(selected, onClick, interactionSource = interaction, testTag = tag)
            .padding(horizontal = 12.dp, vertical = 11.dp),
        horizontalArrangement = Arrangement.spacedBy(11.dp),
        verticalAlignment = Alignment.Top,
    ) {
        WalletTypeIcon(type)
        Column(Modifier.weight(1f)) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(7.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                Text(type.pickerLabel, style = RoundtableType.rowName16, color = colors.ink)
                if (type == RoundtableWalletType.FROST) {
                    val tone = colors.frostAccent
                    Text(
                        "Experimental", style = RoundtableType.sideNet, color = tone,
                        modifier = Modifier.border(1.dp, tone.copy(alpha = .45f), RoundedCornerShape(5.dp))
                            .padding(horizontal = 5.dp, vertical = 2.dp),
                    )
                } else if (type == RoundtableWalletType.POST_QUANTUM) {
                    // Ember accent: orange text on its own warm ground, inside a hairline.
                    Text(
                        "Experimental", style = RoundtableType.sideNet, color = colors.postQuantumAccent,
                        modifier = Modifier
                            .background(colors.postQuantumBadgeSurface, RoundedCornerShape(5.dp))
                            .border(1.dp, colors.postQuantumHairline, RoundedCornerShape(5.dp))
                            .padding(horizontal = 5.dp, vertical = 2.dp),
                    )
                }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                when (type) {
                    RoundtableWalletType.SCRIPT_MULTISIG -> "Spending reveals the signing rule and public keys on-chain."
                    RoundtableWalletType.MUSIG2 -> "All members sign. Looks like a single-key spend on-chain."
                    RoundtableWalletType.FROST -> "M-of-N signing. Looks like a single-key spend on-chain."
                    RoundtableWalletType.POST_QUANTUM -> "P2MR · SHRINCS · Shrincsnet"
                },
                style = RoundtableType.bodySub13,
                color = colors.ink(70),
            )
        }
        if (selected) Text("✓", style = RoundtableType.textPill13, color = colors.ink)
    }
}

@Composable
private fun WalletTypeIcon(type: RoundtableWalletType) {
    val colors = roundtableColors
    val ink = when (type) {
        RoundtableWalletType.SCRIPT_MULTISIG -> colors.ink
        RoundtableWalletType.MUSIG2 -> if (colors.isDark) colors.accent else colors.musigAccent
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.POST_QUANTUM -> colors.postQuantumIcon
    }
    val tileShape = RoundedCornerShape(9.dp)
    val tile = when (type) {
        RoundtableWalletType.SCRIPT_MULTISIG -> Modifier.background(colors.ink(5), tileShape)
        // Ember accent: a soft metal fade under a hairline, so the tile reads as a material.
        RoundtableWalletType.POST_QUANTUM -> Modifier
            .background(androidx.compose.ui.graphics.Brush.verticalGradient(
                listOf(colors.postQuantumTileTop, colors.postQuantumTileBottom)), tileShape)
            .border(1.dp, colors.postQuantumHairline, tileShape)
        else -> Modifier.background(ink.copy(alpha = .12f), tileShape)
    }
    Box(Modifier.size(33.dp).then(tile), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(18.dp)) {
            val unit = size.width / 18f
            fun point(x: Float, y: Float) = Offset(x * unit, y * unit)
            fun stroke(x1: Float, y1: Float, x2: Float, y2: Float, width: Float = 1.5f) {
                drawLine(ink, point(x1, y1), point(x2, y2), width * unit, StrokeCap.Round)
            }
            when (type) {
                RoundtableWalletType.SCRIPT_MULTISIG -> {
                    stroke(2f, 4f, 15f, 4f)
                    stroke(2f, 8f, 12f, 8f)
                    stroke(2f, 12f, 8f, 12f)
                    stroke(10f, 12.5f, 12.5f, 15f)
                    stroke(12.5f, 15f, 17f, 10.5f)
                }
                RoundtableWalletType.MUSIG2 -> {
                    stroke(7f, 5f, 7f, 14f)
                    stroke(16f, 3.5f, 16f, 12.5f)
                    stroke(7f, 5.5f, 16f, 4f, 2.5f)
                    val note = Size(5.5f * unit, 4f * unit)
                    drawOval(ink, point(1.5f, 12f), note)
                    drawOval(ink, point(10.5f, 10.5f), note)
                }
                RoundtableWalletType.FROST -> drawSnowflake(ink, size.minDimension)
                RoundtableWalletType.POST_QUANTUM -> {
                    // A padlock: a shackle over a body, the keyhole a short bar.
                    drawArc(ink, 180f, 180f, false, point(5f, 2.5f), Size(8f * unit, 8f * unit),
                        style = androidx.compose.ui.graphics.drawscope.Stroke(1.5f * unit))
                    stroke(5f, 6.5f, 5f, 8.5f)
                    stroke(13f, 6.5f, 13f, 8.5f)
                    drawRoundRect(ink, point(3f, 8.5f), Size(12f * unit, 8f * unit),
                        androidx.compose.ui.geometry.CornerRadius(2f * unit), style = androidx.compose.ui.graphics.drawscope.Stroke(1.5f * unit))
                    stroke(9f, 11.5f, 9f, 13.5f)
                }
            }
        }
    }
}
