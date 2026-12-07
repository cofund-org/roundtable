/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable.ui.screens

import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.roundtable.RoundtableQuorum

import org.roundtable.RoundtableTableDraft
import org.roundtable.RoundtableWalletType
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.Sheet
import org.roundtable.ui.components.SheetVariant
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hoverAlpha
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.components.rtSelectable
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.frostAccent
import org.roundtable.ui.theme.roundtableColors

private val RoundtableWalletType.pickerLabel: String get() = when (this) {
    RoundtableWalletType.SCRIPT_MULTISIG -> "Script multisig"
    RoundtableWalletType.MUSIG2 -> "Taproot · MuSig2"
    RoundtableWalletType.FROST -> "Taproot · FROST"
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
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Column(Modifier.weight(1f)) {
                    Kicker("WALLET TYPE", size = if (wide) 11 else 10)
                    Spacer(Modifier.height(10.dp))
                    Text("How the keys will spend", style = RoundtableType.rowName17.copy(fontSize = if (wide) 20.sp else 19.sp, lineHeight = 25.sp), color = colors.ink)
                }
                Text("×", fontSize = 22.sp, textAlign = TextAlign.Center, color = colors.ink(45),
                    modifier = Modifier.size(44.dp).rtClickable({ open = false }, testTag = "create_wallet_type_close", contentDescription = "Close wallet type chooser"))
            }
            Spacer(Modifier.height(if (wide) 18.dp else 16.dp))
            Column(Modifier.fillMaxWidth().selectableGroup(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                val types = listOf(RoundtableWalletType.SCRIPT_MULTISIG, RoundtableWalletType.MUSIG2) +
                    if (canCreateFrost) listOf(RoundtableWalletType.FROST) else emptyList()
                types.forEach { type ->
                    WalletTypeOption(type, selected = draft.walletType == type) { choose(type) }
                }
            }
        }
    }
}

@Composable
private fun WalletTypeOption(type: RoundtableWalletType, selected: Boolean, onClick: () -> Unit) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    val tag = when (type) {
        RoundtableWalletType.SCRIPT_MULTISIG -> "create_wallet_script"
        RoundtableWalletType.MUSIG2 -> "create_wallet_musig2"
        RoundtableWalletType.FROST -> "create_wallet_frost"
    }
    Column(Modifier.fillMaxWidth()
        .border(1.dp, if (selected) colors.ink else colors.ink(14), RoundedCornerShape(16.dp))
        .hoverAlpha(interaction, .85f)
        .rtSelectable(selected, onClick, interactionSource = interaction, testTag = tag)
        .padding(16.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(type.pickerLabel, style = RoundtableType.rowName16, color = colors.ink, modifier = Modifier.weight(1f))
            if (selected) Text("✓", style = RoundtableType.textPill13, color = colors.ink)
        }
        Spacer(Modifier.height(6.dp))
        // Who signs a payment, then what the blockchain sees: the two things that tell the types
        // apart. The exact rule (any 2 of 3, all 3) is the create screen's, under its chips.
        Text(when (type) {
            RoundtableWalletType.SCRIPT_MULTISIG -> "You choose how many keys must sign. On the blockchain, every payment shows all the keys."
            RoundtableWalletType.MUSIG2 -> "Every key signs every payment. On the blockchain it looks like a single-key wallet."
            RoundtableWalletType.FROST -> "You choose how many keys must sign, and the member proposing a payment always signs it. On the blockchain it looks like a single-key wallet."
        }, style = RoundtableType.bodySub13, color = colors.ink(55))
        Spacer(Modifier.height(8.dp))
        Text(when (type) {
            RoundtableWalletType.SCRIPT_MULTISIG -> "SegWit v0 · P2WSH · sortedmulti"
            RoundtableWalletType.MUSIG2 -> "P2TR · all seats required"
            RoundtableWalletType.FROST -> "P2TR · threshold group"
        }, style = RoundtableType.topQuorum11, color = colors.ink(32))
        if (type == RoundtableWalletType.FROST) {
            Spacer(Modifier.height(8.dp))
            Text("EXPERIMENTAL", style = RoundtableType.sideNet, color = colors.frostAccent,
                modifier = Modifier.border(1.dp, colors.frostAccent.copy(alpha = .4f), RoundedCornerShape(4.dp)).padding(horizontal = 5.dp, vertical = 3.dp))
        }
    }
}
