/* Copyright 2026 Bitcoin MDK contributors. Licensed under Apache-2.0. */
package org.roundtable.ui.screens.wallet

import org.roundtable.*

import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.interactionAlpha
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.format.receiveAddressAnnotated
import org.roundtable.ui.platform.copyPlainText
import org.roundtable.ui.qr.QrTile
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.SymbolSpan
import org.roundtable.ui.theme.roundtableColors

private const val COPIED_LABEL_MILLIS = 1_600L

/** The wide frame's copy button is `height:52px;padding:0 32px`: the kit's 20 dp row padding plus this. */
private val WideCopyPillExtraPadding = 12.dp

/**
 * The Receive content (design screen 10, HTML 1508-1547 on the phone and 3309-3343 on the wide
 * frame): the white QR tile over the address as ONE text node (`wallet_receive_address`, plain text
 * exactly `address.chunked(12).joinToString(" ")`), the caption, and "Copy address" which reads
 * "Copied" for 1.6 s. The wallet has one receive address and no next-address command, so there is
 * no "New address".
 *
 * The column's gaps are the design's `gap:22px` (phone, HTML 1513) and `gap:26px` (wide, HTML 3310).
 * The caption sits in the slot the design gives its address-label input — `500 13px/1.4` centred on
 * the phone (HTML 1528), `500 14px/1.4` on the wide frame (HTML 3326). We have no address labels,
 * so ours is a fixed line, not a field: it takes the type of that slot but not its colour. The
 * design draws that input at `var(--ink)` and only tints it ink 32% while it is empty, through the
 * file's `input::placeholder` rule — a tint for text the user is invited to type over. Ours is
 * permanent content, so it wears ink 45%, the tier above the notes beneath it.
 *
 * On the wide layout the design's desktop Receive sizes apply inside the centered page: a 300 dp
 * tile, the address at mono 500 17 (`monoAddress17`, at most 420 dp wide), 26 dp gaps, a
 * content-width copy button (h 52, padding 0 32) and the footnote at most 400 dp wide. Same nodes,
 * same copy.
 */
@Composable
fun ReceivePanel(
    address: String,
    threshold: Int,
    participantCount: Int,
    modifier: Modifier = Modifier,
    onAction: (RoundtableAction) -> Unit = {},
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    var copyTick by remember { mutableIntStateOf(0) }
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copyTick) {
        if (copyTick > 0) {
            copied = true
            delay(COPIED_LABEL_MILLIS)
            copied = false
        }
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        QrTile(data = address, size = if (wide) 300.dp else 236.dp)
        Spacer(Modifier.height(if (wide) 26.dp else 22.dp))
        Text(
            text = receiveAddressAnnotated(address, colors.ink),
            style = if (wide) RoundtableType.monoAddress17 else RoundtableType.monoAddress14.copy(fontWeight = FontWeight.W500),
            color = colors.ink,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .widthIn(max = if (wide) 420.dp else 280.dp)
                .testTag("wallet_receive_address"),
        )
        Spacer(Modifier.height(if (wide) 26.dp else 22.dp))
        Text(
            text = "Receive address",
            style = if (wide) {
                RoundtableType.textPill.copy(lineHeight = 20.sp)
            } else {
                RoundtableType.textPill13.copy(lineHeight = 18.sp)
            },
            color = colors.ink(45),
            textAlign = TextAlign.Center,
        )

        Spacer(Modifier.height(if (wide) 26.dp else 22.dp))
        PrimaryPill(
            label = if (copied) "Copied" else "Copy address",
            testTag = "wallet_receive_copy",
            height = if (wide) 52 else 58,
            modifier = if (wide) Modifier.pillContentWidth(WideCopyPillExtraPadding) else Modifier,
            onClick = {
                // "Copied" is said only once it is true.
                scope.launch { if (clipboard.copyPlainText("Receive address", address)) copyTick += 1 }
            },
        )
        Spacer(Modifier.height(if (wide) 14.dp else 9.dp))
        Text(
            text = "Anyone can pay into this table. Spending from it takes $threshold of its $participantCount members.",
            style = if (wide) RoundtableType.footnote12 else RoundtableType.footnote11,
            color = colors.ink(32),
            textAlign = TextAlign.Center,
            modifier = if (wide) Modifier.widthIn(max = 400.dp) else Modifier.fillMaxWidth(),
        )
    }
}
