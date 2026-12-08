/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import org.roundtable.MAX_PAYMENT_SATS
import org.roundtable.MAX_PAYMENT_FEE_RATE
import org.roundtable.parsePaymentInteger
import org.roundtable.formatSats
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import kotlinx.coroutines.delay
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import org.roundtable.activeSendDraft
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletUiState
import org.roundtable.ui.components.AmountInput
import org.roundtable.ui.components.ChipRow
import org.roundtable.ui.components.FeeChip
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.PasteAction
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.RuledInput
import org.roundtable.ui.components.RuledInputStyle
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * Fixed presets, with a brief note distinguishing them from live fee estimates.
 */
private class FeePreset(val label: String, val rate: Long)

private val FeePresets = listOf(
    FeePreset("Economy", 1),
    FeePreset("Standard", 2),
    FeePreset("Priority", 8),
)

/** Shared Send form. Raw text and preparation state belong to the wallet ViewModel. */
@Composable
fun SendPanel(
    snapshot: RoundtableSnapshot.Wallet,
    onAction: (RoundtableAction) -> Unit,
    walletUiState: RoundtableWalletUiState,
    modifier: Modifier = Modifier,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val sectionGap = if (wide) 36.dp else 30.dp
    val draft = walletUiState.activeSendDraft
    val recipient = draft.recipient
    val amount = draft.amount
    val feeRate = draft.feeRate
    val recoveredPreparationId = walletUiState.recoveredPreparationId
    val enabled = !walletUiState.preparingPayment && !walletUiState.preparationRecoveryPending && !walletUiState.preparationRecoveryUnavailable && !walletUiState.preparationUncertain
    fun edit(next: org.roundtable.RoundtableSendDraft) {
        onAction(RoundtableAction.EditSendDraft(snapshot.identity.walletId, next))
    }
    val parsedAmount = parsePaymentInteger(amount, MAX_PAYMENT_SATS)
    val parsedFeeRate = parsePaymentInteger(feeRate, MAX_PAYMENT_FEE_RATE)
    var pasteFailed by remember(snapshot.identity.walletId, recipient) { mutableStateOf(false) }
    val trimmedRecipient = recipient.trim()
    // Show the script's dust floor while editing. Native preparation validates the decoded output.
    val dustFloor = dustFloorSats(trimmedRecipient)
    val belowDust = parsedAmount != null && parsedAmount > 0 && dustFloor != null && parsedAmount < dustFloor
    // This hint describes the displayed snapshot. Native preparation checks current inputs
    // and fees; a cached balance must not block that fresh check.
    val validAmount = parsedAmount != null
    val validFee = parsedFeeRate != null
    val overBalance = snapshot.hasSyncedBalance && parsedAmount != null && parsedAmount > snapshot.displayBalanceSats
    val ready = trimmedRecipient.isNotEmpty() && !belowDust &&
        validAmount && validFee
    val selectedPreset = FeePresets.firstOrNull { it.rate == parsedFeeRate && feeRate == it.rate.toString() }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .testTag("wallet_payment_composer"),
    ) {
        val recoveryParent = draft.recoveryParent
        Text(
            text = if (recoveryParent != null) "Recovery replacement" else "Sending",
            style = RoundtableType.displayTitle(if (wide) RoundtableType.title26 else RoundtableType.headerTitle),
            color = colors.ink,
        )
        if (recoveryParent != null) Text(
            "The original payment (${recoveryParent.take(12)}…) can still confirm. This draft spends the same coins. Review its amount and fee before approving it.",
            style = RoundtableType.footnote12, color = roundtableColors.ink(65),
        )
        // Design: the amount row sits `margin-top:12px` under SENDING on the phone (HTML 1088) and
        // `margin-top:14px` on the wide frame (HTML 2893).
        Spacer(Modifier.height(if (wide) 14.dp else 12.dp))
        AmountInput(
            value = amount,
            onValueChange = { edit(draft.copy(amount = it)) },
            enabled = enabled,
            testTag = "payment_amount",
        )
        Spacer(Modifier.height(if (wide) 10.dp else 9.dp))
        Text(
            text = when {
                amount.isNotEmpty() && !validAmount -> org.roundtable.paymentAmountInBitcoin(amount)
                    ?: "Enter a whole number of sats between 1 and 2,100,000,000,000,000."
                overBalance -> "Above the displayed balance"
                belowDust -> "Below the smallest amount this kind of address can receive " +
                    "(${formatSats(requireNotNull(dustFloor))} sats)"
                !snapshot.hasSyncedBalance -> "Waiting for first sync"
                else -> "Wallet balance ${formatSats(snapshot.displayBalanceSats)} sats"
            },
            style = if (wide) RoundtableType.footnote13 else RoundtableType.footnote12,
            // Design `amtSub`: always ink 32%; the over-balance line is a wording change only.
            color = colors.ink(32),
        )

        Spacer(Modifier.height(sectionGap))
        Kicker(text = "To")
        Spacer(Modifier.height(if (wide) 12.dp else 10.dp))
        RuledInput(
            value = recipient,
            onValueChange = { pasteFailed = false; edit(draft.copy(recipient = it)) },
            enabled = enabled,
            placeholder = "Bitcoin address",
            style = RuledInputStyle.ADDRESS,
            // An address is longer than the field is wide. Wrap it, so all of it can be checked.
            singleLine = false,
            testTag = "payment_recipient",
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.None,
                autoCorrectEnabled = false,
                keyboardType = KeyboardType.Text,
            ),
            trailing = { PasteAction(onPaste = {
                pasteFailed = false
                edit(draft.copy(recipient = it))
            }, onUnavailable = { pasteFailed = true }, enabled = enabled) },
        )

        if (pasteFailed) {
            Text("Couldn’t paste an address. Type it or paste directly into the address field.",
                style = RoundtableType.bodySub13, color = colors.dead)
        }
        Spacer(Modifier.height(sectionGap))
        Kicker(text = "Fee")
        Spacer(Modifier.height(if (wide) 14.dp else 12.dp))
        ChipRow {
            FeePresets.forEach { preset ->
                FeeChip(
                    label = preset.label,
                    rate = "${preset.rate} sat/vB",
                    selected = selectedPreset === preset,
                    onClick = { edit(draft.copy(feeRate = preset.rate.toString())) },
                    enabled = enabled,
                    modifier = Modifier.weight(1f),
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        RuledInput(
            value = feeRate,
            onValueChange = { edit(draft.copy(feeRate = it)) },
            enabled = enabled,
            placeholder = "0",
            style = RuledInputStyle.ADDRESS,
            label = "Fee rate",
            testTag = "payment_fee_rate",
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            trailing = {
                Text(text = "sat/vB", style = RoundtableType.monoValue13, color = colors.ink(45))
            },
        )
        Spacer(Modifier.height(14.dp))
        Text(
            text = when {
                feeRate.isNotEmpty() && !validFee -> "Enter a whole-number fee rate between 1 and 10,000 sat/vB."
                selectedPreset != null -> "Preset rates, not live estimates."
                else -> "Custom fee rate."
            },
            style = RoundtableType.bodySub13,
            color = colors.ink(if (wide) 45 else 55),
        )

        if (walletUiState.preparationUncertain || walletUiState.preparationRecoveryUnavailable) {
            LaunchedEffect(snapshot.identity.walletId) {
                var interval = 1_000L
                while (true) {
                    delay(interval)
                    onAction(RoundtableAction.RetryPreparationRecovery)
                    interval = (interval * 2).coerceAtMost(30_000L)
                }
            }
        }
        Spacer(Modifier.height(if (wide) sectionGap else 22.dp))
        PrimaryPill(
            label = when {
                walletUiState.preparingPayment -> "Preparing payment…"
                recoveredPreparationId != null -> "Open saved payment"
                draft.recoveryParent != null -> "Review replacement"
                else -> "Review payment"
            },
            enabled = (ready || recoveredPreparationId != null) && enabled && !snapshot.storagePending,
            testTag = "wallet_propose_spend",
            // Design: full width at `height:60px` on the phone (HTML 1140); `height:58px;width:300px`
            // on the wide frame (HTML 2944). 58 keeps pill16 and the .985 press, which is what both
            // frames draw.
            height = if (wide) 58 else 60,
            modifier = if (wide) Modifier.width(300.dp) else Modifier,
            onClick = {
                if (snapshot.storagePending) return@PrimaryPill
                if (recoveredPreparationId != null && enabled) {
                    onAction(RoundtableAction.OpenMotion(recoveredPreparationId))
                } else if (ready && enabled) {
                    onAction(
                        RoundtableAction.PreparePayment(
                            recipient = recipient.trim(),
                            amountSats = requireNotNull(parsedAmount),
                            feeRateSatsPerVbyte = requireNotNull(parsedFeeRate),
                            walletId = snapshot.identity.walletId,
                            recoveryParent = draft.recoveryParent,
                        ),
                    )
                }
            },
        )
        Text(
            text = "Requires ${snapshot.threshold} approvals.",
            style = if (wide) RoundtableType.footnote13 else RoundtableType.footnote12,
            color = colors.ink(32),
            // Design `margin:12px 0 34px` on the phone (HTML 1141) and `margin-top:14px` inside a
            // `0 0 72px` column on the wide frame (HTML 2887, 2946). The trailing space is the
            // list's own bottom padding in [SendScreen], so nothing is added below the sentence.
            modifier = if (wide) {
                Modifier
                    .widthIn(max = 440.dp)
                    .padding(top = 14.dp)
            } else {
                Modifier.padding(top = 12.dp)
            },
        )
    }
}

/**
 * The smallest amount [address] can receive, by the script its form implies (Bitcoin Core's dust
 * threshold at the default 3000 sat/kvB relay rate): 294 for P2WPKH, 330 for P2WSH and P2TR, 546
 * for P2PKH, 540 for P2SH.
 *
 * Returns null when the form is not recognised — an unknown address is not evidence of a problem,
 * so the field stays quiet and native remains the authority that rejects it.
 */
fun dustFloorSats(address: String): Long? {
    val value = address.trim()
    if (value.isEmpty()) return null
    val lower = value.lowercase()
    return when {
        lower.startsWith("bc1q") || lower.startsWith("tb1q") || lower.startsWith("bcrt1q") ->
            when (lower.removePrefix("bcrt1").removePrefix("bc1").removePrefix("tb1").length) {
                39 -> 294L // witness v0, 20-byte program: P2WPKH
                59 -> 330L // witness v0, 32-byte program: P2WSH
                else -> null
            }
        lower.startsWith("bc1p") || lower.startsWith("tb1p") || lower.startsWith("bcrt1p") -> 330L
        // A prefix alone is not an address: "not-an-address" begins with a testnet P2PKH letter.
        // Require the base58 shape too, or say nothing.
        !value.isBase58Address() -> null
        value[0] == '1' || value[0] == 'm' || value[0] == 'n' -> 546L
        value[0] == '3' || value[0] == '2' -> 540L
        else -> null
    }
}

/** Base58Check payload length and alphabet, the shape every legacy address shares. */
private fun String.isBase58Address(): Boolean =
    length in 26..35 && all { it in BASE58_ALPHABET }

private const val BASE58_ALPHABET =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
