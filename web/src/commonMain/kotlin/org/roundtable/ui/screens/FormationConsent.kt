package org.roundtable.ui.screens

import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletType
import org.roundtable.RoundtableFormationStage

import org.roundtable.RoundtableAction
import org.roundtable.RoundtableFormationProgress
import org.roundtable.ui.components.FactRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.Sheet
import org.roundtable.ui.components.SheetVariant
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.TextPill
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * The design's review-setup screen (`isReviewSetup`, HTML 643-730), folded into the formation
 * screen the app already shows rather than pushed as a screen of its own: THE SETUP rows with the
 * APPROVALS count beside them (HTML 662-672), the filled `Approve wallet setup` (HTML 700), and
 * `Reject this setup` as a text link that opens the design's two-step confirmation (HTML 706-716).
 *
 * The design's own sentence for this moment (HTML 650) is not drawn here. It sits in the slot the
 * screen's stage line already occupies — HTML 650 is the review-setup counterpart of `seatedLine`
 * at HTML 564 — so [formingStageLine] and the joining screen's wait line return it, and the block
 * opens on THE SETUP rather than repeating the instruction at a second size.
 *
 * Final consent is always a user action tied to the displayed configuration. The device review
 * above it is a separate act with its own state: a Ledger registers the wallet policy, and this
 * table is approved — or rejected — here, whatever the device has done.
 *
 * Tags: `formation_approve` (unchanged), `formation_reject` stays on the entry link the user
 * reaches first, and the destructive button behind it is `formation_reject_confirm` with
 * `formation_reject_cancel` beside it. Rejecting is one snapshot away from ending the table for
 * everyone, so it is worth the second tap; nothing is emitted until that second tap.
 */
@Composable
internal fun FormationConsent(progress: RoundtableFormationProgress?, onAction: (RoundtableAction) -> Unit, showSetupCode: Boolean = true,
    showSummary: Boolean = true, showActions: Boolean = true, showDeviceAction: Boolean = true) {
    val colors = roundtableColors

    if (progress == null || (!progress.canApprove && !progress.canReject)) return
    var confirmingReject by rememberSaveable(progress.candidateId) { mutableStateOf(false) }
    Column(Modifier.testTag("formation_consent")) {
        Spacer(Modifier.height(16.dp))

        val candidateId = progress.candidateId
        if (progress.canApprove && candidateId != null) {
            if (showSummary) {
                // HTML 662 / 672: THE SETUP on the left, the approval count the design puts on its
                // SEATS header row on the right, on one baseline.
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.Bottom,
                ) {
                    Kicker(text = "The setup", size = 10)
                    progress.approvals?.let { approvals ->
                        Text(
                            text = "APPROVALS · $approvals of ${progress.participantCount}",
                            style = RoundtableType.kickerPend,
                            color = colors.ink(45),
                            modifier = Modifier.testTag("formation_approval_line"),
                        )
                    }
                }
                // HTML 664-668: `min-height:42`, key `400 13/1.3` ink 45%, value mono `500 13/1.3`.
                progress.policySummary?.let { summary ->
                    FactRow(
                        key = "Signing rule",
                        value = summary,
                        minHeight = 42,
                        baseline = true,
                        keyStyle = RoundtableType.footnote13,
                        testTag = "formation_policy_summary",
                    )
                }
                // Where the device review names this configuration in the Ledger's own words, that
                // name is the identifier and the raw setup code is not repeated underneath it. A seat
                // whose projection named nothing keeps the code: it is then the only identifier here.
                if (showSetupCode) {
                    FactRow(
                        key = "Setup code",
                        value = candidateId.take(16),
                        minHeight = 42,
                        baseline = true,
                        keyStyle = RoundtableType.footnote13,
                        testTag = "formation_setup_code",
                    )
                }
                Spacer(Modifier.height(24.dp))
            }
            if (showActions) PrimaryPill(label = "Approve wallet setup", testTag = "formation_approve",
                onClick = { onAction(RoundtableAction.ApproveFormation(candidateId)) })
        }
        val reject = formationRejectControls(
            canReject = progress.canReject && showActions,
            confirming = confirmingReject,

        )
        if (reject.entryVisible) {
            Spacer(Modifier.height(6.dp))
            // HTML 706: `height:44; margin-top:6; align-self:center`, ink 45%. HTML 706 / 2500 light
            // it to `var(--dead)` under the pointer, not to ink: the one control here that abandons
            // the setup must not read as the way on.
            TextPill(label = "Reject this setup", testTag = "formation_reject", height = 44,
                modifier = Modifier.align(Alignment.CenterHorizontally), danger = true,
                onClick = { confirmingReject = true })
        }
        if (reject.confirmVisible) {
            Spacer(Modifier.height(12.dp))
            reject.warning?.let {
                Text(
                    text = it,
                    style = RoundtableType.bodySub13.copy(fontWeight = FontWeight.W500),
                    color = colors.dead,
                )
                Spacer(Modifier.height(12.dp))
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SecondaryPill(label = "Not now", testTag = "formation_reject_cancel", height = 58,
                    modifier = Modifier.weight(1f), onClick = { confirmingReject = false })
                SecondaryPill(label = "Reject", testTag = "formation_reject_confirm", height = 58,
                    danger = true, filled = true, modifier = Modifier.weight(1f),
                    onClick = { reject.confirmAction?.let(onAction) })
            }
        }
    }
}

/** Actions for the displayed candidate, gated by native approval and rejection authority. */
@Composable
internal fun FormationReviewActions(progress: RoundtableFormationProgress, onAction: (RoundtableAction) -> Unit) {
    val colors = roundtableColors
    val candidateId = progress.candidateId
    var confirmingReject by rememberSaveable(candidateId, progress.canReject) { mutableStateOf(false) }
    org.roundtable.ui.components.BrowserViewLayer("reject-setup", confirmingReject, false) { confirmingReject = it }
    val approve: @Composable (Modifier) -> Unit = { modifier ->
        if (progress.canApprove && candidateId != null) {
            PrimaryPill("Approve setup", { onAction(RoundtableAction.ApproveFormation(candidateId)) },
                modifier = modifier, testTag = "formation_approve", height = 52, trailingArrow = true)
        }
    }
    val reject: @Composable (Modifier) -> Unit = { modifier ->
        if (progress.canReject) {
            SecondaryPill("Reject setup", { confirmingReject = true }, modifier = modifier,
                testTag = "formation_reject", danger = true, height = 52)
        }
    }
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    BoxWithConstraints(Modifier.fillMaxWidth().testTag("formation_action_bar")) {
        val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
        val pillWidth = 185.dp * fontScale
        if (wide && maxWidth >= pillWidth * 2 + 10.dp) {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                approve(Modifier.width(pillWidth))
                reject(Modifier.width(pillWidth))
            }
        } else Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            approve(Modifier.fillMaxWidth())
            reject(Modifier.fillMaxWidth())
        }
    }
    if (confirmingReject && progress.canReject) {
        Sheet(onDismiss = { confirmingReject = false }, variant = SheetVariant.WALLET_TYPE, testTag = "formation_reject_dialog") {
            Text("Reject this setup?", style = RoundtableType.displayTitle(RoundtableType.title26),
                color = colors.ink, modifier = Modifier.semantics { heading() })
            Spacer(Modifier.height(14.dp))
            Text(formationRejectControls(true, true).warning.orEmpty(), style = RoundtableType.body14, color = colors.ink(75))
            Spacer(Modifier.height(24.dp))
            SecondaryPill("Reject setup", { onAction(RoundtableAction.RejectFormation) }, testTag = "formation_reject_confirm", danger = true, filled = true)
            Spacer(Modifier.height(12.dp))
            SecondaryPill("Keep reviewing", { confirmingReject = false }, testTag = "formation_reject_cancel")
        }
    }
}

/**
 * HTML 650: what approving does, and that the founder approves too. The design puts this in the
 * slot its `seatedLine` (HTML 564) occupies on the screen before, so both formation screens return
 * it from their stage line rather than restating it inside [FormationConsent].
 */
internal const val FormationApproveLine =
    "Approve the setup and the wallet opens. Every seat approves, including the one that started it."

/**
 * The two-step reject (HTML 706 → 708-716), as a value the screen only renders.
 *
 * [entryVisible] is the `Reject this setup` link a seat that may reject reaches first;
 * [confirmVisible] is the design's confirmation behind it — [warning] over `Not now` and the
 * destructive `Reject`. [confirmAction] is the only action either step can emit and it exists
 * only at the second step: the first tap arms the confirmation and sends nothing, because
 * rejecting ends the table for everyone and cannot be taken back.
 */
internal data class FormationRejectControls(
    val entryVisible: Boolean,
    val confirmVisible: Boolean,
    val warning: String?,
    val confirmAction: RoundtableAction?,
)

/** [FormationRejectControls] for a seat that [canReject], at the step [confirming] names. */
internal fun formationRejectControls(
    canReject: Boolean,
    confirming: Boolean,

): FormationRejectControls = when {
    !canReject -> FormationRejectControls(
        entryVisible = false, confirmVisible = false, warning = null, confirmAction = null,
    )
    !confirming -> FormationRejectControls(
        entryVisible = true, confirmVisible = false, warning = null, confirmAction = null,
    )
    else -> FormationRejectControls(
        entryVisible = false,
        confirmVisible = true,
        // HTML 710. The Ledger sentence is only true where a device review exists.
        warning = "Rejecting ends setup for everyone.",
        confirmAction = RoundtableAction.RejectFormation,
    )
}
