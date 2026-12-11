/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import org.roundtable.ui.components.ActivitySpinner
import org.roundtable.ui.components.musigSurface
import org.roundtable.ui.components.frostSheenSurface
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableInvitationFacts
import org.roundtable.RoundtableWalletType
import org.roundtable.RoundtableInvitationLocalDecision
import org.roundtable.RoundtableInvitationReviewStatus
import org.roundtable.RoundtableInvitationSource
import org.roundtable.RoundtableSnapshot
import org.roundtable.initialMemberNameProblem
import org.roundtable.optionalInitialMemberName
import org.roundtable.shortPublicKey
import org.roundtable.ui.components.ReviewFactRow
import org.roundtable.ui.components.FactRow
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.RuledInput
import org.roundtable.ui.components.RuledInputStyle
import org.roundtable.ui.components.ScreenTitle
import org.roundtable.ui.components.SecondaryPill
import org.roundtable.ui.components.Sheet
import org.roundtable.ui.components.SheetVariant
import org.roundtable.ui.components.StatusDot
import org.roundtable.ui.components.TextPill
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.hairlineColor
import org.roundtable.ui.components.hoverAlpha
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.components.rtSelectable
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.musigAccent
import org.roundtable.ui.theme.frostAccent
import org.roundtable.ui.theme.postQuantumAccent

/** Invitation review shares the formation layout, but joining is still a separate, explicit decision. */
fun LazyListScope.invitationScreen(
    snapshot: RoundtableSnapshot.InvitationReview,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    initialMemberName: String = snapshot.facts.initialMemberName.orEmpty(),
    source: RoundtableInvitationSource = RoundtableInvitationSource.UNKNOWN,
) {
    item(key = "invitation_${snapshot.facts.reviewId}") {
        InvitationReview(snapshot, network, onAction, initialMemberName, source)
    }
}

@Composable
private fun InvitationReview(
    snapshot: RoundtableSnapshot.InvitationReview,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    initialMemberName: String,
    source: RoundtableInvitationSource,
) {
    val facts = snapshot.facts
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val undecided = facts.localDecision == RoundtableInvitationLocalDecision.UNDECIDED
    val open = facts.status != RoundtableInvitationReviewStatus.CANCELED && facts.status != RoundtableInvitationReviewStatus.CLOSED
    val enabled = !snapshot.saving && snapshot.decisionsAvailable && undecided && open
    var details by rememberSaveable(facts.reviewId) { mutableStateOf(false) }
    val accent = when (facts.walletType) {
        RoundtableWalletType.MUSIG2 -> colors.musigAccent
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.SCRIPT_MULTISIG -> colors.accent
        RoundtableWalletType.POST_QUANTUM -> colors.postQuantumAccent
    }
    Box(Modifier.fillMaxWidth().padding(horizontal = if (wide) 48.dp else 0.dp), contentAlignment = Alignment.TopCenter) {
        Box(Modifier.widthIn(max = 960.dp).fillMaxWidth()) {
            Column(Modifier.widthIn(max = 640.dp).fillMaxWidth().testTag("invitation_review")) {
                Spacer(Modifier.height(if (wide) 54.dp else 30.dp))
                Text("INVITATION",
                    style = RoundtableType.kicker, color = accent)
                Spacer(Modifier.height(12.dp))
                ScreenTitle(facts.tableName, heading = true,
                    style = RoundtableType.displayTitle(if (wide) RoundtableType.title34 else RoundtableType.title28))
                facts.founderName?.let {
                    Spacer(Modifier.height(8.dp))
                    Text("Invited by $it", style = RoundtableType.bodySub14, color = colors.ink(65))
                }
                Spacer(Modifier.height(if (wide) 28.dp else 22.dp))
                val secondary = colors.ink(65)
                val walletType = when (facts.walletType) {
                    RoundtableWalletType.FROST -> "FROST"
                    RoundtableWalletType.MUSIG2 -> "MuSig2"
                    RoundtableWalletType.SCRIPT_MULTISIG -> "Script multisig"
                    RoundtableWalletType.POST_QUANTUM -> "Post-quantum (experimental)"
                }
                ReviewFactRow("Wallet type", walletType, colors.ink, secondary, "invitation_wallet_type")
                ReviewFactRow("Spending policy", "${facts.threshold} of ${facts.participantCount} signatures",
                    colors.ink, secondary, "invitation_policy")
                ReviewFactRow("Your seat", "Seat ${facts.seatNumber}", colors.ink, secondary, "invitation_seat")
                ReviewFactRow("Network", facts.network.replaceFirstChar(Char::uppercase),
                    colors.ink, secondary, "invitation_network", last = true)
                if (undecided && open) {
                    Spacer(Modifier.height(22.dp))
                    InvitationName(snapshot, initialMemberName, enabled, onAction, wide)
                    val blockingMessage = when {
                        facts.requiresReopen -> "Reopen the invitation file or scan its QR code again."
                        snapshot.decisionsAvailable && !snapshot.acceptAvailable ->
                            "This invitation is for a different seat in a table on this device."
                        else -> null
                    }
                    if (blockingMessage != null) {
                        Spacer(Modifier.height(12.dp))
                        Text(blockingMessage, style = RoundtableType.bodySub13, color = secondary)
                    }
                    InvitationDecisionBar(snapshot, onAction, initialMemberName)
                } else if (!open) {
                    Spacer(Modifier.height(22.dp))
                    Text("This invitation is closed.", style = RoundtableType.bodySub14, color = secondary)
                }
                TextPill(if (details) "Hide technical details" else "Technical details", { details = !details },
                    testTag = "invitation_advanced_details", stateDescription = if (details) "Expanded" else "Collapsed",
                    height = 44, modifier = Modifier.align(Alignment.Start))
                if (details) SelectionContainer {
                    Column(Modifier.fillMaxWidth().testTag("invitation_details")) {
                        Text(invitationSourceKicker(source), style = RoundtableType.kicker10,
                            color = secondary, modifier = Modifier.padding(vertical = 12.dp))
                        InvitationFacts(facts, wide)
                        InvitationRelays(facts, wide)
                        FactRow("Founder public key", facts.founderPublic, stacked = true, testTag = "invitation_founder_public_key")
                    }
                }
                Spacer(Modifier.height(24.dp))
            }
        }
    }
}

/** Local transport metadata changes only the kicker; authenticated facts and [RoundtableInvitationFacts.draftKey] stay untouched. */
fun invitationSourceKicker(source: RoundtableInvitationSource): String = when (source) {
    RoundtableInvitationSource.FILE -> "INVITATION · OPENED FILE"
    RoundtableInvitationSource.QR -> "INVITATION · SCANNED"
    RoundtableInvitationSource.UNKNOWN -> "INVITATION"
}

/** The founder as the design names them (`{{ invFrom }}`): the authenticated name, else the short key. */
private fun RoundtableInvitationFacts.founderLabel(): String = founderName ?: founderPublic.shortPublicKey()

/** Public details remain inspectable before any decision; transport endpoints are never links. */
@Composable
private fun InvitationFacts(facts: RoundtableInvitationFacts, wide: Boolean = false) {
    FactRow("Invited by", facts.founderLabel(), testTag = "invitation_founder_name")
    FactRow("Table fingerprint", facts.tableFingerprint, stacked = true,
        valueStyle = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
        footnote = "Compare this with the sender through a trusted channel to check that you have the same invitation. It identifies this table, not a person.",
        testTag = "invitation_fingerprint")
}

/** Both relay sets, always expanded: the tests scroll to each list and read every URL. */
@Composable
private fun InvitationRelays(facts: RoundtableInvitationFacts, wide: Boolean = false) {
    val colors = roundtableColors
    Column(modifier = Modifier.fillMaxWidth().testTag("invitation_relays")) {
        RelayGroup(title = "Formation relays", urls = facts.formationRelayUrls, testTag = "invitation_formation_relays", wide = wide)
        RelayGroup(title = "Relays", urls = facts.walletRelayUrls, testTag = "invitation_wallet_relays", wide = wide)
        Text(
            text = "Named in the invitation. This device connects to the formation relays when you take your seat, and to the table’s relays once it has formed.",
            style = if (wide) RoundtableType.footnote12 else RoundtableType.footnote11,
            color = colors.ink(32),
            modifier = Modifier.padding(top = 8.dp, bottom = 12.dp),
        )
    }
}

/** One relay list: a `{title} · N specified` header row and the URLs (mono 400 12 / 13 on the wide frame, rows min 30 / 32). */
@Composable
private fun RelayGroup(title: String, urls: List<String>, testTag: String, wide: Boolean = false) {
    val colors = roundtableColors
    val count = urls.size
    Column(modifier = Modifier.fillMaxWidth().testTag(testTag)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .hairline(hairlineColor())
                .heightIn(min = if (wide) 56.dp else 48.dp)
                .padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = title,
                style = if (wide) RoundtableType.key15 else RoundtableType.key14,
                color = colors.ink(45),
                modifier = Modifier.semantics { heading() },
            )
            Text(
                text = if (count == 1) "1 specified" else "$count specified",
                style = if (wide) RoundtableType.monoValue14 else RoundtableType.monoValue13,
                color = colors.ink,
            )
        }
        // Native validation bounds these endpoints. Plain text deliberately provides no link action.
        val urlStyle = (if (wide) RoundtableType.monoEvent13 else RoundtableType.monoEvent12).copy(fontWeight = FontWeight.W400)
        urls.forEach { url ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = if (wide) 32.dp else 30.dp)
                    .padding(bottom = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = url,
                    style = urlStyle,
                    color = colors.ink(45),
                )
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun InvitationName(
    snapshot: RoundtableSnapshot.InvitationReview,
    draft: String,
    enabled: Boolean,
    onAction: (RoundtableAction) -> Unit,
    wide: Boolean = false,
) {
    val colors = roundtableColors
    val facts = snapshot.facts
    val name = draft
    val invalid = initialMemberNameProblem(optionalInitialMemberName(name)) != null
    Column(Modifier.fillMaxWidth()) {
        Text("Your name · optional", style = RoundtableType.rowName14, color = colors.ink)
        Spacer(Modifier.height(8.dp))
        RuledInput(value = name,
            onValueChange = { onAction(RoundtableAction.EditInvitationName(facts.draftKey, it)) },
            placeholder = "Name for this device", style = RuledInputStyle.LABEL44,
            enabled = enabled, testTag = "invitation_member_name", ruleColor = if (invalid) colors.dead else null)
        if (invalid) {
            Spacer(Modifier.height(8.dp))
            Text("Use a name of at most 64 UTF-8 bytes, without leading spaces, trailing spaces or control characters.",
                style = RoundtableType.footnote12, color = colors.dead, modifier = Modifier.testTag("invitation_member_name_error"))
        }
    }
}

/**
 * The connected-device row's `Change` dims to this under a pointer — HTML 289 and 2093 here, 530
 * and 2336 on the create screen, which draws the identical control. Named once because the same
 * link is written twice and the two copies must not drift, and because `.75` is a value the design
 * uses for hover alone: its press set is `.55`/`.6`/`.65`. None of the four sites declares a
 * `style-active`, so there is no press alpha to pair with it.
 */
internal const val CHANGE_SIGNER_HOVER_ALPHA: Float = 0.75f

/** The review's only decisions, aligned with its facts. */
@Composable
private fun InvitationDecisionBar(
    snapshot: RoundtableSnapshot.InvitationReview,
    onAction: (RoundtableAction) -> Unit,
    initialMemberName: String,
) {
    val facts = snapshot.facts
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val enabled = !snapshot.saving && snapshot.decisionsAvailable && !facts.requiresReopen
    var confirmingDecline by rememberSaveable(facts.reviewId) { mutableStateOf(false) }
    val join: @Composable (Modifier) -> Unit = { modifier ->
        PrimaryPill(if (snapshot.saving) "Saving…" else "Join table",
            { onAction(RoundtableAction.AcceptInvitation(facts.reviewId, optionalInitialMemberName(initialMemberName))) },
            modifier = modifier, height = 52, trailingArrow = true, testTag = "invitation_accept",
            enabled = enabled && snapshot.acceptAvailable && initialMemberNameProblem(optionalInitialMemberName(initialMemberName)) == null)
    }
    val decline: @Composable (Modifier) -> Unit = { modifier ->
        SecondaryPill("Decline invitation", { confirmingDecline = true }, modifier = modifier,
            enabled = enabled, danger = true, height = 52, testTag = "invitation_reject")
    }
    Column(Modifier.fillMaxWidth().padding(top = 24.dp, bottom = 8.dp).testTag("invitation_action_bar")) {
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            if (wide && maxWidth >= 428.dp * LocalDensity.current.fontScale) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    join(Modifier.width(208.dp))
                    decline(Modifier.width(208.dp))
                }
            } else Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                join(Modifier.fillMaxWidth())
                decline(Modifier.fillMaxWidth())
            }
        }
    }
    if (confirmingDecline && enabled) {
        Sheet(onDismiss = { confirmingDecline = false }, variant = SheetVariant.WALLET_TYPE, testTag = "invitation_decline_confirmation") {
            Text("Decline this invitation?", style = RoundtableType.displayTitle(RoundtableType.title26),
                color = colors.ink, modifier = Modifier.semantics { heading() })
            Spacer(Modifier.height(12.dp))
            Text("Declining stops setup for everyone.", style = RoundtableType.body14, color = colors.ink(75))
            Spacer(Modifier.height(24.dp))
            SecondaryPill("Decline invitation", {
                confirmingDecline = false
                onAction(RoundtableAction.RejectInvitation(facts.reviewId))
            }, danger = true, filled = true, testTag = "invitation_reject_confirm")
            Spacer(Modifier.height(8.dp))
            TextPill("Cancel", { confirmingDecline = false }, testTag = "invitation_reject_cancel")
        }
    }
}
