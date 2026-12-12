package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.*
import org.roundtable.ui.shell.*
import org.roundtable.ui.theme.*

/** One screen and one status derivation for both sides of every wallet setup. */
@Composable
internal fun FormationSetupScreen(
    snapshot: RoundtableSnapshot,
    network: String,
    onAction: (RoundtableAction) -> Unit,
    capabilities: RoundtableHostCapabilities = RoundtableHostCapabilities(),
) {
    if (snapshot is RoundtableSnapshot.SetupPending) {
        PendingFormationSetupScreen(snapshot, network, onAction)
        return
    }
    val creator = snapshot as? RoundtableSnapshot.CreatorFormation
    val joining = snapshot as? RoundtableSnapshot.Joining
    val progress = creator?.progress ?: joining?.progress
    val tableName = creator?.tableName ?: joining?.tableName.orEmpty()
    val threshold = creator?.threshold ?: joining?.threshold
    val n = progress?.participantCount ?: creator?.participantCount ?: 0
    val members = creator?.memberSeats ?: joining?.memberSeats.orEmpty()
    val localSeat = creator?.mySeatNumber ?: joining?.mySeatNumber
    val type = creator?.walletType ?: joining?.walletType ?: RoundtableWalletType.SCRIPT_MULTISIG
    val state = formationSetupPresentation(type, progress, creator != null)
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val tagPrefix = if (type == RoundtableWalletType.FROST) "frost" else "formation"

    val invitations = creator?.let(::formingSeats).orEmpty().filter { it.shareable }
    val review = progress?.takeIf {
        state.step == FormationSetupStep.REVIEW && it.candidateId != null && !state.stopped && !state.blocked
    }

    Column(Modifier.fillMaxWidth().testTag(if (joining != null) "joining_progress" else "${tagPrefix}_forming_progress")) {
        Box(Modifier.fillMaxWidth().padding(horizontal = if (wide) 48.dp else 0.dp), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = 960.dp).fillMaxWidth().testTag("formation_progress")) {
                FormationSetupHeading(tableName, type, state, network, onAction, showProtocol = review == null)
                if (type == RoundtableWalletType.POST_QUANTUM && !state.stopped && !state.blocked) {
                    val generating = progress?.postQuantumKeysPending == true
                    // The founder made its keys while creating the table; a member, once its join
                    // is saved (which its keys come before). Until then a member's are not begun.
                    val ready = !generating && (creator != null || progress?.ownJoinSaved == true)
                    if (generating || state.step == FormationSetupStep.MEMBERS) PostQuantumKeyGeneration(generating, ready)
                }
                if (state.step == FormationSetupStep.MEMBERS && progress != null && n > 0 && !state.stopped && !state.blocked) {
                    FormationMembershipWorkspace(type, progress, members, localSeat, creator, capabilities, onAction)
                    Spacer(Modifier.height(28.dp))
                    return@Column
                }
                val key = progress?.frost
                if (state.step == FormationSetupStep.KEY && key != null && n > 0 && !state.stopped && !state.blocked) {
                    FrostSharedKeyWorkspace(key, n)
                    Spacer(Modifier.height(28.dp))
                    return@Column
                }
                if (review != null) {
                    FormationReviewWorkspace(type, network, threshold, localSeat, n, members, review, state, onAction)
                    Spacer(Modifier.height(28.dp))
                    return@Column
                }
                BoxWithConstraints(Modifier.fillMaxWidth()) {
                    val split = maxWidth >= 760.dp * LocalDensity.current.fontScale
                    val main: @Composable ColumnScope.() -> Unit = {
                        FormationStatusCard(type, state)
                        if (state.step == FormationSetupStep.MEMBERS && !state.stopped && invitations.isNotEmpty()) {
                            Spacer(Modifier.height(20.dp))
                            Kicker("Invitations")
                            invitations.forEach { row ->
                                InvitationRow(row.seat, row.shareable,
                                    onShare = { onAction(RoundtableAction.ShareInvitation(row.seat.seatNumber)) },
                                    onQr = if (row.canShowInvitationQr(capabilities)) {
                                        { onAction(RoundtableAction.OpenInvitationQr(row.seat.seatNumber)) }
                                    } else null)
                            }
                            Text("Send each invitation only to its intended member.", style = RoundtableType.footnote12, color = colors.ink(65))
                        }
                    }
                    val aside: @Composable ColumnScope.() -> Unit = {
                        FormationSetupMembers(members, localSeat, n, progress, creator)
                    }
                    if (split) Row(horizontalArrangement = Arrangement.spacedBy(40.dp)) {
                        Column(Modifier.weight(1f), content = main)
                        Column(Modifier.width(240.dp), content = aside)
                    } else Column {
                        main()
                        Spacer(Modifier.height(12.dp))
                        aside()
                    }
                }
                Spacer(Modifier.height(28.dp))
            }
        }
    }
}

@Composable
private fun FrostSharedKeyWorkspace(key: RoundtableFrostFormationProgress, participants: Int) {
    val colors = roundtableColors
    val preparing = key.stage == RoundtableFrostFormationStage.WAITING_MEMBERS ||
        key.stage == RoundtableFrostFormationStage.AGREEING_SETUP
    val awaitingChecks = preparing || key.stage == RoundtableFrostFormationStage.KEY_CONTRIBUTIONS
    val contributions = key.keyContributions.takeUnless { preparing }
    val checks = key.keyConfirmations.takeUnless { awaitingChecks }
    val complete = contributions == participants && checks == participants
    Column(Modifier.widthIn(max = 640.dp).fillMaxWidth().testTag("frost_shared_key")) {
        FrostKeySnowflakes(active = !complete, modifier = Modifier.align(Alignment.CenterHorizontally))
        Spacer(Modifier.height(4.dp))
        FormationCountMeter("Key contributions", contributions, participants,
            colors.ink, colors.ink(65), colors.frostAccent, "frost_contributions",
            emptyCaption = if (preparing) "Preparing" else "Checking", completeAccent = colors.good)
        Spacer(Modifier.height(8.dp))
        FormationCountMeter("Key checks", checks, participants,
            colors.ink, colors.ink(65), colors.frostAccent, "frost_key_checks",
            emptyCaption = if (awaitingChecks) "Up next" else "Checking", completeAccent = colors.good)
        Spacer(Modifier.height(18.dp))
        Text(when (key.stage) {
            RoundtableFrostFormationStage.VERIFYING_RECOVERY -> "Verifying the shared key and recovery information."
            else -> "Keep RoundTable open while your devices finish."
        }, style = RoundtableType.bodySub14, color = colors.ink(65))
    }
}

internal fun formationInvitationLabel(seat: InvitationSeatSnapshot, member: RoundtableMemberSeat?): String =
    seat.member?.takeUnless { it.nameConflict }?.name?.takeIf { it.isNotBlank() }
        ?: member?.name?.takeIf { !it.isBlank() && !member.nameConflict }
        ?: "Seat ${seat.seatNumber}"

@Composable
private fun FormationMembershipWorkspace(
    type: RoundtableWalletType,
    progress: RoundtableFormationProgress,
    members: List<RoundtableMemberSeat>,
    localSeat: Int?,
    creator: RoundtableSnapshot.CreatorFormation?,
    capabilities: RoundtableHostCapabilities,
    onAction: (RoundtableAction) -> Unit,
) {
    val colors = roundtableColors
    val accent = when (type) {
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.MUSIG2 -> colors.musigAccent
        RoundtableWalletType.SCRIPT_MULTISIG -> colors.accent
        RoundtableWalletType.POST_QUANTUM -> colors.postQuantumAccent
    }
    val invitations = creator?.let(::formingSeats).orEmpty().associateBy { it.seat.seatNumber }
    Column(Modifier.widthIn(max = 640.dp).fillMaxWidth().testTag("formation_members")) {
        FormationCountMeter("Members joined", progress.claimedSeats, progress.participantCount,
            colors.ink, colors.ink(65), accent, "formation_joined_progress")
        Spacer(Modifier.height(14.dp))
        for (number in 1..progress.participantCount) {
            val member = members.firstOrNull { it.seatNumber == number }
            val invitation = invitations[number]
            val joined = member?.claimed == true || invitation?.seat?.status == InvitationSeatStatus.CLAIMED ||
                (creator != null && number == 1 && progress.claimedSeats > 0)
            val name = if (number == localSeat || joined) formationMemberName(member, number, localSeat)
                else invitation?.let { formationInvitationLabel(it.seat, member) }
                    ?: member?.name?.takeIf { it.isNotBlank() && !member.nameConflict } ?: "Seat $number"
            if (!joined && invitation?.shareable == true) {
                InvitationRow(invitation.seat, shareable = true,
                    onShare = { onAction(RoundtableAction.ShareInvitation(number)) },
                    onQr = if (invitation.canShowInvitationQr(capabilities)) {
                        { onAction(RoundtableAction.OpenInvitationQr(number)) }
                    } else null,
                    participantLabel = name, minHeight = 62)
            } else {
                val status = when {
                    joined -> "✓  Joined"
                    invitation?.seat?.status == InvitationSeatStatus.CLAIM_STATUS_UNKNOWN -> "Checking membership"
                    number == localSeat -> "Joining…"
                    else -> "Waiting to join"
                }
                HairlineRow(verticalPadding = 12, minHeight = 62,
                    horizontalArrangement = Arrangement.spacedBy(12.dp), testTag = "formation_membership_seat_$number") {
                    Text(name, modifier = Modifier.weight(1f), style = RoundtableType.rowName15, color = colors.ink)
                    Text(status, style = RoundtableType.footnote13, color = if (joined) colors.good else colors.ink(65))
                }
            }
        }
        Spacer(Modifier.fillMaxWidth().height(1.dp).background(hairlineColor()))
    }
}

@Composable
private fun FormationReviewWorkspace(
    type: RoundtableWalletType,
    network: String,
    threshold: Int?,
    localSeat: Int?,
    n: Int,
    members: List<RoundtableMemberSeat>,
    progress: RoundtableFormationProgress,
    state: FormationSetupPresentation,
    onAction: (RoundtableAction) -> Unit,
) {
    val colors = roundtableColors
    val accent = when (type) {
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.MUSIG2 -> colors.musigAccent
        else -> colors.accent
    }
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val split = maxWidth >= 730.dp * LocalDensity.current.fontScale
        val facts: @Composable ColumnScope.() -> Unit = {
            Column(Modifier.fillMaxWidth().testTag("formation_review_details")) {
                if (!state.showApproval && (!progress.ownApprovalSaved || state.working)) {
                    Text(state.title, style = RoundtableType.displayTitle(if (split) RoundtableType.title32 else RoundtableType.title26),
                        color = colors.ink, modifier = Modifier.testTag("formation_stage").semantics {
                            heading()
                            liveRegion = LiveRegionMode.Polite
                        })
                    if (state.detail.isNotBlank()) {
                        Spacer(Modifier.height(8.dp))
                        Text(state.detail, style = RoundtableType.bodySub14, color = colors.ink(65))
                    }
                    Spacer(Modifier.height(16.dp))
                }
                Column(Modifier.fillMaxWidth().hairline(colors.ink(18), top = true, bottom = false)) {
                    ReviewFactRow("Wallet type", formationProtocolLabel(type), colors.ink, colors.ink(65), "formation_review_wallet_type")
                    ReviewFactRow("Spending policy", threshold?.let { "$it of $n signatures" } ?: progress.policySummary ?: "Checking",
                        colors.ink, colors.ink(65), "formation_policy_summary")
                    ReviewFactRow("Network", network.replaceFirstChar(Char::uppercase), colors.ink, colors.ink(65), "formation_review_network")
                }
                Spacer(Modifier.height(if (split) 20.dp else 14.dp))
                FormationApprovalProgress(progress, colors.ink, colors.ink(65), accent)
            }
        }
        val roster: @Composable ColumnScope.() -> Unit = {
            Column(Modifier.fillMaxWidth().testTag("formation_members")) {
                Kicker("Members", size = 10)
                Spacer(Modifier.height(8.dp))
                repeat(n) { i ->
                    val seat = i + 1
                    FormationReviewMember(
                        members.firstOrNull { it.seatNumber == seat }, seat, localSeat, progress.candidateId,
                        colors.ink, colors.ink(65), accent, accent.copy(alpha = .08f), last = seat == n, compact = true
                    )
                }
            }
        }
        val actions: @Composable () -> Unit = {
            Spacer(Modifier.height(16.dp))
            if (state.showApproval) {
                FormationReviewActions(progress, onAction)
            } else if (state.working && state.instruction.isNotBlank()) {
                Text(state.instruction, style = RoundtableType.bodySub13, color = colors.ink(65))
            } else if (progress.ownApprovalSaved) {
                Text(
                    if (progress.localPublicationPending) "Approval saved. Waiting to send." else "✓ Your approval is saved.",
                    style = RoundtableType.textPill13,
                    color = if (progress.localPublicationPending) colors.ink(65) else colors.good,
                    modifier = Modifier.testTag("formation_own_approval_saved").semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
        }
        if (split) Row(horizontalArrangement = Arrangement.spacedBy(48.dp)) {
            Column(Modifier.weight(1.25f)) { facts(); actions() }
            Column(Modifier.weight(1f), content = roster)
        } else Column {
            facts()
            Spacer(Modifier.height(15.dp))
            roster()
            actions()
        }
    }
}
/** This uses the formation layout while the saved acceptance still has no member owner. */
@Composable
private fun PendingFormationSetupScreen(snapshot: RoundtableSnapshot.SetupPending, network: String,
    onAction: (RoundtableAction) -> Unit) {
    val context = snapshot.context
    val state = pendingSetupPresentation(snapshot.phase)
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val colors = roundtableColors
    Column(Modifier.fillMaxWidth().testTag("joining_progress")) {
        Box(Modifier.fillMaxWidth().padding(horizontal = if (wide) 48.dp else 0.dp), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = 960.dp).fillMaxWidth().testTag("formation_progress")) {
                FormationSetupHeading(pendingSetupName(context), context.walletType,
                    state, context.network.ifBlank { network }, onAction)
                Row(Modifier.widthIn(max = 640.dp).fillMaxWidth().testTag("setup_pending")
                    .semantics { liveRegion = LiveRegionMode.Polite },
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (state.working) ActivitySpinner(
                        if (context.walletType == RoundtableWalletType.FROST) colors.frostAccent else colors.accent,
                        description = "Wallet setup in progress")
                    Text(state.title, style = RoundtableType.body14, color = colors.ink)
                }
                Spacer(Modifier.height(28.dp))
            }
        }
    }
}

/** Identical heading and step placement before and after a member session attaches. */
@Composable
private fun FormationSetupHeading(tableName: String, type: RoundtableWalletType?,
    state: FormationSetupPresentation, network: String, onAction: (RoundtableAction) -> Unit, showProtocol: Boolean = true) {
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val colors = roundtableColors
    val accent = when (type) {
        RoundtableWalletType.MUSIG2 -> colors.musigAccent
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.SCRIPT_MULTISIG -> colors.accent
        RoundtableWalletType.POST_QUANTUM -> colors.postQuantumAccent
        null -> colors.ink(65)
    }
    if (wide) {
        Spacer(Modifier.height(24.dp))
        BackLink(onClick = { onAction(RoundtableAction.BackToWelcome) }, testTag = "back_to_welcome", contentDescription = "Back to tables")
        Spacer(Modifier.height(28.dp))
    } else {
        ScreenHeader(onBack = { onAction(RoundtableAction.BackToWelcome) }, backTestTag = "back_to_welcome", netLabel = network.takeUnless { state.step == FormationSetupStep.REVIEW })
        Spacer(Modifier.height(if (showProtocol) 16.dp else 8.dp))
    }
    val protocol = type?.takeIf { showProtocol }
    Text(protocol?.let { "WALLET SETUP · ${formationProtocolLabel(it).uppercase()}" } ?: "WALLET SETUP",
        style = RoundtableType.kicker, color = if (protocol == null) colors.ink(65) else accent,
        modifier = Modifier.testTag("formation_protocol"))
    Spacer(Modifier.height(12.dp))
    ScreenTitle(tableName, heading = true,
        style = RoundtableType.displayTitle(if (wide) RoundtableType.title34 else RoundtableType.title28))
    val compactReview = !wide && state.step == FormationSetupStep.REVIEW
    Spacer(Modifier.height(if (compactReview) 12.dp else 28.dp))
    FormationSetupSteps(state, type)
    Spacer(Modifier.height(if (compactReview) 14.dp else 28.dp))
}

@Composable
internal fun FormationSetupSteps(state: FormationSetupPresentation, type: RoundtableWalletType?) {
    val colors = roundtableColors
    val accent = when (type) {
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.MUSIG2 -> colors.musigAccent
        else -> colors.accent
    }
    val steps = formationSetupSteps(type)
    val fontScale = LocalDensity.current.fontScale
    val phone = LocalRoundtableLayout.current == RoundtableLayout.PHONE
    val prefix = if (type == RoundtableWalletType.FROST) "frost" else "formation"
    fun name(step: FormationSetupStep): String = when (step) {
        FormationSetupStep.MEMBERS -> "Members"
        FormationSetupStep.KEY -> "Create shared key"
        FormationSetupStep.REVIEW -> "Review wallet"
    }
    BoxWithConstraints(Modifier.fillMaxWidth().testTag("${prefix}_setup_steps")) {
        if (phone || maxWidth < (steps.size * 136).dp * fontScale) {
            val label = when {
                state.ready -> "Setup complete"
                state.stopped -> "${name(state.step)} · Setup stopped"
                else -> "${name(state.step)} · Step ${steps.indexOf(state.step) + 1} of ${steps.size}"
            }
            Text(label, style = RoundtableType.textPill13, color = if (state.stopped) colors.dead else accent,
                modifier = Modifier.testTag("${prefix}_stage_${state.step.name.lowercase()}"))
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
                steps.forEachIndexed { index, step ->
                    val complete = step.ordinal < state.step.ordinal || state.ready
                    val current = step == state.step && !state.ready
                    if (index > 0) Text("›", style = RoundtableType.bodySub13, color = colors.ink(32),
                        modifier = Modifier.clearAndSetSemantics { })
                    Text(
                        if (complete) "✓  ${name(step)}" else name(step),
                        style = if (current) RoundtableType.textPill13 else RoundtableType.bodySub13,
                        color = when {
                            current && state.stopped -> colors.dead
                            current -> accent
                            complete -> colors.ink(65)
                            else -> colors.ink(45)
                        },
                        modifier = Modifier.testTag("${prefix}_stage_${step.name.lowercase()}").semantics {
                            stateDescription = when {
                                complete -> "Complete"
                                current && state.stopped -> "Stopped"
                                current -> "Current step"
                                else -> "Upcoming"
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun FormationSetupMembers(members: List<RoundtableMemberSeat>, localSeat: Int?, n: Int,
    progress: RoundtableFormationProgress?, creator: RoundtableSnapshot.CreatorFormation?, compact: Boolean = false) {
    val colors = roundtableColors
    Column(Modifier.fillMaxWidth().testTag("formation_members")) {
        Kicker("Members", size = 10)
        Spacer(Modifier.height(8.dp))
        val seats = creator?.let(::formingSeats).orEmpty()
        repeat(n) { index ->
            val seat = index + 1
            val member = members.firstOrNull { it.seatNumber == seat }
            val joined = member?.claimed == true || progress?.completeRoster == true || (n > 0 && progress?.claimedSeats == n) ||
                (seat == 1 && creator != null) || seats.any { it.seat.seatNumber == seat && it.seat.status == InvitationSeatStatus.CLAIMED }
            HairlineRow(verticalPadding = 12) {
                Column(Modifier.weight(1f)) {
                    Text(formationMemberName(member, seat, localSeat), style = RoundtableType.rowName14, color = colors.ink)
                    if (!compact) {
                        Spacer(Modifier.height(4.dp))
                        Text(when { seat == localSeat && progress?.ownApprovalSaved == true -> "Your approval is saved"
                            joined -> "Joined"
                            seat == localSeat && progress?.ownJoinSaved == true -> "Your place is saved"
                            else -> "Waiting to join" }, style = RoundtableType.footnote12, color = colors.ink(60))
                    }
                }
            }
        }
    }
}

/** Formation and recovery share a visual language; the native state still owns every action. */
@Composable
internal fun FormationStatusCard(
    type: RoundtableWalletType?,
    state: FormationSetupPresentation,
    compact: Boolean = false,
    showInstruction: Boolean = true,

    title: String = state.title,
    detail: String = state.detail,
    titleTag: String = "formation_stage",
    content: @Composable ColumnScope.(Color) -> Unit = {},
) {
    val colors = roundtableColors
    val accent = when (type) {
        RoundtableWalletType.MUSIG2 -> colors.musigAccent
        RoundtableWalletType.FROST -> colors.frostAccent
        RoundtableWalletType.SCRIPT_MULTISIG -> colors.accent
        RoundtableWalletType.POST_QUANTUM -> colors.postQuantumAccent
        null -> colors.ink(65)
    }
    val branded = !state.stopped && !state.blocked
    val musigCard = branded && type == RoundtableWalletType.MUSIG2
    val cardInk = if (musigCard) Color.White else colors.ink
    val cardSecondary = if (musigCard) Color.White.copy(alpha = .92f) else colors.ink(75)
    val cardAccent = if (musigCard) Color.White else accent
    val surface = when {
        branded && type == RoundtableWalletType.MUSIG2 -> Modifier.musigSurface(20.dp)
        branded && type == RoundtableWalletType.FROST -> Modifier.frostSheenSurface(20.dp)
        else -> Modifier.background(accent.copy(alpha = 0.06f), RoundedCornerShape(20.dp))
            .border(1.dp, accent.copy(alpha = 0.18f), RoundedCornerShape(20.dp))
    }
    Column(Modifier.fillMaxWidth().then(surface).padding(if (compact) 18.dp else 24.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
            if (state.working && !state.needsAction)
                ActivitySpinner(cardAccent, Modifier.testTag("formation_activity"), description = "Wallet setup in progress")
            Text(when { state.stopped -> "SETUP STOPPED"; state.ready -> "READY"; state.needsAction -> "YOUR NEXT STEP"; else -> "IN PROGRESS" },
                style = RoundtableType.kicker10, color = if (state.stopped || state.blocked) colors.dead else cardAccent)
        }
        Spacer(Modifier.height(12.dp))
        Text(title, style = RoundtableType.title26, color = cardInk,
            modifier = Modifier.testTag(titleTag).semantics { liveRegion = LiveRegionMode.Polite; stateDescription = state.step.name })
        Spacer(Modifier.height(12.dp))
        Text(detail, style = RoundtableType.body14, color = cardSecondary)
        content(cardAccent)
        if (showInstruction && state.instruction.isNotBlank()) {
            Spacer(Modifier.height(18.dp))
            Text(state.instruction, style = RoundtableType.bodySub14, color = cardInk, modifier = Modifier.testTag("formation_instruction"))
        }
    }
}

/**
 * A Post-quantum seat generates its SHRINCS keys before it can join (design §4 "What the user
 * sees"): 10 to 30 seconds in a browser, in steps, so the page stays responsive. The padlocks are
 * the picture for the whole Members step, while keys are made and members join, until the setup
 * moves on to review. Under them, this seat's keys: generating, with an indeterminate bar (the
 * engine does not report how far it has got), then generated, the bar full in green. A member
 * whose key generation has not begun sees the padlocks alone.
 */
@Composable
private fun PostQuantumKeyGeneration(generating: Boolean, ready: Boolean) {
    val colors = roundtableColors
    Column(Modifier.fillMaxWidth().padding(top = 18.dp, bottom = 6.dp).testTag("post_quantum_key_generation")) {
        PostQuantumKeyPadlocks(active = true, modifier = Modifier.testTag("post_quantum_key_padlocks"))
        if (generating || ready) {
            // As wide as the Members joined meter under it.
            Column(Modifier.widthIn(max = 640.dp).fillMaxWidth().padding(top = 6.dp, bottom = 22.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically) {
                    Text(if (generating) "Generating your post-quantum keys" else "Post-quantum keys generated",
                        style = RoundtableType.rowName15, color = colors.ink,
                        modifier = Modifier.testTag(if (generating) "post_quantum_keys_generating" else "post_quantum_keys_ready"))
                    if (ready) Text("✓  Done", style = RoundtableType.bodySub13, color = colors.good)
                }
                Spacer(Modifier.height(6.dp))
                if (generating) {
                    Text("This can take up to half a minute. Keep this page open.",
                        style = RoundtableType.bodySub13, color = colors.ink(65))
                    Spacer(Modifier.height(12.dp))
                    androidx.compose.material3.LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth().height(3.dp).testTag("post_quantum_key_progress"),
                        color = colors.postQuantumAccent,
                        trackColor = colors.ink(10),
                    )
                } else {
                    Spacer(Modifier.height(6.dp))
                    androidx.compose.material3.LinearProgressIndicator(
                        progress = { 1f },
                        modifier = Modifier.fillMaxWidth().height(3.dp).testTag("post_quantum_key_progress"),
                        color = colors.good,
                        trackColor = colors.ink(10),
                        drawStopIndicator = {},
                    )
                }
            }
        }
    }
}
