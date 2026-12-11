/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableCreateForm
import org.roundtable.RoundtableQuorum
import org.roundtable.RoundtableTableDraft
import org.roundtable.RoundtableWalletType
import org.roundtable.frostSigningRule
import org.roundtable.RoundtableHostCapabilities
import org.roundtable.RoundtableTableNameProblem
import org.roundtable.tableNameProblem

import org.roundtable.ui.components.hoverAlpha
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.components.rtSelectable
import org.roundtable.initialMemberNameProblem
import org.roundtable.optionalInitialMemberName
import org.roundtable.ui.components.ChipRow
import org.roundtable.ui.components.HairlineRow
import org.roundtable.ui.components.Kicker
import org.roundtable.ui.components.PrimaryPill
import org.roundtable.ui.components.QuorumChip
import org.roundtable.ui.components.RuledInput
import org.roundtable.ui.components.RuledInputStyle
import org.roundtable.ui.components.StatusDot
import org.roundtable.ui.mark.Mark
import org.roundtable.ui.mark.MarkConfig
import org.roundtable.ui.mark.MarkConfigs
import org.roundtable.ui.mark.MarkSeatLabel
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.shell.TwoColumnStage
import org.roundtable.ui.components.BackLink
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.frostAccent

/**
 * `NEW TABLE`: the one screen where a founder chooses anything.
 *
 * The name is mandatory. Its error appears only once the founder has tried to continue — the
 * design does not scold an empty field somebody has not finished with yet — and clears as soon
 * as what is typed would be accepted. The quorum drives the mark's seat count live, so the
 * choice reads as a table rather than a ratio.
 *
 * The shared ViewModel retains the draft when the founder navigates back.
 */
@Composable
fun CreateScreen(
    onAction: (RoundtableAction) -> Unit,
    markFrame: Int,
    enabled: Boolean = true,
    form: RoundtableCreateForm = RoundtableCreateForm(),
    message: String? = null,
    capabilities: RoundtableHostCapabilities = RoundtableHostCapabilities(),
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val name = form.draft.name
    val quorum = form.draft.quorum
    val interactive = enabled && !form.saving

    val problem = tableNameProblem(name)
    val onName: (String) -> Unit = { onAction(RoundtableAction.EditCreateDraft(form.draft.copy(name = it))) }
    val onSubmit = { onAction(RoundtableAction.SubmitCreateTable) }
    val back = { onAction(RoundtableAction.BackToWelcome) }

    Box(
        Modifier
            .fillMaxSize()
            .background(colors.bg)
            .verticalScroll(remember { ScrollState(0) })
            .testTag("create_table"),
    ) {
        if (wide) {
            Column(Modifier.fillMaxWidth()) {
                BackLink(
                    onClick = back,
                    modifier = Modifier.padding(start = 48.dp, top = 28.dp),
                    testTag = "back_to_welcome",
                    contentDescription = "Back to welcome screen",
                    enabled = interactive,
                )
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                    TwoColumnStage(
                        modifier = Modifier.widthIn(max = 960.dp),
                        leftWidth = 440.dp,
                        gap = 56.dp,
                        contentPadding = PaddingValues(horizontal = 24.dp, vertical = 32.dp),
                        rightTopPadding = 25.dp,
                        left = {
                            CreateForm(
                                name = name,
                                onName = onName,
                                quorum = quorum,
                                onQuorum = { onAction(RoundtableAction.EditCreateDraft(form.draft.copy(quorum = it))) },
                                showError = form.attempted && problem != null,
                                problem = problem,
                                onSubmit = onSubmit,
                                enabled = interactive,
                                form = form,
                                canCreateFrost = capabilities.canCreateFrost, canCreatePostQuantum = capabilities.canCreatePostQuantum,
                                onAction = onAction, message = message,
                                mark = null,
                                wide = true,
                            )
                        },
                        right = { QuorumMark(markFrame, MarkConfigs.SeatWide, quorum, form.draft.initialMemberName, form.draft.walletType) },
                    )
                }
            }
        } else {
            Column(
                Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp, vertical = 20.dp),
            ) {
                BackLink(
                    onClick = back,
                    testTag = "back_to_welcome",
                    contentDescription = "Back to welcome screen",
                    enabled = interactive,
                )
                Spacer(Modifier.height(14.dp))
                CreateForm(
                    name = name,
                    onName = onName,
                    quorum = quorum,
                    onQuorum = { onAction(RoundtableAction.EditCreateDraft(form.draft.copy(quorum = it))) },
                    showError = form.attempted && problem != null,
                    problem = problem,
                    onSubmit = onSubmit,
                    enabled = interactive,
                    form = form,
                        canCreateFrost = capabilities.canCreateFrost, canCreatePostQuantum = capabilities.canCreatePostQuantum,
                                onAction = onAction, message = message,
                    mark = { QuorumMark(markFrame, MarkConfigs.Seat, quorum, form.draft.initialMemberName, form.draft.walletType) },
                )
            }
        }
    }
}

/**
 * The form. [mark] is null on the wide frame, where the mark has its own column.
 *
 * [wide] switches the design's two sets of sizes (HTML 466-545 against 2286-2350): the same rows,
 * one step larger and with the centred phone quorum line set left.
 */
@Composable
private fun CreateForm(
    name: String,
    onName: (String) -> Unit,
    quorum: RoundtableQuorum,
    onQuorum: (RoundtableQuorum) -> Unit,
    showError: Boolean,
    problem: RoundtableTableNameProblem?,
    onSubmit: () -> Unit,
    enabled: Boolean,
    form: RoundtableCreateForm,
    canCreateFrost: Boolean,
    canCreatePostQuantum: Boolean,
    onAction: (RoundtableAction) -> Unit,
    message: String?,
    mark: (@Composable ColumnScope.() -> Unit)?,
    wide: Boolean = false,
) {
    val colors = roundtableColors
    // `500 12px/1.4` on the phone, `500 13px/1.4` wide (HTML 471, 2291).
    val noteStyle = if (wide) {
        RoundtableType.textPill13.copy(lineHeight = 18.sp)
    } else {
        RoundtableType.chip12.copy(lineHeight = 17.sp)
    }
    Column(modifier = Modifier.fillMaxWidth()) {
        Kicker("NEW TABLE", testTag = "create_kicker")
        Spacer(Modifier.height(if (wide) 14.dp else 12.dp))
        RuledInput(
            value = name,
            onValueChange = onName,
            placeholder = "Name this table",
            style = RuledInputStyle.TITLE,
            enabled = enabled,
            testTag = "create_table_name",
            ruleColor = if (showError) colors.dead else null,
            wide = wide,
            titleTextStyle = RoundtableType.displayTitle(if (wide) RoundtableType.title38 else RoundtableType.title28),
        )
        if (showError) {
            Spacer(Modifier.height(if (wide) 12.dp else 10.dp))
            Text(
                text = nameErrorCopy(problem),
                style = noteStyle,
                color = colors.dead,
                modifier = Modifier.testTag("create_table_name_error"),
            )
        }

        Spacer(Modifier.height(if (wide) 8.dp else 6.dp))
        CreateWalletTypePicker(
            draft = form.draft,
            onDraft = { onAction(RoundtableAction.EditCreateDraft(it)) },
            enabled = enabled,
            canCreateFrost = canCreateFrost,
            wide = wide,
            canCreatePostQuantum = canCreatePostQuantum,
        )
        Spacer(Modifier.height(if (wide) 30.dp else 26.dp))
        val musig = form.draft.walletType == RoundtableWalletType.MUSIG2
        Kicker(if (musig) "SEATS" else "SIGNATURES REQUIRED")
        Spacer(Modifier.height(if (wide) 14.dp else 12.dp))
        ChipRow(modifier = Modifier.height(IntrinsicSize.Min), gap = if (wide) 10.dp else 8.dp) {
            RoundtableQuorum.offered(form.draft.walletType).forEach { option ->
                QuorumChip(
                    label = if (musig) option.members.toString() else option.label,
                    musig = musig,
                    wide = wide,
                    selected = option == quorum,
                    onClick = { onQuorum(option) },
                    enabled = enabled,
                    testTag = "create_quorum_${option.threshold}of${option.members}",
                    modifier = Modifier.weight(1f).fillMaxHeight(),
                )
            }
        }

        if (mark != null) {
            // HTML 479: the ring box carries its own height, so the gap above it is 4.
            Spacer(Modifier.height(4.dp))
            mark()
        }

        // HTML 493: the line sits directly under the ring box, centred with 12 px of side padding;
        // HTML 2299 sets it left at 15 px, 16 under the chips, because the ring is its own column.
        Spacer(Modifier.height(if (wide) 16.dp else 0.dp))
        Text(
            text = when (form.draft.walletType) {
                RoundtableWalletType.MUSIG2 -> "${quorum.members} of ${quorum.members} keys required.\nEvery seat must participate in each payment."
                RoundtableWalletType.FROST -> "${if (quorum.members == 2) "Both members" else "All ${quorum.members} members"} help set up this wallet. ${frostSigningRule(quorum.threshold, quorum.members)}.\n\nThis device holds your key. Recovery needs your phrase and the table’s recovery file."
                RoundtableWalletType.SCRIPT_MULTISIG -> "Any ${quorum.threshold} of ${quorum.members} keys can approve a payment."
                RoundtableWalletType.POST_QUANTUM -> "Any ${quorum.threshold} of ${quorum.members} keys can approve a payment.\n\nExperimental: post-quantum signatures on Shrincsnet, with test coins only."
            },
            style = if (wide) RoundtableType.body15 else RoundtableType.bodySub13,
            color = colors.ink(55),
            textAlign = if (wide) TextAlign.Start else TextAlign.Center,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = if (wide) 0.dp else 12.dp)
                .testTag("create_quorum_line"),
        )

        // HTML 495 / 2301: the seat row starts `margin-top:30px` below, 38 wide.
        Spacer(Modifier.height(if (wide) 38.dp else 30.dp))
        val ownName = form.draft.initialMemberName.orEmpty()
        val ownProblem = initialMemberNameProblem(optionalInitialMemberName(ownName))
        RuledInput(value = ownName,
            onValueChange = { onAction(RoundtableAction.EditCreateDraft(form.draft.copy(initialMemberName = it))) },
            placeholder = "Your name", label = "Your seat", style = RuledInputStyle.INLINE,
            wide = wide,
            enabled = enabled, testTag = "create_member_name",
            ruleColor = when {
                form.attempted && ownProblem != null -> colors.dead
                else -> null
            })
        Spacer(Modifier.height(if (wide) 10.dp else 9.dp))
        Text(text = when {
            form.attempted && ownProblem != null -> nameErrorCopy(ownProblem)
            ownName.isNotBlank() && ownProblem == null -> "Your seat is labeled ‘$ownName’ on this device."
            else -> "Optional label for your seat on this device."
        }, style = if (wide) RoundtableType.footnote13 else RoundtableType.footnote12,
            color = when {
                form.attempted && ownProblem != null -> colors.dead
                else -> colors.ink(32)
            },
            modifier = Modifier.testTag(when {
                form.attempted && ownProblem != null -> "create_member_name_error"
                else -> "create_member_name_hint"
            }))

        if (message != null) {
            Spacer(Modifier.height(14.dp))
            Text(message, style = RoundtableType.bodySub13, color = colors.dead, modifier = Modifier.testTag("command_error"))
        }
        // HTML 544-545 / 2350: the phone's pill fills the width at 60; the wide one is 260×58 at 36.
        Spacer(Modifier.height(if (wide) 36.dp else 26.dp))
        PrimaryPill(
            label = if (form.saving) "Creating invitations…" else "Create invitations",
            onClick = onSubmit,
            enabled = enabled,
            testTag = "create_invitations",
            height = if (wide) 58 else 60,
            modifier = if (wide) Modifier.width(260.dp) else Modifier.fillMaxWidth(),
        )
    }
}

/**
 * One signing-method choice (HTML 500-506 / 2306-2312): a 16 dp ring with a 7 dp dot, 14 dp left of
 * a `600 15/1.2` title over a `400 12/1.4` ink 45% line, on a row ruled ink 7% along its top edge
 * and at least 58 dp tall (62 wide).
 *
 * The ring is painted in ink, not in the accent: the design derives both its border and its dot
 * from `smDevBorder` / `smDevDot` (HTML 4795-4798), which are `var(--ink)` when chosen and ink 25%
 * / transparent when not. The same derivations drive the invitation screen's copy of this control.
 */
@Composable
private fun SignerChoiceRow(
    title: String,
    body: String,
    selected: Boolean,
    enabled: Boolean,
    minHeight: Int,
    bottomRule: Boolean,
    testTag: String,
    onClick: () -> Unit,
) {
    val colors = roundtableColors
    HairlineRow(
        modifier = Modifier.rtSelectable(selected, onClick, enabled, testTag = testTag),
        verticalPadding = 8,
        minHeight = minHeight,
        bottomRule = bottomRule,
    ) {
        Box(
            Modifier
                .size(16.dp)
                .border(1.5.dp, if (selected) colors.ink else colors.ink(25), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            if (selected) StatusDot(color = colors.ink, size = 7)
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = RoundtableType.rowName15, color = if (enabled) colors.ink else colors.ink(45))
            Spacer(Modifier.height(3.dp))
            Text(body, style = RoundtableType.key12, color = colors.ink(45))
        }
    }
}

/**
 * The chosen seat count, drawn as the table it will become. The box is the config's own container
 * (HTML 479: `height:224px` around the design's smaller 6.5 px grid) — without it the box collapses
 * onto the grid and the top seat's label has nowhere to sit.
 */
@Composable
private fun QuorumMark(frame: Int, config: MarkConfig, quorum: RoundtableQuorum, ownName: String?, walletType: RoundtableWalletType) {
    Mark(
        frame = frame,
        accentColor = if (walletType == RoundtableWalletType.FROST) roundtableColors.frostAccent else null,
        walletType = walletType,
        config = config,
        modifier = Modifier.height(config.boxHeight),
        seatN = quorum.members,
        labels = List(quorum.members) { index -> MarkSeatLabel(
            text = if (index == 0) ownName?.takeIf { it.isNotBlank() && initialMemberNameProblem(it) == null } ?: "You" else "Seat ${index + 1}",
            lit = index == 0) },
        contentDescription = "A table with ${quorum.members} seats",
        testTag = "create_mark",
    )
}

/**
 * The design writes one line, for the empty case. The other three cannot be reached by typing
 * into the field — they guard a pasted or restored name — so they say what is wrong instead of
 * repeating the mandate.
 */
private fun nameErrorCopy(problem: RoundtableTableNameProblem?): String = when (problem) {
    RoundtableTableNameProblem.EMPTY, null -> "Give the table a name before you invite anyone."
    RoundtableTableNameProblem.TOO_LONG -> "That name is too long for an invitation to carry."
    RoundtableTableNameProblem.UNTRIMMED -> "Remove the space at the start or end of the name."
    RoundtableTableNameProblem.UNPRINTABLE -> "That name contains a character a table cannot show."
}
