package org.roundtable.ui.components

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
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import org.roundtable.ui.screens.LocalRoundtableWorkspace
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.sp
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** The network label (`SIGNET`): netLabel style, accent on welcome, ink 32% elsewhere. */
@Composable
fun NetLabel(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = roundtableColors.ink(32),
    testTag: String? = null,
) {
    Text(
        text = text.uppercase(),
        style = RoundtableType.netLabel,
        color = color,
        modifier = modifier.optionalTestTag(testTag),
    )
}

/** Product identity on the left and the active network on the right. */
@Composable
fun WelcomeHeader(
    netLabel: String,
    modifier: Modifier = Modifier,
    busy: Boolean = false,
    dead: Boolean = false,
    busyTestTag: String? = null,
    busyContentDescription: String? = null,
    onDotClick: (() -> Unit)? = null,
    wide: Boolean = false,
) {
    val colors = roundtableColors
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(if (wide) 26.dp else 44.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(if (wide) 11.dp else 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BusyDot(
                size = if (wide) 24 else 27,
                busy = busy,
                dead = dead,
                testTag = busyTestTag,
                contentDescription = busyContentDescription,
                modifier = if (onDotClick != null) Modifier.rtClickable(onClick = onDotClick) else Modifier,
            )
            Text(
                text = "RoundTable",
                style = RoundtableType.welcomeWordmark.copy(fontSize = if (wide) 22.sp else 20.sp),
                color = colors.ink,
            )
        }
        NetLabel(text = netLabel, color = colors.accent)
    }
}

/** Screen navigation on the left and an optional network label on the right. */
@Composable
fun ScreenHeader(
    onBack: (() -> Unit)?,
    modifier: Modifier = Modifier,
    backTestTag: String? = null,
    backContentDescription: String? = "Back",
    backEnabled: Boolean = true,
    netLabel: String? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 44.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        if (onBack != null) {
            BackLink(
                onClick = onBack,
                testTag = backTestTag,
                contentDescription = backContentDescription,
                enabled = backEnabled,
            )
        } else {
            Spacer(Modifier.size(32.dp, 44.dp))
        }
        if (netLabel != null) NetLabel(text = netLabel)
    }
}

/** A page title alongside the Back link and any trailing actions. */
@Composable
fun TitledHeader(
    title: String,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    backTestTag: String? = null,
    backContentDescription: String? = "Back",
    backEnabled: Boolean = true,
    titleTestTag: String? = null,
    trailing: (@Composable () -> Unit)? = null,
) {
    val colors = roundtableColors
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 44.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        BackLink(
            onClick = onBack,
            testTag = backTestTag,
            contentDescription = backContentDescription,
            enabled = backEnabled,
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = title,
            style = RoundtableType.displayTitle(RoundtableType.headerTitle),
            color = colors.ink,
            modifier = Modifier
                .weight(1f)
                .optionalTestTag(titleTestTag),
        )
        if (trailing != null) trailing()
    }
}

/**
 * Wallet: a 34 dp title row (600 15 + `2-of-3` mono 500 12 ink 45%, centred in it) with the
 * ink 32% [NetLabel] top-aligned on the right (design outer row `align-items:flex-start`). The
 * switcher presses to 60% opacity (HTML 830).
 *
 * [attention] draws the design's accent [CountBadge] after the chevron (HTML 834-835). The design
 * binds a workspace-wide `needsTotal` there; pass only a count the snapshot actually carries — the
 * per-table attention count — or leave it null.
 */
@Composable
fun WalletHeader(
    title: String,
    quorum: String,
    netLabel: String,
    onSwitchTable: () -> Unit,
    modifier: Modifier = Modifier,
    attention: Int? = null,
    titleTestTag: String? = null,
    onMembers: (() -> Unit)? = null,
    netColor: androidx.compose.ui.graphics.Color? = null,
) {
    val colors = roundtableColors
    val switchable = LocalRoundtableWorkspace.current.supportsMultipleTables
    Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(
            Modifier.weight(1f).heightIn(min = 44.dp).then(
                if (switchable) Modifier.rtClickable(onSwitchTable, testTag = "wallet_table_switcher",
                    contentDescription = "Switch table, $title") else Modifier
            ),
            verticalArrangement = Arrangement.Center,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = RoundtableType.displayTitle(RoundtableType.rowName15), color = colors.ink, maxLines = 1,
                    overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false).optionalTestTag(titleTestTag))
                if (switchable) {
                    Spacer(Modifier.width(8.dp))
                    TableSwitcherChevron(colors.ink(45))
                }
                if (attention != null && attention > 0) {
                    Spacer(Modifier.width(8.dp))
                    CountBadge(attention, testTag = "wallet_attention_badge")
                }
            }
            if (netColor == null) {
                Text("$quorum · $netLabel", style = RoundtableType.monoQuorum12, color = colors.ink(55))
            } else {
                Text(
                    androidx.compose.ui.text.buildAnnotatedString {
                        append("$quorum · ")
                        pushStyle(androidx.compose.ui.text.SpanStyle(color = netColor))
                        append(netLabel)
                        pop()
                    },
                    style = RoundtableType.monoQuorum12, color = colors.ink(55),
                )
            }
        }
        if (onMembers != null) Box(Modifier.heightIn(min = 44.dp)
            .rtClickable(onMembers, testTag = "navigation_table", contentDescription = "Members")
            .padding(start = 12.dp, end = 4.dp), contentAlignment = Alignment.Center) {
            Text("Members ›", style = RoundtableType.rowName15, color = colors.ink)
        }
    }
}

/** Kicker + title stack used directly under a header; keeps the design's 14 / 12 dp rhythm. */
@Composable
fun HeaderTitleBlock(
    kicker: String,
    title: String,
    modifier: Modifier = Modifier,
    kickerTone: KickerTone = KickerTone.MUTED,
    size: Int = 28,
    heading: Boolean = false,
    accentLine: String? = null,
    accentColor: Color? = null,
    bodySub: String? = null,
    bodySubStyle: TextStyle = RoundtableType.bodySub13,
    kickerTrailing: (@Composable () -> Unit)? = null,
    titleTestTag: String? = null,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Spacer(Modifier.height(14.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Kicker(text = kicker, tone = kickerTone)
            if (kickerTrailing != null) {
                Spacer(Modifier.width(8.dp))
                kickerTrailing()
            }
        }
        Spacer(Modifier.height(12.dp))
        ScreenTitle(
            text = title,
            size = size,
            heading = heading,
            accentLine = accentLine,
            accentColor = accentColor,
            bodySub = bodySub,
            bodySubStyle = bodySubStyle,
            testTag = titleTestTag,
        )
    }
}
