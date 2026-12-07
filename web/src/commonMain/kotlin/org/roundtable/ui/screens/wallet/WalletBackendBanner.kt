package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

import org.roundtable.RoundtableAction
import org.roundtable.RoundtableBackendHealth
import org.roundtable.RoundtableSnapshot

/** The saved snapshot owns the notice and the action offered for it. */
@Composable
internal fun WalletBackendBanner(snapshot: RoundtableSnapshot.Wallet, onAction: (RoundtableAction) -> Unit, modifier: Modifier = Modifier) {
    if (!snapshot.requiresReopen && !snapshot.canRetryWalletUpdates) return
    val reopen = snapshot.requiresReopen
    val colors = roundtableColors
    if (!reopen) {
        val status = if (snapshot.backendHealth == RoundtableBackendHealth.UNAVAILABLE)
            "Reconnecting to Bitcoin" else "Updating wallet activity"
        Column(modifier.fillMaxWidth().testTag("wallet_backend_unavailable")
            .semantics { liveRegion = LiveRegionMode.Polite }) {
            Text(status, style = RoundtableType.rowName15, color = colors.ink,
                modifier = Modifier.testTag("wallet_backend_title"))
            Text("Balances and activity may be out of date.", style = RoundtableType.bodySub13, color = colors.textInk(65),
                modifier = Modifier.testTag("wallet_backend_message"))
        }
        return
    }
    val title = "Table stopped"
    val action = "Reopen table"
    val shape = RoundedCornerShape(12.dp)
    BoxWithConstraints(modifier.fillMaxWidth().testTag("wallet_stopped")
        .semantics { liveRegion = LiveRegionMode.Polite }
        .clip(shape).background(colors.alarmBg).border(1.dp, colors.alarmRule, shape)
        .drawBehind { drawRect(colors.alarm, size = Size(4.dp.toPx(), size.height)) }
        .padding(start = 18.dp, end = 14.dp, top = 12.dp, bottom = 12.dp)) {
        val message: @Composable () -> Unit = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, style = RoundtableType.rowName15,
                    color = colors.alarm, modifier = Modifier.testTag("wallet_backend_title"))
                Text("Reopen the saved table to continue.",
                    style = RoundtableType.bodySub13, color = colors.ink(75),
                    modifier = Modifier.testTag("wallet_backend_message"))
            }
        }
        val reopenAction: @Composable () -> Unit = {
            Box(Modifier.heightIn(min = 44.dp)
                .rtClickable({ onAction(RoundtableAction.RetryOpenTable) },
                    testTag = "wallet_reopen_table", contentDescription = action)
                .padding(horizontal = 14.dp), contentAlignment = Alignment.Center) {
                Text(action, style = RoundtableType.pill13, color = colors.alarm)
            }
        }
        if (maxWidth >= 520.dp * LocalDensity.current.fontScale) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                Box(Modifier.weight(1f)) { message() }
                reopenAction()
            }
        } else Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            message()
            reopenAction()
        }
    }
}
