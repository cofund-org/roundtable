package org.roundtable.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableType

/** Review facts stay in the primary card, with room for both columns and larger text. */
@Composable
internal fun ReviewFactRow(label: String, value: String, ink: Color, secondary: Color, tag: String, last: Boolean = false) {
    val fontScale = LocalDensity.current.fontScale
    BoxWithConstraints(Modifier.fillMaxWidth().testTag(tag)
        .hairline(ink.copy(alpha = .18f), top = false, bottom = !last)) {
        val stacked = maxWidth < 260.dp * fontScale
        if (stacked) Column(Modifier.fillMaxWidth().padding(vertical = 10.dp)) {
            Text(label, style = RoundtableType.body14, color = secondary)
            Spacer(Modifier.height(4.dp))
            Text(value, style = RoundtableType.rowName15, color = ink)
        } else Row(Modifier.fillMaxWidth().heightIn(min = 44.dp).padding(vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            Text(label, style = RoundtableType.body14, color = secondary, modifier = Modifier.weight(1f))
            Text(value, style = RoundtableType.rowName15, color = ink, textAlign = TextAlign.End, modifier = Modifier.weight(1.3f))
        }
    }
}
