package org.roundtable.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/** One tab: label + the test tag the tests look for (`navigation_wallet`, …). */
data class TabSpec(
    val label: String,
    val testTag: String,
    val contentDescription: String? = null,
    val enabled: Boolean = true,
)

/**
 * The bottom tab bar (Scaffold `bottomBar`): opaque `bg`, 6 dp top padding, an inner `surf` pill
 * with a 1 dp ink 9% border, r 22, padding 6, 4 dp gaps; tabs 80×50, r 16, pill13, active ink 10%
 * fill / ink, inactive ink 42%. Pads for the navigation bar.
 */
@Composable
fun TabBar(
    tabs: List<TabSpec>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = roundtableColors
    val measurer = rememberTextMeasurer()
    val density = LocalDensity.current
    val labelWidth = with(density) {
        tabs.maxOfOrNull { measurer.measure(it.label, RoundtableType.pill13).size.width }?.toDp() ?: 0.dp
    }
    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.bg)
            .navigationBarsPadding()
            .padding(top = 6.dp, bottom = 12.dp),
        contentAlignment = Alignment.TopCenter,
    ) {
        val multiple = tabs.size > 3 || labelWidth + 8.dp > 80.dp ||
            84.dp * tabs.size + 8.dp > maxWidth - 24.dp
        val contentWidth = minOf(420.dp, maxWidth - 24.dp) - 12.dp
        val columns = if (!multiple) tabs.size else listOf(tabs.size, 2, 1).first { count ->
            (contentWidth - 4.dp * (count - 1)) / count >= labelWidth + 8.dp || count == 1
        }
        Column(
            modifier = Modifier
                .then(if (multiple) Modifier.padding(horizontal = 12.dp).widthIn(max = 420.dp).fillMaxWidth() else Modifier)
                .testTag(if (columns < tabs.size) "navigation_tabs_wrapped" else "navigation_tabs_single_row")
                .clip(RoundedCornerShape(22.dp))
                .background(colors.surf)
                .border(1.dp, colors.ink(9), RoundedCornerShape(22.dp))
                .padding(6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            tabs.withIndex().toList().chunked(columns.coerceAtLeast(1)).forEach { row ->
                Row(modifier = if (multiple) Modifier.fillMaxWidth() else Modifier,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    row.forEach { (index, tab) ->
                        NavigationTab(tab, index == selectedIndex, multiple) { onSelect(index) }
                    }
                }
            }
        }
    }
}

@Composable
private fun RowScope.NavigationTab(tab: TabSpec, selected: Boolean, flexibleWidth: Boolean, onSelect: () -> Unit) {
    val colors = roundtableColors
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = Modifier
            .then(if (flexibleWidth) Modifier.weight(1f) else Modifier.width(80.dp))
            .heightIn(min = 50.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(if (selected) colors.ink(10) else Color.Transparent)
            .rtSelectable(selected = selected, enabled = tab.enabled, onClick = onSelect,
                interactionSource = interaction, testTag = tab.testTag),
        contentAlignment = Alignment.Center,
    ) {
        Text(text = tab.label, style = RoundtableType.pill13, maxLines = 1,
            modifier = Modifier.padding(vertical = 8.dp),
            color = if (!tab.enabled) colors.ink(22) else if (selected) colors.ink else colors.ink(42))
    }
}
