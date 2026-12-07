/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens.wallet

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import org.roundtable.ui.components.DisclosureCaret
import org.roundtable.ui.components.hairline
import org.roundtable.ui.components.rtClickable
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

@Composable
internal fun InlineReviewDisclosure(label: String, tag: String, content: @Composable () -> Unit) {
    var expanded by rememberSaveable(label) { mutableStateOf(false) }
    val colors = roundtableColors
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().testTag(tag).hairline(colors.ink(18), top = true, bottom = false)
            .semantics { stateDescription = if (expanded) "Expanded" else "Collapsed" }
            .rtClickable({ expanded = !expanded }, role = Role.Button)
            .heightIn(min = 44.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            Text(label, style = RoundtableType.body14, color = colors.ink)
            DisclosureCaret(expanded, colors.accent, Modifier.clearAndSetSemantics {})
        }
        if (expanded) content()
    }
}
