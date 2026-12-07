/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.shell

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** The design's desktop page gutter: `padding: 56px 76px` on Joining / Invitation / Canceled. */
val StageGutter: Dp = 76.dp

/** The design's desktop page top / bottom padding on the 400 | flex frames. */
val StageVerticalPadding: Dp = 56.dp

/**
 * The design's `400 | flex` frame (Joining, Invitation detail, Canceled, Formation failed):
 * a [Row] with [contentPadding] (`56 76`), a fixed [leftWidth] left column and a `weight(1f)`
 * right column that starts [rightTopPadding] lower (`padding-top: 52px`, lining its first kicker
 * up under the left column's back link + kicker), [gap] apart. Pure layout: the whole page
 * scrolls as one item of the caller's list, nothing here scrolls.
 */
@Composable
fun TwoColumnStage(
    modifier: Modifier = Modifier,
    leftWidth: Dp = 400.dp,
    contentPadding: PaddingValues = PaddingValues(horizontal = StageGutter, vertical = StageVerticalPadding),
    gap: Dp = 56.dp,
    rightTopPadding: Dp = 52.dp,
    left: @Composable ColumnScope.() -> Unit,
    right: @Composable ColumnScope.() -> Unit,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(contentPadding),
        horizontalArrangement = Arrangement.spacedBy(gap),
        verticalAlignment = Alignment.Top,
    ) {
        Column(modifier = Modifier.width(leftWidth), content = left)
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(top = rightTopPadding),
            content = right,
        )
    }
}

/**
 * The design's forming stage: full-bleed, a `weight(1f)` left column that scrolls on its own
 * ([leftScrollState]; pass `null` when the caller owns the scrolling) padded `44 60 56 76`, and a
 * pinned right column [rightFraction] of the width (max [rightMaxWidth]) with [right] centred in it
 * — the mark at 50% / 50% of the column.
 *
 * Needs a bounded height: fill the window, or inside a `LazyColumn` give the item
 * `Modifier.fillParentMaxHeight()` (a scrolling column cannot be measured with an unbounded
 * height).
 */
@Composable
fun SplitStage(
    modifier: Modifier = Modifier,
    leftPadding: PaddingValues = PaddingValues(start = StageGutter, top = 44.dp, end = 60.dp, bottom = StageVerticalPadding),
    rightFraction: Float = 0.46f,
    rightMaxWidth: Dp = 620.dp,
    leftScrollState: ScrollState? = rememberScrollState(),
    /** Applied to the scrolling left column itself, so a caller can tag the real scroll container. */
    leftModifier: Modifier = Modifier,
    left: @Composable ColumnScope.() -> Unit,
    right: @Composable BoxScope.() -> Unit,
) {
    Row(modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxHeight()
                .then(if (leftScrollState != null) Modifier.verticalScroll(leftScrollState) else Modifier)
                .then(leftModifier)
                .padding(leftPadding),
            content = left,
        )
        Box(
            modifier = Modifier
                .fillMaxWidth(rightFraction)
                .widthIn(max = rightMaxWidth)
                .fillMaxHeight(),
            contentAlignment = Alignment.Center,
            content = right,
        )
    }
}

/**
 * A centred content column of at most [width] (the design's 720 / 620 / 560 columns): fills the
 * available width below that, so a narrow window shrinks the column instead of clipping it.
 */
@Composable
fun ContentColumn(
    width: Dp,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Box(
        modifier = modifier.fillMaxWidth(),
        contentAlignment = Alignment.TopCenter,
    ) {
        // Cap first, then fill: `widthIn` enforces the incoming constraints, so after
        // `fillMaxWidth()` (tight at the parent width) the cap would never apply.
        Column(
            modifier = Modifier
                .widthIn(max = width)
                .fillMaxWidth(),
            content = content,
        )
    }
}
