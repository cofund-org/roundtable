package org.roundtable.ui.components

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.rtIn

/** `↑` (accent, something this device published) or `↓` (good, something that arrived). */
enum class TransportDirection(val glyph: String) { UP("↑"), DOWN("↓") }

/**
 * One transport row: direction, event (monoEvent12), who (footnote11 ink 32%), time
 * (monoStatus11). A null [time] omits the slot — rows synthesized from snapshot state carry no
 * timestamp.
 */
data class TransportRow(
    val direction: TransportDirection,
    val event: String,
    val who: String? = null,
    val time: String? = "now",
    val testTag: String? = null,
    val key: Any? = null,
)

/**
 * Transport row skeleton: hairline top, content min height 44 with 9 dp vertical padding (46 /
 * 10 dp on invitation detail — the design's `min-height` is content-box, so a row is at least
 * 62 / 66 dp tall), the direction glyph in an 11 dp column, event + who stacked, time on the
 * right. Enters with `rtIn .28s steps(4)`. The phone row is HTML 405-411; the invitation-detail one
 * is 329-335, under the TRANSPORT kicker at 326.
 *
 * [wide] is the design's desktop row (HTML 2428-2434, and 2133-2139 for the taller invite row):
 * dir mono 600 13, event mono 500 13, who Inter 400 12, time mono 400 12, padding 11 (12 on the
 * taller invite / joining rows).
 */
@Composable
fun TransportRowItem(
    row: TransportRow,
    modifier: Modifier = Modifier,
    minHeight: Int = 44,
    animateIn: Boolean = true,
    wide: Boolean = false,
) {
    val colors = roundtableColors
    val dirColor = if (row.direction == TransportDirection.DOWN) colors.good else colors.accent
    TransportSkeleton(
        modifier = modifier,
        minHeight = minHeight,
        animateIn = animateIn,
        testTag = row.testTag,
        leading = {
            Text(
                text = row.direction.glyph,
                style = if (wide) RoundtableType.monoDir13 else RoundtableType.monoDir12,
                color = dirColor,
            )
        },
        event = row.event,
        who = row.who,
        time = row.time,
        wide = wide,
    )
}

@Composable
private fun TransportSkeleton(
    modifier: Modifier,
    minHeight: Int,
    animateIn: Boolean,
    testTag: String?,
    leading: @Composable () -> Unit,
    event: String,
    who: String?,
    time: String?,
    eventColor: Color? = null,
    eventTestTag: String? = null,
    whoTestTag: String? = null,
    wide: Boolean = false,
) {
    val colors = roundtableColors
    val vertical = when {
        wide -> if (minHeight >= 46) 12.dp else 11.dp
        minHeight >= 46 -> 10.dp
        else -> 9.dp
    }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .optionalTestTag(testTag)
            .then(if (animateIn) Modifier.rtIn() else Modifier)
            .hairline(hairlineColor())
            .heightIn(min = minHeight.dp + vertical * 2)
            .padding(vertical = vertical),
        verticalAlignment = Alignment.Top,
    ) {
        Box(Modifier.width(11.dp).padding(top = 1.dp), contentAlignment = Alignment.TopStart) { leading() }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = event,
                style = if (wide) RoundtableType.monoEvent13 else RoundtableType.monoEvent12,
                color = eventColor ?: colors.ink,
                modifier = Modifier.optionalTestTag(eventTestTag),
            )
            if (who != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = who,
                    style = if (wide) RoundtableType.footnote12 else RoundtableType.footnote11,
                    color = colors.ink(32),
                    modifier = Modifier.optionalTestTag(whoTestTag),
                )
            }
        }
        if (time != null) {
            Spacer(Modifier.width(10.dp))
            Text(
                text = time,
                style = if (wide) RoundtableType.monoStatus12 else RoundtableType.monoStatus11,
                color = colors.ink(32),
            )
        }
    }
}

/**
 * The TRANSPORT list; renders the `no events yet` row when [rows] is empty. Rows are keyed by
 * [TransportRow.key] (their index when null) so an entrance plays once, on the row that appeared.
 */
@Composable
fun TransportLog(
    rows: List<TransportRow>,
    modifier: Modifier = Modifier,
    minHeight: Int = 44,
    emptyText: String = "no events yet",
    emptyTestTag: String? = null,
    animateIn: Boolean = true,
    wide: Boolean = false,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        if (rows.isEmpty()) {
            TransportEmptyRow(text = emptyText, minHeight = minHeight, testTag = emptyTestTag, wide = wide)
        } else {
            rows.forEachIndexed { index, row ->
                key(row.key ?: index) {
                    TransportRowItem(row = row, minHeight = minHeight, animateIn = animateIn, wide = wide)
                }
            }
        }
    }
}

/** The empty-state row: hairline top, `no events yet` in mono 400 12 (13 on the wide frame) ink 32%. */
@Composable
fun TransportEmptyRow(
    modifier: Modifier = Modifier,
    text: String = "no events yet",
    minHeight: Int = 44,
    testTag: String? = null,
    wide: Boolean = false,
) {
    val colors = roundtableColors
    Row(
        modifier = modifier
            .fillMaxWidth()
            .optionalTestTag(testTag)
            .hairline(hairlineColor())
            .heightIn(min = minHeight.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = text,
            style = (if (wide) RoundtableType.monoEvent13 else RoundtableType.monoEvent12)
                .copy(fontWeight = androidx.compose.ui.text.font.FontWeight.W400),
            color = colors.ink(32),
        )
    }
}

/**
 * Tone of a [NoticeRow] dot: SUCCESS good, PROGRESS ink 45%, ATTENTION accent, ERROR dead.
 * The integration step maps the app's `StatusTone` onto this.
 */
enum class NoticeTone { SUCCESS, PROGRESS, ATTENTION, ERROR }

@Composable
fun NoticeTone.color(): Color = when (this) {
    NoticeTone.SUCCESS -> roundtableColors.good
    NoticeTone.PROGRESS -> roundtableColors.ink(45)
    NoticeTone.ATTENTION -> roundtableColors.accent
    NoticeTone.ERROR -> roundtableColors.dead
}

/**
 * A status line in the transport skeleton with a 5 dp [StatusDot] in the tone colour instead of
 * an arrow; only the dot carries the tone — the event text stays ink, as every transport row
 * does. [text] and [detail] are separate text nodes (tests match them exactly).
 */
@Composable
fun NoticeRow(
    text: String,
    tone: NoticeTone,
    modifier: Modifier = Modifier,
    detail: String? = null,
    testTag: String? = null,
    textTestTag: String? = null,
    detailTestTag: String? = null,
    time: String? = null,
    minHeight: Int = 44,
    animateIn: Boolean = false,
) {
    val dot = tone.color()
    TransportSkeleton(
        modifier = modifier,
        minHeight = minHeight,
        animateIn = animateIn,
        testTag = testTag,
        leading = {
            Box(Modifier.height(RoundtableType.monoEvent12.lineHeight.value.dp), contentAlignment = Alignment.Center) {
                StatusDot(color = dot, size = 5)
            }
        },
        event = text,
        who = detail,
        time = time,
        eventTestTag = textTestTag,
        whoTestTag = detailTestTag,
    )
}
