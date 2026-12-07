package org.roundtable.ui.mark

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Text
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.InfiniteAnimationPolicy
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Density
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.delay
import org.roundtable.RoundtableWalletType
import org.roundtable.ui.components.AbandonedOverlay
import org.roundtable.ui.platform.rememberPlatformResumed
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.musigAccent
import org.roundtable.ui.theme.roundtableColors

/** A seat label around the mark: its text and whether the seat is lit (seated / signed). */
@Immutable
data class MarkSeatLabel(val text: String, val lit: Boolean)

/** The mark's 70 ms tick. */
const val MARK_TICK_MILLIS: Long = 70L

/**
 * The 70 ms frame clock, shared by every mark on a screen. Ticks only while [running] and the
 * platform says the UI is resumed ([rememberPlatformResumed]: Android lifecycle RESUMED, desktop
 * window lifecycle STARTED, i.e. not minimised), and stops when the composable leaves the
 * composition — a pure animation
 * tick that never touches the repository. Pass `running = !dead` to freeze an abandoned mark on
 * its current frame. Frames are committed through the infinite-animation frame clock, so UI
 * tests with an auto-advancing clock see a still mark.
 */
val LocalMarkFrameOverride = staticCompositionLocalOf<Int?> { null }

@Composable
fun rememberMarkFrame(running: Boolean = true, tickMillis: Long = MARK_TICK_MILLIS): Int {
    LocalMarkFrameOverride.current?.let { return it }
    var frame by remember { mutableIntStateOf(0) }
    val resumed by rememberPlatformResumed()
    val motionScale = org.roundtable.ui.theme.rememberMotionScale()
    val active = running && resumed && motionScale > 0f
    LaunchedEffect(active, tickMillis) {
        if (!active) return@LaunchedEffect
        val tickNanos = tickMillis * 1_000_000L
        var next = 0L
        while (true) {
            val now = infiniteFrameNanos()
            if (next == 0L) {
                next = now + tickNanos
            } else if (now >= next) {
                frame += 1
                next += tickNanos
                if (now - next > tickNanos) next = now + tickNanos // never catch up in a burst
            }
            delay(((next - now) / 1_000_000L).coerceAtLeast(1L))
        }
    }
    return frame
}

/**
 * `withFrameNanos` routed through the test harness's [InfiniteAnimationPolicy] (Compose keeps
 * `withInfiniteAnimationFrameNanos` internal): an auto-advancing test clock cancels the loop
 * instead of waiting on it forever.
 */
private suspend fun infiniteFrameNanos(): Long {
    val policy = coroutineContext[InfiniteAnimationPolicy]
    return if (policy == null) withFrameNanos { it } else policy.onInfiniteOperation { withFrameNanos { it } }
}

/** The generator options for [config] plus the per-screen seating / signing state. */
fun markOptions(
    config: MarkConfig,
    seatN: Int? = null,
    seating: List<Boolean>? = null,
    signed: List<Boolean>? = null,
    sigDone: Boolean = false,
): RoundtableMarkOptions = RoundtableMarkOptions(
    seatN = seatN,
    cols = config.cols,
    rows = config.rows,
    scale = config.scale,
    stream = config.stream,
    seating = seating,
    signed = signed,
    sigDone = sigDone,
    calm = config.calm,
)

/**
 * The mark: three stacked character layers (ring 400 / dots 500 / hot 700, JetBrains Mono at the
 * config's cell size and tracking) drawn with a text measurer, one measured row per non-blank
 * line, centred in the box; seat [labels] on the design's offsets; the ABANDONED overlay when
 * [dead].
 *
 * The grid is px art: its cell is a dp size, so it follows the display density and ignores the
 * user's font scale. The box is at least the grid's size when it may grow (`Modifier.height(
 * config.boxHeight)` gives the design's container); when the box is smaller than the grid — e.g.
 * `Modifier.weight(1f)` on a short phone — the whole grid (cells, tracking, label offsets) scales
 * down uniformly to fit, so nothing is ever drawn outside the box or over neighbouring content.
 *
 * Colours: ring ink 20% (18% on approve) / dots accent (deep purple for MuSig2) / hot live;
 * dead: ink 11% / 20% / 20%. Pass [walletType] whenever the mark represents a known wallet.
 * Labels: the config's [MarkConfig.labelStyle] in a [MarkConfig.labelWidth] box (seatLabel /
 * 110 dp on the phone frames) on `off(labelPx, labelPad)`, ink 75% lit / 32% waiting (30%
 * unsigned) / 26% when dead.
 *
 * [dead] freezes the mark on the frame it died on, whatever the caller's clock does afterwards
 * (callers should still pass `running = !dead` to [rememberMarkFrame] so nothing ticks for it).
 */
@Composable
fun Mark(
    frame: Int,
    config: MarkConfig,
    modifier: Modifier = Modifier,
    seatN: Int? = null,
    seating: List<Boolean>? = null,
    signed: List<Boolean>? = null,
    sigDone: Boolean = false,
    labels: List<MarkSeatLabel> = emptyList(),
    dead: Boolean = false,
    abandonedLabel: String = "ABANDONED",
    contentDescription: String? = null,
    testTag: String? = null,
    accentColor: Color? = null,
    walletType: RoundtableWalletType? = null,
    grainAtlas: ImageBitmap? = null,
) {
    val colors = roundtableColors
    val options = remember(config, seatN, seating, signed, sigDone) {
        markOptions(config, seatN, seating, signed, sigDone)
    }
    // Captured on the recomposition where `dead` flips, then held: the frozen mid-motion frame.
    val frozenFrame = remember(dead) { frame }
    val shownFrame = if (dead) frozenFrame else frame
    val rendered = remember(shownFrame, options) { roundtableMark(shownFrame, options) }

    val ringColor = if (dead) colors.ink(11) else colors.ink(config.ringAlpha)
    val dotsColor = when {
        dead -> colors.ink(20)
        walletType == RoundtableWalletType.MUSIG2 -> colors.musigAccent
        else -> accentColor ?: colors.accent
    }
    val hotColor = if (dead) colors.ink(20) else colors.live

    val measurer = rememberTextMeasurer(cacheSize = 0)
    val density = LocalDensity.current
    val n = seatN ?: 6

    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .then(if (testTag != null) Modifier.testTag(testTag) else Modifier)
            .then(
                if (contentDescription != null) {
                    Modifier.semantics { this.contentDescription = contentDescription }
                } else {
                    Modifier
                },
            ),
        contentAlignment = Alignment.Center,
    ) {
        // The grid at the design size, then the factor (≤ 1) that fits it into a bounded box.
        val fullPitchPx = with(density) { config.cell.toPx() }
        val fullWidthPx = remember(measurer, config, density) { markRowWidths(measurer, config, 1f, FontWeight.W400, density).exact }
        val fullHeightPx = fullPitchPx * config.rows
        val maxW = constraints.maxWidth
        val maxH = constraints.maxHeight
        val fit = minOf(
            1f,
            if (maxW == Constraints.Infinity || fullWidthPx <= 0f) 1f else maxW / fullWidthPx,
            if (maxH == Constraints.Infinity || fullHeightPx <= 0f) 1f else maxH / fullHeightPx,
        ).coerceAtLeast(0.05f)

        val ringStyle = remember(config, fit, density) { markStyle(config, fit, FontWeight.W400, density) }
        val dotsStyle = remember(config, fit, density) { markStyle(config, fit, FontWeight.W500, density) }
        val hotStyle = remember(config, fit, density) { markStyle(config, fit, FontWeight.W700, density) }
        val rowPitchPx = fullPitchPx * fit
        // Each layer's row as the text engine lays it out, and as wide as the font's own design makes
        // it. In a browser on Apple systems and Windows the engine fits the font to whole pixels,
        // which at the few pixels a small mark's characters take rounds each character's width,
        // while the rows keep their exact pitch: an iPhone drew the welcome mark 8% too narrow, and
        // a slightly taller page 10% too wide. Each layer is stretched sideways to the font's own
        // width ([markRowWidths]); where nothing rounds, the stretch is 1.
        val ringRow = remember(measurer, config, fit, density) { markRowWidths(measurer, config, fit, FontWeight.W400, density) }
        val dotsRow = remember(measurer, config, fit, density) { markRowWidths(measurer, config, fit, FontWeight.W500, density) }
        val hotRow = remember(measurer, config, fit, density) { markRowWidths(measurer, config, fit, FontWeight.W700, density) }
        val rowWidthPx = ringRow.exact
        val gridWidthDp = with(density) { rowWidthPx.toDp() }
        val gridHeightDp = with(density) { (rowPitchPx * config.rows).toDp() }
        val labelPx = config.labelPx * fit

        Box(
            modifier = Modifier
                .fillMaxSize()
                .defaultMinSize(minWidth = gridWidthDp, minHeight = gridHeightDp),
            contentAlignment = Alignment.Center,
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val originX = (size.width - rowWidthPx) / 2f
                val originY = (size.height - rowPitchPx * config.rows) / 2f
                if (grainAtlas != null) {
                    drawGrainMark(grainAtlas, rendered, Offset(originX, originY), rowWidthPx / config.cols,
                        rowPitchPx, ringColor, dotsColor, hotColor)
                    return@Canvas
                }
                withTransform({ scale(ringRow.stretch, 1f, Offset(originX, 0f)) }) {
                    drawLayer(rendered.ringRows, ringStyle, ringColor, originX, originY, rowPitchPx) { text, style ->
                        measurer.measure(text, style, softWrap = false, maxLines = 1)
                    }
                }
                withTransform({ scale(dotsRow.stretch, 1f, Offset(originX, 0f)) }) {
                    drawLayer(rendered.dotRows, dotsStyle, dotsColor, originX, originY, rowPitchPx) { text, style ->
                        measurer.measure(text, style, softWrap = false, maxLines = 1)
                    }
                }
                withTransform({ scale(hotRow.stretch, 1f, Offset(originX, 0f)) }) {
                    drawLayer(rendered.hotRows, hotStyle, hotColor, originX, originY, rowPitchPx) { text, style ->
                        measurer.measure(text, style, softWrap = false, maxLines = 1)
                    }
                }
            }
            labels.forEachIndexed { index, label ->
                val off = markLabelOffset(index, n, labelPx, config.labelPad * fit)
                val color = when {
                    dead -> colors.ink(26)
                    label.lit -> colors.ink(75)
                    signed != null -> colors.ink(30)
                    else -> colors.ink(32)
                }
                Text(
                    text = label.text,
                    style = config.labelStyle,
                    color = color,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .width(config.labelWidth)
                        .offset(x = off.x, y = off.y),
                )
            }
            if (dead) {
                AbandonedOverlay(
                    label = abandonedLabel,
                    stampStyle = config.abandonedStyle,
                    platePadding = config.abandonedPadding,
                )
            }
        }
    }
}

/** A grid row's width as drawn ([drawn]) and as the font's design makes it ([exact]). */
private class MarkRowWidths(val drawn: Float, val exact: Float) {
    /** How much wider the drawn row must be stretched to be exact. */
    val stretch: Float get() = if (drawn > 0f) exact / drawn else 1f
}

/**
 * A grid row of [config] at [fit] in the layer's [weight]: as the text engine lays it out, and as
 * the font's design makes it. The second is the same row laid out with its cell [PROBE_CELL_PX]
 * high, where rounding a character's width to a whole pixel changes it by under a thousandth,
 * scaled back down. The large style is made as the drawn one is, from the dp cell, so it is the
 * drawn one enlarged on every platform: scaling its sp instead would not be, as Android turns sp
 * into pixels by a factor that falls with the size when the person's text size is above standard.
 */
private fun markRowWidths(measurer: TextMeasurer, config: MarkConfig, fit: Float, weight: FontWeight, density: Density): MarkRowWidths {
    val row = AnnotatedString("0".repeat(config.cols))
    fun width(style: TextStyle) = measurer.measure(row, style, softWrap = false, maxLines = 1).getLineRight(0)
    val drawn = width(markStyle(config, fit, weight, density))
    val enlarge = PROBE_CELL_PX / with(density) { (config.cell * fit).toPx() }
    val exact = width(markStyle(config, fit * enlarge, weight, density)) / enlarge
    return MarkRowWidths(drawn, exact)
}

private const val PROBE_CELL_PX = 1000f

/**
 * The layer style for [config] scaled by [fit]: the dp cell converted to sp through the density
 * (`Dp.toSp()` divides the font scale back out), so the glyphs track density only.
 */
private fun markStyle(config: MarkConfig, fit: Float, weight: FontWeight, density: Density): TextStyle =
    with(density) {
        RoundtableType.markText((config.cell * fit).toSp(), weight, (config.letterSpacing * fit).toSp())
    }

private inline fun androidx.compose.ui.graphics.drawscope.DrawScope.drawLayer(
    rows: List<String>,
    style: TextStyle,
    color: Color,
    originX: Float,
    originY: Float,
    pitch: Float,
    measure: (AnnotatedString, TextStyle) -> TextLayoutResult,
) {
    for (r in rows.indices) {
        val row = rows[r]
        if (row.isBlank()) continue
        val layout = measure(AnnotatedString(row), style)
        drawText(layout, color = color, topLeft = Offset(originX, originY + r * pitch))
    }
}
