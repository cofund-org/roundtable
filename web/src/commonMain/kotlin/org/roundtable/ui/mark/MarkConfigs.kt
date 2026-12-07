package org.roundtable.ui.mark

import androidx.compose.runtime.Immutable
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.DpOffset
import androidx.compose.ui.unit.dp
import org.roundtable.ui.theme.RoundtableType
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sign
import kotlin.math.sin

/**
 * One call site of `asciiLogo` (design-js-state-and-mark.md §d): the grid, the generator scale
 * `S`, the cell (mono font size = row pitch) and letter spacing, the stream rate, and the design's
 * container box. The mark is px art in the design (`6.8px/6.8px`, `8.5px/8.5px`), so [cell] and
 * [letterSpacing] are dp — the grid follows the display density, never the user's font scale, and
 * a box always contains it. [ringAlpha] is the ring layer's ink percentage (20, or 18 on the
 * approve screen). [labelPx] and [labelPad] are the `px` / `pad` of the label offset function
 * (`off(8.5, 11)` on the phone frames, `off(11, 14)` / `off(13, 18)` on the wide ones);
 * [labelWidth] and [labelStyle] are the seat labels' box width and type (110 dp / `seatLabel` on
 * the phone, 130 / `seatLabel12` and 150 / `seatLabel13` on the wide frames).
 * [abandonedStyle] and [abandonedPadding] are the dead mark's `ABANDONED` stamp: mono 700 10 /
 * padding 0 11 on the phone, `600 11 .2em` / 0 14 on the wide frames (0 16 on the forming column).
 */
@Immutable
data class MarkConfig(
    val cols: Int,
    val rows: Int,
    val scale: Double,
    val cell: Dp,
    val letterSpacing: Dp,
    val boxHeight: Dp,
    val stream: Double? = null,
    val calm: Boolean = false,
    val ringAlpha: Int = 20,
    val labelPad: Float = 11f,
    val labelPx: Float = 8.5f,
    val labelWidth: Dp = 110.dp,
    val labelStyle: TextStyle = RoundtableType.seatLabel,
    val abandonedStyle: TextStyle = RoundtableType.abandoned,
    val abandonedPadding: Dp = 11.dp,
)

object MarkConfigs {
    /** Welcome loop: 70×52, S 22, 6.8 dp cells, .3 dp tracking; the box is 354 dp but shrinkable. */
    val Welcome: MarkConfig = MarkConfig(
        cols = 70, rows = 52, scale = 22.0, cell = 6.8.dp, letterSpacing = 0.3.dp, boxHeight = 354.dp,
    )

    /** The formed hero on the Members tab: 41×29, S 13.5, 7 dp cells, full loop, 216 dp square. */
    val Mini: MarkConfig = MarkConfig(
        cols = 41, rows = 29, scale = 13.5, cell = 7.dp, letterSpacing = 0.5.dp, boxHeight = 216.dp,
    )

    /** Forming / joining / invitation: 33×23, S 11, 8.5 dp cells, stream 1.25, 296 dp box. */
    val Seat: MarkConfig = MarkConfig(
        cols = 33, rows = 23, scale = 11.0, cell = 8.5.dp, letterSpacing = 0.5.dp, boxHeight = 296.dp,
        stream = 1.25,
    )

    /** The signature ring on a payment: same grid in a 250 dp box, ring ink 18%. */
    val Approve: MarkConfig = Seat.copy(boxHeight = 250.dp, ringAlpha = 18)

    // ---- The design's DESKTOP & TABLET frame (DESKTOP_SYNTHESIS §1.4). ----

    /** The design's desktop `ABANDONED` stamp: `600 11px mono .2em`, plate padding `0 14px`. */
    private val WideAbandoned: TextStyle = RoundtableType.abandoned11
    private val WideAbandonedPadding: Dp = 14.dp

    /** Wide welcome: the same 70×52 grid at 10 dp cells, .5 dp tracking, in a 520 dp box (470 wide). */
    val WelcomeWide: MarkConfig = Welcome.copy(
        cell = 10.dp,
        letterSpacing = 0.5.dp,
        boxHeight = 520.dp,
        abandonedStyle = WideAbandoned,
        abandonedPadding = WideAbandonedPadding,
    )

    /** Joining / invitation / canceled on the wide frame: 11 dp cells in a 400 dp box, labels 130 dp / 12 sp at `off(11, 14)`. */
    val SeatWide: MarkConfig = Seat.copy(
        cell = 11.dp,
        boxHeight = 400.dp,
        labelPx = 11f,
        labelPad = 14f,
        labelWidth = 130.dp,
        labelStyle = RoundtableType.seatLabel12,
        abandonedStyle = WideAbandoned,
        abandonedPadding = WideAbandonedPadding,
    )

    /**
     * The pinned forming column: 13 dp cells, labels 150 dp / 13 sp at `off(13, 18)`; the design
     * gives this column's stamp a wider plate (`padding: 0 16px`).
     */
    val FormingWide: MarkConfig = SeatWide.copy(
        cell = 13.dp,
        labelPx = 13f,
        labelPad = 18f,
        labelWidth = 150.dp,
        labelStyle = RoundtableType.seatLabel13,
        abandonedPadding = 16.dp,
    )

    /** The wide Members hero: 41×29 at 10 dp cells in a 300 dp box. */
    val MiniWide: MarkConfig = Mini.copy(
        cell = 10.dp,
        boxHeight = 300.dp,
        abandonedStyle = WideAbandoned,
        abandonedPadding = WideAbandonedPadding,
    )

    /**
     * The wide payment-detail mark column: 12 dp cells (a 276 dp grid, so the box grows to 400 dp
     * — the 250 dp phone box would shrink it), ring ink 18%, labels 150 dp / 12 sp at `off(12, 16)`.
     */
    val ApproveWide: MarkConfig = Approve.copy(
        cell = 12.dp,
        boxHeight = 400.dp,
        labelPx = 12f,
        labelPad = 16f,
        labelWidth = 150.dp,
        labelStyle = RoundtableType.seatLabel12,
        abandonedStyle = WideAbandoned,
        abandonedPadding = WideAbandonedPadding,
    )
}

/**
 * The design's anisotropic label offset (`off(px, pad)`) for seat [index] (0-based) of [n]:
 * `x = round(cos(a) · 8.8 · 0.66 · px · 1.42)`,
 * `y = round(sin(a) · 8.8 · px + sign(sin a) · (2.53 · px + pad))`, with `a = −π/2 + i·2π/n`.
 * 8.8 = R and 2.53 = dOut in grid units for S = 11; 0.66 is the column width; 1.42 pushes labels
 * clear of the disc horizontally. Seats on the horizontal axis get no vertical push (|sin a| below
 * 1e-9 counts as 0, which the JS `=== 0` test only achieved for a = 0 — so n = 4 lands cleanly).
 * Gives (0,−107) (61,70) (−61,70) for n = 3 and (0,−107) (67,−56) (41,93) (−41,93) (−67,−56)
 * for n = 5 at px 8.5, pad 11.
 */
fun markLabelOffset(index: Int, n: Int, px: Float = 8.5f, pad: Float = 11f): DpOffset {
    val a = -kotlin.math.PI / 2 + index * 2 * kotlin.math.PI / n
    val sy = sin(a)
    val syClean = if (abs(sy) < 1e-9) 0.0 else sy
    val x = (cos(a) * 8.8 * 0.66 * px * 1.42).roundToInt()
    val y = (syClean * 8.8 * px + (if (syClean == 0.0) 0.0 else sign(syClean) * (2.53 * px + pad))).roundToInt()
    return DpOffset(x.dp, y.dp)
}
