package org.roundtable.ui.theme

import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.roundtable.ui.platform.PlatformTextStyleNoFontPadding
import org.roundtable.ui.platform.RoundtableFonts

/**
 * Inter (variable, `wght` axis) for copy, labels and buttons. Weights 400/500/600/700 all come
 * from the single variable file via `FontVariation.Settings` (loaded per platform by
 * [RoundtableFonts]).
 */
val InterFamily: FontFamily = RoundtableFonts.inter

/**
 * Inter for the welcome headline, requesting the display optical size (`'opsz' 32`).
 *
 * The bundled `inter_variable.ttf` is Inter 3.019 (`wght` + `slnt` axes only), so the `opsz`
 * request is ignored and the headline renders in the text cut. The setting is kept so that
 * dropping in an Inter 4 variable file (`Inter[opsz,wght].ttf`, the cut the design was drawn with)
 * makes the headline match without a code change.
 */
val InterDisplayFamily: FontFamily = RoundtableFonts.interDisplay

/**
 * JetBrains Mono from the three static files. A request for 600 resolves to Bold (700), which is
 * how the design's `600 … mono` styles render here. It has none of the marks ✓ ✗ ● ○ ▲ ▼; a mono
 * row sets those in Inter with [forSymbols].
 */
val JetBrainsMonoFamily: FontFamily = RoundtableFonts.mono

/**
 * A mono style for a mark JetBrains Mono does not have (✓ ✗ ● ○). A character missing from the
 * font a style names is filled differently on every platform: from system fonts on Android,
 * desktop and iOS, and in the browser, which has only the bundled fonts, from whichever of them
 * loaded first, or as an empty box. Inter has these marks, so they are set in Inter at the row's
 * own size, weight and colour.
 */
fun TextStyle.forSymbols(): TextStyle = copy(fontFamily = InterFamily)

/** [forSymbols] for a mark inside a line of mono text. */
val SymbolSpan: SpanStyle = SpanStyle(fontFamily = InterFamily)

/** `includeFontPadding = false` where the platform has the flag. */
private val NoFontPadding: PlatformTextStyle? = PlatformTextStyleNoFontPadding
private val TextLineHeight = LineHeightStyle(LineHeightStyle.Alignment.Center, LineHeightStyle.Trim.None)
private val MarkLineHeight = LineHeightStyle(LineHeightStyle.Alignment.Center, LineHeightStyle.Trim.Both)

private fun inter(
    weight: FontWeight,
    size: Int,
    line: Int,
    tracking: TextUnit = TextUnit.Unspecified,
    family: FontFamily = InterFamily,
) = TextStyle(
    fontFamily = family,
    fontWeight = weight,
    fontSize = size.sp,
    lineHeight = line.sp,
    letterSpacing = tracking,
    platformStyle = NoFontPadding,
    lineHeightStyle = TextLineHeight,
)

private fun mono(
    weight: FontWeight,
    size: Int,
    line: Int,
    tracking: TextUnit = TextUnit.Unspecified,
) = TextStyle(
    fontFamily = JetBrainsMonoFamily,
    fontWeight = weight,
    fontSize = size.sp,
    lineHeight = line.sp,
    letterSpacing = tracking,
    platformStyle = NoFontPadding,
    lineHeightStyle = TextLineHeight,
)

/**
 * The design's type scale (SYNTHESIS §4.2). Sizes and line heights in sp, tracking in em; design px
 * map 1:1 to sp. The homepage uses Instrument Sans for its editorial copy.
 */
object RoundtableType {
    val kicker: TextStyle = mono(FontWeight.W500, 11, 11, 0.16.em)
    val kicker10: TextStyle = mono(FontWeight.W500, 10, 10, 0.16.em)
    /** Pending-card kicker: `.14em`. */
    val kickerPend: TextStyle = mono(FontWeight.W500, 10, 10, 0.14.em)
    val netLabel: TextStyle = mono(FontWeight.W700, 10, 10, 0.14.em)
    val badge: TextStyle = mono(FontWeight.W700, 9, 9, 0.12.em)
    val abandoned: TextStyle = mono(FontWeight.W700, 10, 10, 0.20.em)
    /** `600 10px/1 mono` — the count badge in the wallet's table switcher (HTML 835). */
    val badgeCount10: TextStyle = mono(FontWeight.W700, 10, 10)

    val title28: TextStyle = inter(FontWeight.W700, 28, 31, (-0.022).em)
    /** `700 26px/1.12 −.022em` — the Browse-proposals title (HTML 1487). Staged for `ui/screens/`. */
    val title26: TextStyle = inter(FontWeight.W700, 26, 29, (-0.022).em)
    /** `700 30px/1.12` — the joining / formed table name. */
    val title30: TextStyle = inter(FontWeight.W700, 30, 34, (-0.025).em)
    /**
     * `700 30px/1.1` — kept from the September port. No `700 30px/1.1` run survives in the current
     * design file (the two 30 px Inter titles at HTML 352 and 758 are both `/1.12`, i.e. [title30]),
     * but `design/archive/2026-09-10` carries it at its lines 926 and 1967 as the Payments title, so
     * this is a value the design dropped rather than one the port invented. Unreferenced.
     */
    val title30Tight: TextStyle = inter(FontWeight.W700, 30, 33, (-0.025).em)
    val title32: TextStyle = inter(FontWeight.W700, 32, 35, (-0.025).em)
    /** The welcome headline — Inter at optical size 32. */
    val headline: TextStyle = inter(FontWeight.W700, 32, 34, (-0.035).em, InterDisplayFamily)
    val welcomeHeadline: TextStyle = inter(FontWeight(650), 32, 33, (-0.04).em, RoundtableFonts.instrumentSans)
    val welcomeWordmark: TextStyle = inter(FontWeight(650), 20, 26, (-0.032).em, RoundtableFonts.instrumentSans)
    val welcomeCopy: TextStyle = inter(FontWeight.W400, 16, 24, 0.em, RoundtableFonts.instrumentSans)
    fun displayTitle(style: TextStyle): TextStyle =
        style.copy(fontFamily = RoundtableFonts.instrumentSans, fontWeight = FontWeight(650))

    val title34: TextStyle = inter(FontWeight.W700, 34, 36, (-0.028).em)
    val headerTitle: TextStyle = inter(FontWeight.W600, 17, 17)
    /** `600 16px/1.25` — the device sheet's title (HTML 1725). */
    val sheetTitle16: TextStyle = inter(FontWeight.W600, 16, 20)
    /** `600 17px/1.25` — the wide device rail's title (HTML 3424). */
    val sheetTitle17: TextStyle = inter(FontWeight.W600, 17, 21)

    val balance: TextStyle = mono(FontWeight.W700, 44, 44, (-0.045).em)
    val amountInput: TextStyle = mono(FontWeight.W700, 40, 40, (-0.045).em)
    val amountHero: TextStyle = mono(FontWeight.W700, 40, 40, (-0.03).em)
    val amountHeroSans: TextStyle = inter(FontWeight.W700, 40, 42, (-0.03).em)
    val cardAmount: TextStyle = mono(FontWeight.W700, 24, 24, (-0.03).em)
    /** `700 30px/1 mono −.04em` — the Tables needs-card amount (HTML 1645). Staged for `ui/screens/`. */
    val cardAmount30: TextStyle = mono(FontWeight.W700, 30, 30, (-0.04).em)

    val pill16: TextStyle = inter(FontWeight.W600, 16, 16)
    val pill15: TextStyle = inter(FontWeight.W600, 15, 15)
    val pill14: TextStyle = inter(FontWeight.W600, 14, 14)
    val pill13: TextStyle = inter(FontWeight.W600, 13, 13)
    /** `600 12px/1` — an alarm block's inline action (HTML 859, 868). */
    val pill12: TextStyle = inter(FontWeight.W600, 12, 12)
    /** `600 11px/1` — a segmented-control option (HTML 1392). */
    val segLabel11: TextStyle = inter(FontWeight.W600, 11, 11)
    val textPill: TextStyle = inter(FontWeight.W500, 14, 14)
    /** The welcome action row: `500 15px/1`. */
    val textPill15: TextStyle = inter(FontWeight.W500, 15, 15)
    /**
     * `500 13px/1` — the design's most common secondary link. `font:500 13px/1 Inter` appears on 23
     * lines; the bare-text links among them are HTML 599, 725 and 770 (`exitLabel`), 1760 and 1775
     * ("Stop"), and ten `‹ Back` / `‹ Wallet` / `‹ Send` links (1919, 1967, 2021, 2285 …). Pass it to
     * [org.roundtable.ui.components.TextPill]'s `style`; staged, because every one of
     * those call sites is a screen.
     */
    val textPill13: TextStyle = inter(FontWeight.W500, 13, 13)

    val rowName15: TextStyle = inter(FontWeight.W600, 15, 18)
    val rowName16: TextStyle = inter(FontWeight.W600, 16, 19)
    /** Card header title: `600 14px/1.35`. */
    val rowName14: TextStyle = inter(FontWeight.W600, 14, 19)
    val rowLabel: TextStyle = inter(FontWeight.W500, 15, 18)
    val bodySub13: TextStyle = inter(FontWeight.W400, 13, 20)
    val bodySub14: TextStyle = inter(FontWeight.W400, 14, 20)
    val body14: TextStyle = inter(FontWeight.W400, 14, 21)
    val footnote12: TextStyle = inter(FontWeight.W400, 12, 18)
    val footnote11: TextStyle = inter(FontWeight.W400, 11, 16)
    val key14: TextStyle = inter(FontWeight.W400, 14, 18)
    /** `400 12px/1.3` — the key in a compare row inside a note box (HTML 1747). */
    val key12: TextStyle = inter(FontWeight.W400, 12, 16)

    val monoValue13: TextStyle = mono(FontWeight.W500, 13, 17)
    val monoValue14: TextStyle = mono(FontWeight.W500, 14, 18)
    val monoEvent12: TextStyle = mono(FontWeight.W500, 12, 16)
    /** `600 12px/1.3 mono` — the value in a compare row inside a note box (HTML 1748). */
    val monoCompare12: TextStyle = mono(FontWeight.W700, 12, 16)
    /** `400 11px/1.3 mono` — the device line under a sheet title (HTML 1726). */
    val monoDevice11: TextStyle = mono(FontWeight.W400, 11, 14)
    val monoStatus11: TextStyle = mono(FontWeight.W400, 11, 14)
    val monoDir12: TextStyle = mono(FontWeight.W700, 12, 16)
    val monoAddress14: TextStyle = mono(FontWeight.W400, 14, 20)
    val monoInput: TextStyle = mono(FontWeight.W500, 15, 15)
    /** Mono 500 15/15 — the `sats` unit beside the balance and the amount input (ink 45%). */
    val monoUnit15: TextStyle = mono(FontWeight.W500, 15, 15)
    /** Mono 500 13/13 — the accent quorum line under a title. */
    val monoAccent13: TextStyle = mono(FontWeight.W500, 13, 13)
    /** Mono 500 12/12 — the `2-of-3` in the wallet header. */
    val monoQuorum12: TextStyle = mono(FontWeight.W500, 12, 12)
    /** Mono 500 14/22 — the relay text area. */
    val monoTextArea: TextStyle = mono(FontWeight.W500, 14, 22)
    val chipQuorum: TextStyle = mono(FontWeight.W700, 16, 16)
    val chipRate: TextStyle = mono(FontWeight.W400, 10, 10)
    val seatLabel: TextStyle = inter(FontWeight.W500, 10, 12)
    val initial: TextStyle = mono(FontWeight.W700, 10, 10, 0.04.em)
    val sigProgress: TextStyle = mono(FontWeight.W500, 11, 11, 0.16.em)
    val chevron: TextStyle = inter(FontWeight.W400, 24, 24)

    // ---- Desktop / tablet sizes (DESKTOP_SYNTHESIS §1.4). Same scale, the design's wide frame. ----

    /** The wide welcome headline: `700 56px/1.04 −.04em`, display optical size. */
    val headline56: TextStyle = inter(FontWeight.W700, 56, 58, (-0.04).em, InterDisplayFamily)
    /** `700 38px/1.06 −.028em` — joining / canceled / unavailable titles. */
    val title38: TextStyle = inter(FontWeight.W700, 38, 40, (-0.028).em)
    /** `700 40px/1.05 −.03em` — forming / invitation titles. */
    val title40: TextStyle = inter(FontWeight.W700, 40, 42, (-0.03).em)
    /** `700 64px/1 mono −.05em` — the wide wallet balance figure. */
    val balance64: TextStyle = mono(FontWeight.W700, 64, 64, (-0.05).em)
    /** `500 20px mono` — the unit beside the 64 sp balance. */
    val monoUnit20: TextStyle = mono(FontWeight.W500, 20, 20)
    val body15: TextStyle = inter(FontWeight.W400, 15, 23)
    val body16: TextStyle = inter(FontWeight.W400, 16, 24)
    val body17: TextStyle = inter(FontWeight.W400, 17, 27)
    val footnote13: TextStyle = inter(FontWeight.W400, 13, 20)
    /** `600 17px/1.2` — wide invitation / seat row names. */
    val rowName17: TextStyle = inter(FontWeight.W600, 17, 20)
    /** `400 15px` — wide fact-row keys. */
    val key15: TextStyle = inter(FontWeight.W400, 15, 19)
    val monoValue15: TextStyle = mono(FontWeight.W500, 15, 19)
    /** `500 13px/1.35 mono` — wide transport event text. */
    val monoEvent13: TextStyle = mono(FontWeight.W500, 13, 17)
    /** `400 12px/1.3 mono` — wide seat / invitation status lines. */
    val monoStatus12: TextStyle = mono(FontWeight.W400, 12, 16)
    /** `600 13px/1.3 mono` — the wide transport direction glyph. */
    val monoDir13: TextStyle = mono(FontWeight.W600, 13, 17)
    /** `600 11px/1 mono .2em` — the wide `ABANDONED` stamp. */
    val abandoned11: TextStyle = mono(FontWeight.W600, 11, 11, 0.20.em)
    /** `500 16px/1` — the wide welcome's secondary text actions. */
    val textPill16: TextStyle = inter(FontWeight.W500, 16, 16)
    /** `500 17px/1.2` — the wide join screen's invitation-row label (HTML 1991). */
    val textPill17: TextStyle = inter(FontWeight.W500, 17, 20)
    /** `600 15px/1.35` — the wide OVER card header title (the phone's is [rowName14]). */
    val cardTitle15: TextStyle = inter(FontWeight.W600, 15, 20)
    /** `500 12px/1.2` — seat labels around the 11 sp marks (130 dp wide). */
    val seatLabel12: TextStyle = inter(FontWeight.W500, 12, 14)
    /** `500 13px/1.2` — seat labels around the 13 sp forming mark (150 dp wide). */
    val seatLabel13: TextStyle = inter(FontWeight.W500, 13, 16)
    /** Sidebar brand: `600 14px/1 −.01em`. */
    val sideBrand14: TextStyle = inter(FontWeight.W600, 14, 14, (-0.01).em)
    /** Sidebar table-row name: `600 13px/1.2`. */
    val sideName13: TextStyle = inter(FontWeight.W600, 13, 16)
    /** Sidebar table-row meta: `400 10px/1.3 mono`. */
    val sideMeta10: TextStyle = mono(FontWeight.W400, 10, 13)
    /** Sidebar VIEW row label when not selected: `500 13px/1` (selected rows use [pill13]). */
    val sideRow13: TextStyle = inter(FontWeight.W500, 13, 13)
    /** Sidebar VIEW-row key hint and footer line: `500 10px/1 mono`. */
    val sideHint10: TextStyle = mono(FontWeight.W500, 10, 10)
    /** Sidebar network label: `700 9px/1 mono .14em`. */
    val sideNet: TextStyle = mono(FontWeight.W700, 9, 9, 0.14.em)
    /** Top bar title: `600 13px/1`. */
    val topTitle13: TextStyle = inter(FontWeight.W600, 13, 13)
    /** Top bar quorum / role slot: `500 11px/1 mono`. */
    val topQuorum11: TextStyle = mono(FontWeight.W500, 11, 11)
    /** The top bar's needs-chip label: `500 12px/1`. */
    val chip12: TextStyle = inter(FontWeight.W500, 12, 12)
    /** `700 28px/1 mono −.035em` — the wide pending card's amount. */
    val cardAmount28: TextStyle = mono(FontWeight.W700, 28, 28, (-0.035).em)
    /** `500 17px/1.5 mono` — the wide receive address. */
    val monoAddress17: TextStyle = mono(FontWeight.W500, 17, 25)

    /**
     * The mark's character grid: one style per layer weight, line height equal to the font size
     * and trimmed both ways so rows stack at exactly `fontSize`.
     */
    fun markText(size: TextUnit, weight: FontWeight, letterSpacing: TextUnit = 0.5.sp): TextStyle = TextStyle(
        fontFamily = JetBrainsMonoFamily,
        fontWeight = weight,
        fontSize = size,
        lineHeight = size,
        letterSpacing = letterSpacing,
        platformStyle = NoFontPadding,
        lineHeightStyle = MarkLineHeight,
    )
}
