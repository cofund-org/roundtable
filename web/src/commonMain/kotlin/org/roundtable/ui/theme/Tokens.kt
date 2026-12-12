package org.roundtable.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver

/**
 * The design's `:root` colour tokens (design/RoundTable Wallet.dc.html line 14 for `--accent` and
 * `--live`, line 17 dark, line 18 light), one instance per theme. Every grey in the app is an alpha
 * step of [ink] (`color-mix(in srgb, var(--ink) N%, transparent)` in the design) — never a
 * hard-coded grey — so the helpers [ink], [good], [dead], [accent], [bg] and [page] take the
 * design's integer percentage verbatim.
 *
 * Two revisions declare 46 properties between them: the 34 of the handoff file cited above, and
 * twelve more that a later canvas revision adds. 27 are here. The 19 left out, and why — the use
 * counts are `var(--x)` occurrences across all 5,559 lines of the handoff file, not just the first
 * half of it:
 *
 * - `--scope` (12 uses), `--scopeDim` (13), `--scopeBg` (1), `--scopeRule` (2), `--scopeGrid` (1)
 *   and, as their failure voice, `--alarmDim` (5) and `--alarmGrid` (1). All 35 uses colour one
 *   feature: the key check ("Check this key · Signs a one-time challenge", L918-L924; its member
 *   rows and progress segments L5117-L5148, its surfaces L5221-L5225, the table-row status it
 *   drives L4700-L4752). Every one sits behind `hcheck` or `tChecking`. A key check is on the
 *   explicit out-of-scope list, so the feature is not built and the palette has nothing to colour.
 * - the twelve `--gR1`…`--gEdge` glass-recipe values exist only in the later revision (its L18/19),
 *   which adds them beside a `mark-canvas.js` (its L13) that the handoff's dependency list
 *   (design/SOURCE.json) does not carry. Nothing reads them in any part of that revision we can
 *   fetch, and the handoff file does not mention them at all; we draw the mark in `ui/mark/`.
 */
@Immutable
data class RoundtableColors(
    /** Screen ground, primary-pill foreground, the ABANDONED plate. */
    val bg: Color,
    /** Cards, sheets, the tab-bar pill, unselected chips. */
    val surf: Color,
    /** The OVER card and text areas. */
    val surf2: Color,
    /** Pressed / selected rows. */
    val surf3: Color,
    /** The "waiting on a human" card. */
    val pend: Color,
    /** The `···` sent pill. */
    val chip: Color,
    /** Text and the primary-pill background. */
    val ink: Color,
    /** Success, `↓` arrows, seated. */
    val good: Color,
    /** Abandoned, reject, errors — the only red. */
    val dead: Color,
    /** The one thing waiting on a human (seats are keys). */
    val accent: Color,
    /** The mark's hot layer. */
    val live: Color,
    /** Sheet scrim. */
    val scrim: Color,
    /** Dialogs and the file-picker sheet. */
    val panel: Color,
    /** Picker scrim base. */
    val page: Color,
    /** `--sheet` — the ground of the device / wallet-type sheets, one step above [panel]. */
    val sheet: Color,
    /** `--sheetScrim` — the backdrop those sheets sit on (a dark dimmer in both themes). */
    val sheetScrim: Color,
    /**
     * `--glass` — the design's translucent ground of the WIDE device panel (L3419), paired with
     * `backdrop-filter`. We do not paint it: without the frost it is a hole. The rail uses
     * opaque [sheet] instead (P1).
     */
    val glass: Color,
    /**
     * `--glassEdge` — the 1 px hairline along a leading edge: a sheet's top (L1719) and the WIDE
     * rail's left border (L3419).
     */
    val glassEdge: Color,
    /**
     * `--glassShadow` — the colour of that rail's outer shadow (L3419). Its geometry (`-30px 0
     * 80px`, a leftward wash, no spread) is not a colour and belongs to whatever draws it. Dark
     * declares `none`, which is [Color.Transparent] here, so a consumer that always draws the
     * shadow draws nothing in the dark theme.
     */
    val glassShadow: Color,
    /** `--alarm` — the warning voice: an alarm icon, its inline action, an error title. */
    val alarm: Color,
    /** `--alarmBg` — the inset warning block's ground. */
    val alarmBg: Color,
    /** `--alarmRule` — that block's 1 px border (and the escape-hatch input's underline). */
    val alarmRule: Color,
    /** `rtBusy` hue steps, violet → blue → cyan → teal → magenta (OKLCH converted to sRGB). */
    val busy0: Color,
    val busy1: Color,
    val busy2: Color,
    val busy3: Color,
    val busy4: Color,
    val isDark: Boolean,
    /** Minimum opacity for secondary text on a colored surface, in percent. */
    val minimumTextOpacity: Int = 0,
    /** The accent as small text: the light theme's accent is too pale to read at 12 px. */
    val accentText: Color = if (isDark) Color(0xFFA996F5) else Color(0xFF6A50D8),
) {
    /** The five busy hues in `rtBusy` order (stored once; `rtBusyColor` reads it every 360 ms). */
    val busy: List<Color> = listOf(busy0, busy1, busy2, busy3, busy4)

    val proposalLoadingSurface: Color get() = if (isDark) surf3 else Color(0xFFECECEC)

    /** A caution that is not a failure: a developer-log warning's text, ground and rule. */
    val warn: Color get() = if (isDark) Color(0xFFE9B949) else Color(0xFF7A5200)
    val warnBg: Color get() = if (isDark) Color(0xFF1C1604) else Color(0xFFFFF6DC)
    val warnRule: Color get() = if (isDark) Color(0xFF3A2E0A) else Color(0xFFEEDFA9)
    /** `ink N%` — the ink colour at alpha `pct / 100`. */
    fun ink(pct: Int): Color = ink.copy(alpha = pct / 100f)
    fun textInk(pct: Int): Color = ink(pct.coerceAtLeast(minimumTextOpacity))
    fun good(pct: Int): Color = good.copy(alpha = pct / 100f)
    fun dead(pct: Int): Color = dead.copy(alpha = pct / 100f)
    val previewGround: Color get() = accent(10).compositeOver(bg)

    fun accent(pct: Int): Color = accent.copy(alpha = pct / 100f)
    fun bg(pct: Int): Color = bg.copy(alpha = pct / 100f)
    fun page(pct: Int): Color = page.copy(alpha = pct / 100f)
}

val RoundtableDarkColors: RoundtableColors = RoundtableColors(
    bg = Color(0xFF000000),
    surf = Color(0xFF111111),
    surf2 = Color(0xFF0A0A0A),
    surf3 = Color(0xFF1C1C1C),
    pend = Color(0xFF150F28),
    chip = Color(0xFF1E1E1E),
    ink = Color(0xFFF5F4F2),
    good = Color(0xFF8FCB9B),
    dead = Color(0xFFFF5A4D),
    accent = Color(0xFF8C74EE),
    live = Color(0xFFF5F4F2),
    scrim = Color(0f, 0f, 0f, 0.9f),
    panel = Color(0xFF0D0D0D),
    page = Color(0xFF0A0A0A),
    sheet = Color(0xFF101010),
    sheetScrim = Color(0f, 0f, 0f, 0.55f),
    // `rgba(14,14,14,.82)` — one step off the `panel` ground, not black, so the blur behind it
    // still reads.
    glass = Color(0xFF0E0E0E).copy(alpha = 0.82f),
    glassEdge = Color(1f, 1f, 1f, 0.10f),
    // `none`: the dark rail carries no shadow, only its `glassEdge` border.
    glassShadow = Color.Transparent,
    alarm = Color(0xFFFF5A4D),
    alarmBg = Color(0xFF140B0B),
    alarmRule = Color(0xFF3D1B18),
    busy0 = Color(0xFFC09EFF),
    busy1 = Color(0xFF79B8FF),
    busy2 = Color(0xFF0ED4F6),
    busy3 = Color(0xFF22DCB3),
    busy4 = Color(0xFFF682D3),
    isDark = true,
)

val RoundtableLightColors: RoundtableColors = RoundtableColors(
    bg = Color(0xFFFBFAF7),
    surf = Color(0xFFF4F2ED),
    surf2 = Color(0xFFF6F4EF),
    surf3 = Color(0xFFE9E6DF),
    pend = Color(0xFFF3EFFF),
    chip = Color(0xFFEFECE6),
    ink = Color(0xFF141414),
    good = Color(0xFF2F8A52),
    dead = Color(0xFFD42D1F),
    accent = Color(0xFF8C74EE),
    live = Color(0xFF141414),
    scrim = Color(0f, 0f, 0f, 0.45f),
    panel = Color(0xFFFBFAF7),
    page = Color(0xFFF3F1EC),
    sheet = Color(0xFFFBFAF7),
    // `rgba(20,20,20,.28)` — a dark dimmer even in the light theme, unlike the light-on-light
    // `page` wash the picker uses.
    sheetScrim = Color(0xFF141414).copy(alpha = 0.28f),
    // `rgba(251,250,247,.72)` — the `bg` cream at 72%, so the rail lightens what is behind it.
    glass = Color(0xFFFBFAF7).copy(alpha = 0.72f),
    glassEdge = Color(1f, 1f, 1f, 0.65f),
    // `-30px 0 80px rgba(20,20,20,.14)` — only the colour; the offset and blur belong to the rail.
    glassShadow = Color(0xFF141414).copy(alpha = 0.14f),
    alarm = Color(0xFFC0271B),
    alarmBg = Color(0xFFFBF1EF),
    alarmRule = Color(0xFFEBCFCB),
    busy0 = Color(0xFF814EDF),
    busy1 = Color(0xFF1A6FE1),
    busy2 = Color(0xFF008DAD),
    busy3 = Color(0xFF009471),
    busy4 = Color(0xFFBD2D9A),
    isDark = false,
)

/**
 * Defaults to the dark set so every composable renders correctly under a bare `MaterialTheme {}`
 * (three UI tests do exactly that) — `RoundtableTheme` overrides it from the theme preference.
 */
val LocalRoundtableColors = staticCompositionLocalOf { RoundtableDarkColors }

/** The current token set. */
val roundtableColors: RoundtableColors
    @Composable
    @ReadOnlyComposable
    get() = LocalRoundtableColors.current

/** MuSig2 identity: the same deep purple for marks and sheen surfaces in either theme. */
val RoundtableColors.musigAccent: Color get() = Color(0xFF5B3FC9)
val RoundtableColors.musigHighlight: Color get() = Color(0xFF6A4BDC)

/** FROST identity is independent from success, waiting and failure colors. */
val RoundtableColors.frostAccent: Color get() = if (isDark) Color(0xFF93D9FF) else Color(0xFF17628F)
val RoundtableColors.frostSurface: Color get() = if (isDark) Color(0xFF12304A) else Color(0xFFE8F5FF)
val RoundtableColors.frostHighlight: Color get() = if (isDark) Color(0xFF174B6B) else Color(0xFFD6ECFF)

/**
 * Post-quantum identity ("Ember accent"): one orange ramp for the type tile and badge, the network
 * label and the pending proposal, and, through [forNetwork], the accent of every screen showing a
 * Shrincsnet table. Pills stay ink. Independent from success, waiting and failure colors.
 *
 * Light ramp: pq-50 #FFF6EF, pq-100 #FFE9D8, pq-200 #F9CDAA, pq-500 #E86A24, pq-600 #CF5410,
 * pq-700 #AE440B (text on paper, 5:1). Dark: the same hues lifted for black.
 */
val RoundtableColors.postQuantumAccent: Color get() = if (isDark) Color(0xFFF08A4B) else Color(0xFFAE440B)
/** The glyph on the Post-quantum tile. */
val RoundtableColors.postQuantumIcon: Color get() = if (isDark) Color(0xFFF08A4B) else Color(0xFFCF5410)
/** The tile's metal: a soft vertical fade with a hairline edge. */
val RoundtableColors.postQuantumTileTop: Color get() = if (isDark) Color(0xFF2E170A) else Color(0xFFFFF1E6)
val RoundtableColors.postQuantumTileBottom: Color get() = if (isDark) Color(0xFF1C0D05) else Color(0xFFFFE9D8)
/** Hairlines around the tile and the badge. */
val RoundtableColors.postQuantumHairline: Color get() = if (isDark) Color(0xFF5E2C11) else Color(0xFFF9CDAA)
/** The badge's ground. */
val RoundtableColors.postQuantumBadgeSurface: Color get() = if (isDark) Color(0xFF2A1408) else Color(0xFFFFF6EF)
/** The pending proposal card, in place of the lavender `pend`, and its hairline edge. */
val RoundtableColors.postQuantumSurface: Color get() = if (isDark) Color(0xFF140A05) else Color(0xFFFFF6EF)
val RoundtableColors.postQuantumEdge: Color get() = if (isDark) Color(0xFF2E1A0D) else Color(0xFFF6E2D2)
/** Signing progress on that card: pq-500 over a warm track. */
val RoundtableColors.postQuantumBar: Color get() = if (isDark) Color(0xFFF08A4B) else Color(0xFFE86A24)
val RoundtableColors.postQuantumTrack: Color get() = if (isDark) Color(0xFF2A1A0F) else Color(0xFFF1DCCB)

/**
 * The colours for a page showing [network]. Shrincsnet is the Post-quantum network, so all of its
 * screens take the ember ramp in place of the violet: the accent (links, progress, chevrons,
 * counts), the accent as text, and the "waiting on you" ground. Every other network keeps the set.
 *
 * The accent is pq-600 in the light theme, not pq-500: it is often small text, and pq-600 reads at
 * 4.1:1 on paper where pq-500 is 3.1:1 (the violet is 3.4:1). Text-only uses take [accentText],
 * pq-700 at 5.5:1. The dark theme's ember is 8.4:1 on black.
 */
fun RoundtableColors.forNetwork(network: String): RoundtableColors =
    if (network.trim().lowercase() != "shrincsnet") this
    else copy(accent = postQuantumIcon, accentText = postQuantumAccent, pend = postQuantumSurface)

/**
 * The theme's own set, before [forNetwork] changed it for the network on screen. Things that are not
 * that network's (another table's row, the research-preview banner) colour themselves from it.
 */
val LocalThemeColors = staticCompositionLocalOf<RoundtableColors?> { null }

/** The colours for a table on [network]: its own network's, whatever the page shows; the page's when unknown. */
@Composable
fun colorsForTable(network: String?): RoundtableColors =
    if (network == null) roundtableColors else (LocalThemeColors.current ?: roundtableColors).forNetwork(network)
