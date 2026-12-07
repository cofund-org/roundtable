@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.ui.platform

import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalFontFamilyResolver
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.createFontFamilyResolver
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.platform.Font

/**
 * A browser reads files only asynchronously, while a font is read when text is
 * first laid out. The page fetches every file in [files] and installs its bytes
 * here before it starts Compose; the font families below read them back.
 */
object RoundtableWebFonts {
    /** The font files the page cannot start without, by name (each is `<name>.ttf`). */
    val files: List<String> = listOf(
        "inter_variable", "instrument_sans_variable", "jetbrains_mono_regular", "jetbrains_mono_medium", "jetbrains_mono_bold",
    )

    /**
     * The emoji font's file name. The page starts without it if it does not arrive (a cut
     * download, a host that lacks it): emoji then show as boxes, and everything else as usual.
     */
    const val EMOJI_FILE: String = "noto_color_emoji"

    private val bytes = mutableMapOf<String, ByteArray>()
    fun install(name: String, data: ByteArray) {
        require(name in files || name == EMOJI_FILE) { "Unknown RoundTable font: $name" }
        bytes[name] = data
    }
    internal fun read(name: String): ByteArray = requireNotNull(bytes[name]) { "RoundTable font not loaded: $name" }
    internal fun forget(name: String) { bytes.remove(name) }

    /**
     * Noto Color Emoji, for the emoji in what people type: table and member names, notes from
     * other members. No style names it; it is only ever a fallback (see [WithEmojiFallback]).
     * The page serves it beside the other fonts (web-host resources), with its licence.
     */
    internal val emoji: FontFamily = FontFamily(Font(EMOJI_FILE, { read(EMOJI_FILE) }, FontWeight.W400, FontStyle.Normal))
}

/** Mount with the text fonts. Switching resolvers when the fallback arrives remeasures
 * already drawn text without replacing the wallet composition or its input and scroll state. */
@Composable
fun WithEmojiFallback(loadEmoji: suspend () -> ByteArray, content: @Composable () -> Unit) {
    val initial = LocalFontFamilyResolver.current
    var active by remember(initial) { mutableStateOf<FontFamily.Resolver?>(null) }
    LaunchedEffect(initial) {
        initial.preload(RoundtableFonts.inter)
        initial.preload(RoundtableFonts.mono)
        initial.preload(RoundtableFonts.instrumentSans)
        active = initial
        try {
            RoundtableWebFonts.install(RoundtableWebFonts.EMOJI_FILE, loadEmoji())
            val withEmoji = createFontFamilyResolver()
            withEmoji.preload(RoundtableFonts.inter)
            withEmoji.preload(RoundtableFonts.mono)
            withEmoji.preload(RoundtableFonts.instrumentSans)
            withEmoji.preload(RoundtableWebFonts.emoji)
            active = withEmoji
        } catch (failure: Throwable) {
            if (failure is kotlinx.coroutines.CancellationException) throw failure
            println("RoundTable page: optional emoji font unavailable")
        } finally {
            RoundtableWebFonts.forget(RoundtableWebFonts.EMOJI_FILE)
        }
    }
    active?.let { CompositionLocalProvider(LocalFontFamilyResolver provides it, content = content) }
}

private fun inter(weight: Int, display: Boolean = false) = Font(
    identity = "inter_variable#$weight#$display", getData = { RoundtableWebFonts.read("inter_variable") },
    weight = FontWeight(weight), style = FontStyle.Normal,
    variationSettings = if (display) FontVariation.Settings(FontVariation.weight(weight), FontVariation.Setting("opsz", 32f))
        else FontVariation.Settings(FontVariation.weight(weight)),
)
private fun instrumentSansFont(weight: Int) = Font(
    identity = "instrument_sans_variable#$weight", getData = { RoundtableWebFonts.read("instrument_sans_variable") },
    weight = FontWeight(weight), style = FontStyle.Normal,
    variationSettings = FontVariation.Settings(FontVariation.weight(weight)),
)
internal actual object RoundtableFonts {
    actual val inter = FontFamily(inter(400), inter(500), inter(600), inter(700))
    actual val interDisplay = FontFamily(inter(700, true))
    actual val instrumentSans = FontFamily(instrumentSansFont(400), instrumentSansFont(650))
    actual val mono = FontFamily(
        Font("jetbrains_regular", { RoundtableWebFonts.read("jetbrains_mono_regular") }, FontWeight.W400, FontStyle.Normal),
        Font("jetbrains_medium", { RoundtableWebFonts.read("jetbrains_mono_medium") }, FontWeight.W500, FontStyle.Normal),
        Font("jetbrains_bold", { RoundtableWebFonts.read("jetbrains_mono_bold") }, FontWeight.W700, FontStyle.Normal),
    )
}
internal actual val PlatformTextStyleNoFontPadding: PlatformTextStyle? = null

private fun prefersReducedMotion(): Boolean =
    js("typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches")

/** The browser's reduced-motion setting, read when the screen is first shown. */
@Composable internal actual fun platformMotionScale(): Float {
    val reduced = remember { prefersReducedMotion() }
    return if (reduced) 0f else 1f
}
