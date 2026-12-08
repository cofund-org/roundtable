@file:OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class, kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable.ui.platform

import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import kotlinx.coroutines.await
import org.roundtable.ui.theme.ThemePreferenceStorage

/** A page runs one thread; nothing else can enter. */
internal actual fun <T> withThemeLock(block: () -> T): T = block()

private fun proposalDate(epochMillis: Double, utc: Boolean): String = js("""(function () {
  var parts = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', year: 'numeric',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'short',
    timeZone: utc ? 'UTC' : undefined }).formatToParts(new Date(epochMillis));
  function part(type) { for (var i = 0; i < parts.length; i++) if (parts[i].type === type) return parts[i].value; return ''; }
  return part('month') + ' ' + part('day') + ', ' + part('year') + ' at ' + part('hour') + ':' + part('minute') + ' ' + part('timeZoneName');
})()""")

/** As the desktop: "Nov 22, 2026 at 07:42 AST", in UTC for fixtures. */
internal actual fun formatProposalDate(epochSeconds: Long): String =
    proposalDate(epochSeconds.toDouble() * 1000.0, org.roundtable.RoundtableDateFormatting.fixtureUtc)

private fun isoUtc(epochMillis: Double): String = js("new Date(epochMillis).toISOString()")

/** As the desktop: "2026-11-22T11:42:07.531Z". */
internal actual fun formatDeveloperLogDate(epochMillis: Long): String = isoUtc(epochMillis.toDouble())

private fun localClock(epochMillis: Double): String =
    js("(function () { const d = new Date(epochMillis); const p = (n, w) => String(n).padStart(w, '0'); return p(d.getHours(), 2) + ':' + p(d.getMinutes(), 2) + ':' + p(d.getSeconds(), 2) + '.' + p(d.getMilliseconds(), 3); })()")
private fun localDay(epochMillis: Double): String =
    js("new Date(epochMillis).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })")
private fun utcOffset(): String =
    js("(function () { const m = -new Date().getTimezoneOffset(); if (m === 0) return 'UTC'; const a = Math.abs(m); return 'UTC' + (m < 0 ? '\u2212' : '+') + Math.floor(a / 60) + (a % 60 ? ':' + String(a % 60).padStart(2, '0') : ''); })()")

internal actual fun formatDeveloperLogClock(epochMillis: Long): String = localClock(epochMillis.toDouble())
internal actual fun formatDeveloperLogDay(epochMillis: Long): String = localDay(epochMillis.toDouble())
internal actual fun developerLogUtcOffset(): String = utcOffset()

/** The same parts the desktop's `java.net.URI` reports; see [parsePortableRelayUrl]. */

private fun storageRead(key: String): String? =
    js("(function () { try { return window.localStorage.getItem(key); } catch (e) { return null; } })()")
private fun storageWrite(key: String, value: String): Unit =
    js("(function () { try { window.localStorage.setItem(key, value); } catch (e) {} })()")

/** The same key and values as the other platforms, kept in the page's local storage. */
private object BrowserThemeStorage : ThemePreferenceStorage {
    override fun read(): String? = storageRead("roundtable_ui.theme")
    override fun write(value: String) = storageWrite("roundtable_ui.theme", value)
}
@Composable internal actual fun rememberPlatformThemePreferenceStorage(): ThemePreferenceStorage = BrowserThemeStorage

/** As the desktop: at least STARTED, which the page reports while it is visible. */
@Composable internal actual fun rememberPlatformResumed(): State<Boolean> {
    val state = LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    return remember(state) { derivedStateOf { state.value.isAtLeast(Lifecycle.State.STARTED) } }
}

internal actual fun plainTextClipEntry(label: String, text: String): ClipEntry = ClipEntry.withPlainText(text)
/**
 * A browser hands clipboard text out only asynchronously, and Safari only to a read started during
 * the person's own tap: the read starts here, at once, and is waited for afterwards. Safari then
 * shows its own Paste confirmation; a refusal, or a browser without the API, reads as nothing.
 * (This returned nothing at all before, so the Send screen's Paste button did nothing in a browser.)
 */
@Composable internal actual fun rememberClipboardTextRead(): () -> (suspend () -> String?) = remember {
    {
        val reading = startClipboardTextRead()
        suspend { reading?.await<JsString?>()?.toString() }
    }
}

private fun startClipboardTextRead(): kotlin.js.Promise<JsString?>? = js("""(function () {
  try {
    if (!navigator.clipboard || !navigator.clipboard.readText) return null;
    return navigator.clipboard.readText().then(function (t) { return t; }, function () { return null; });
  } catch (e) { return null; }
})()""")

/**
 * A phone's browser colours its own status-bar strip and the space behind its toolbar from the
 * page, not from Compose's canvas: iPhone Safari takes the page's background there. So the page's
 * background, its `theme-color` and its `color-scheme` follow the app's theme, as Android's window
 * and the Apple host's bars do; with the page's fixed near-black, light mode showed black bands.
 */
@Composable internal actual fun PlatformSystemBarAppearance(dark: Boolean, background: Color, mobileBackground: Color) {
    val css = remember(background) { background.cssGround() }
    val mobileCss = remember(mobileBackground) { mobileBackground.cssGround() }
    SideEffect { pageAppearance(css, mobileCss, if (dark) "dark" else "light") }
}

private fun Color.cssGround() = "#" + (toArgb() and 0xFFFFFF).toString(16).padStart(6, '0')

private fun pageAppearance(background: String, mobileBackground: String, scheme: String): Unit = js("""{
  var root = document.documentElement;
  var mobileChrome = CSS.supports('-webkit-touch-callout', 'none') || matchMedia('(hover: none) and (pointer: coarse)').matches;
  var ground = mobileChrome ? mobileBackground : background;
  root.style.backgroundColor = ground;
  root.style.colorScheme = scheme;
  if (document.body) document.body.style.backgroundColor = ground;
  var meta = document.querySelector('meta[name="theme-color"]');
  if (!meta) { meta = document.createElement('meta'); meta.name = 'theme-color'; document.head.appendChild(meta); }
  meta.content = ground;
}""")

/** As the desktop: an in-page layer that routes Escape to [onDismiss] and draws no scrim. */
internal actual fun platformDialogProperties() = DialogProperties(animateTransition = false)

@Composable internal actual fun PlatformSheetHost(onDismiss: () -> Unit, content: @Composable () -> Unit) {
    // animateTransition: why it is off is in the desktop's PlatformSheetHost.
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(
        dismissOnBackPress = true, dismissOnClickOutside = false,
        usePlatformDefaultWidth = false, scrimColor = Color.Transparent, animateTransition = false), content = content)
}
