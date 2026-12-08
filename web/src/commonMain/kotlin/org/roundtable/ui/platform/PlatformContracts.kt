package org.roundtable.ui.platform

import androidx.compose.runtime.Composable
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.font.FontFamily

internal expect object RoundtableFonts {
    val inter: FontFamily
    val interDisplay: FontFamily
    val instrumentSans: FontFamily
    val mono: FontFamily
}
internal expect val PlatformTextStyleNoFontPadding: PlatformTextStyle?
@Composable internal expect fun platformMotionScale(): Float

@Composable internal expect fun PlatformSystemBarAppearance(
    dark: Boolean,
    background: androidx.compose.ui.graphics.Color,
    mobileBackground: androidx.compose.ui.graphics.Color,
)
@Composable internal expect fun PlatformSheetHost(onDismiss: () -> Unit, content: @Composable () -> Unit)
/** A dialog that opens and closes at once, as a sheet does (the desktop's PlatformSheetHost says why). */
internal expect fun platformDialogProperties(): androidx.compose.ui.window.DialogProperties
@Composable internal expect fun rememberPlatformResumed(): androidx.compose.runtime.State<Boolean>
@Composable internal expect fun rememberPlatformThemePreferenceStorage(): org.roundtable.ui.theme.ThemePreferenceStorage
internal expect fun plainTextClipEntry(label: String, text: String): androidx.compose.ui.platform.ClipEntry
/**
 * Reads the clipboard's text for a Paste button. Call the returned function inside the tap: it starts
 * the read at once (a browser allows a clipboard read only during the person's own gesture) and
 * returns how to wait for the text, which is null when there is none or the platform refused.
 */
@Composable internal expect fun rememberClipboardTextRead(): () -> (suspend () -> String?)
internal expect fun <T> withThemeLock(block: () -> T): T
internal expect fun formatProposalDate(epochSeconds: Long): String
internal expect fun formatDeveloperLogDate(epochMillis: Long): String
/** The reader's own clock time, `20:01:13.856`: a log is read against what the person just did. */
internal expect fun formatDeveloperLogClock(epochMillis: Long): String
/** The reader's own day, `Dec 7`. */
internal expect fun formatDeveloperLogDay(epochMillis: Long): String
/** The reader's offset from UTC, `UTC−5`. */
internal expect fun developerLogUtcOffset(): String
internal fun formatDeveloperLogDate(epochMillis: ULong): String =
    org.roundtable.formatDeveloperLogMillis(epochMillis) { value -> formatDeveloperLogDate(value) }

internal expect fun markCos(value: Double): Double
internal expect fun markSin(value: Double): Double
