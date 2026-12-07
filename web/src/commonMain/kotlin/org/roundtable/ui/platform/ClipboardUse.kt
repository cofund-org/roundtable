package org.roundtable.ui.platform

import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.Clipboard
import kotlinx.coroutines.CancellationException

// The screens' two uses of the clipboard. A platform may refuse either one: a browser refuses a
// write it does not see as the person's own doing, and a read it has not been allowed. A refusal
// arrives as an exception, and these are called from a screen's own coroutine scope, where an
// exception that escapes ends the scope and with it every tap on that screen. So a refusal is
// an answer here, never an exception. (In a browser it is not an `Exception` either, which is
// why everything but cancellation is caught.)

/** Put [text] on the clipboard. False if the platform refused. */
internal suspend fun Clipboard.copyPlainText(label: String, text: String): Boolean = try {
    setClipEntry(plainTextClipEntry(label, text))
    true
} catch (cancelled: CancellationException) {
    throw cancelled
} catch (_: Throwable) {
    false
}

/** What the clipboard holds, or null if it is empty or the platform refused to say. */
internal suspend fun Clipboard.entryOrNull(): ClipEntry? = try {
    getClipEntry()
} catch (cancelled: CancellationException) {
    throw cancelled
} catch (_: Throwable) {
    null
}
