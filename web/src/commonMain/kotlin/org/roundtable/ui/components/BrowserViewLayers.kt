package org.roundtable.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.flow.first
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.staticCompositionLocalOf

/** Web-only adapter for sheets whose visibility is owned by their Compose parent. */
class BrowserViewLayers(
    val readScroll: (String) -> BrowserListPosition?,
    val writeScroll: (String, BrowserListPosition) -> Unit,
    val anchorToken: suspend (String, String) -> String?,
) {
    var walletEntry by mutableStateOf<String?>(null)
    private val handlers = mutableStateMapOf<String, (Boolean) -> Boolean>()
    internal val visible = mutableStateListOf<String>()
    val steps: List<String> get() = visible.toList()
    suspend fun awaitBinding(name: String) {
        snapshotFlow { handlers.containsKey(name) }.first { it }
    }

    fun navigate(name: String, open: Boolean): Boolean = handlers[name]?.invoke(open) == true
    internal fun bind(name: String, callback: (Boolean) -> Boolean) { handlers[name] = callback }
    internal fun unbind(name: String) { handlers.remove(name); visible.remove(name) }
    internal fun show(name: String, open: Boolean) {
        if (!open) visible.remove(name) else if (name !in visible) visible.add(name)
    }
}
data class BrowserListPosition(val index: Int, val offset: Int, val anchor: String?, val firstRow: Int)

val LocalBrowserViewLayers = staticCompositionLocalOf<BrowserViewLayers?> { null }

@Composable
fun BrowserViewLayer(name: String, visible: Boolean, reopen: Boolean = true, change: (Boolean) -> Unit) {
    val layers = LocalBrowserViewLayers.current ?: return
    val callback = rememberUpdatedState(change)
    val canOpen = rememberUpdatedState(reopen)
    DisposableEffect(layers, name) {
        layers.bind(name) { open ->
            if (open && !canOpen.value) false else { callback.value(open); true }
        }
        onDispose { layers.unbind(name) }
    }
    SideEffect { layers.show(name, visible) }
}
