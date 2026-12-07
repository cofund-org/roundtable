package org.roundtable.ui.theme

import org.roundtable.ui.platform.withThemeLock
import androidx.compose.runtime.Composable
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import org.roundtable.ui.platform.rememberPlatformThemePreferenceStorage

/** The APPEARANCE chips on the Members tab. UI-local; the repository never sees it. */
enum class ThemePreference {
    SYSTEM,
    DARK,
    LIGHT,
    ;

    val storageValue: String get() = name.lowercase()

    companion object {
        val DEFAULT: ThemePreference = SYSTEM

        fun fromStorage(value: String?): ThemePreference =
            entries.firstOrNull { it.storageValue == value } ?: DEFAULT
    }
}

/**
 * The persisted slot for the preference's storage value (`system` / `dark` / `light`). Provided per
 * platform by `rememberPlatformThemePreferenceStorage()` (ui/platform): Android keeps it in the
 * `roundtable_ui` SharedPreferences file under the key `theme`, the desktop in `java.util.prefs`.
 */
interface ThemePreferenceStorage {
    fun read(): String?

    fun write(value: String)
}

/**
 * Reads and writes the preference through a [ThemePreferenceStorage] and holds one process-wide
 * Compose state so a chip on the Members tab changes the whole tree live.
 */
object ThemePreferenceStore {
    private var state: MutableState<ThemePreference>? = null

    /** Reads the stored preference (does not touch the shared state). */
    fun read(storage: ThemePreferenceStorage): ThemePreference =
        ThemePreference.fromStorage(storage.read())

    /** Writes the preference and updates the shared state. */
    fun write(storage: ThemePreferenceStorage, preference: ThemePreference) {
        storage.write(preference.storageValue)
        withThemeLock { state?.value = preference }
    }

    /** The shared state, initialised from storage on first use. */
    fun state(storage: ThemePreferenceStorage): MutableState<ThemePreference> = withThemeLock {
        state ?: mutableStateOf(read(storage)).also { state = it }
    }
}

private class PersistedThemePreference(
    private val storage: ThemePreferenceStorage,
    private val backing: MutableState<ThemePreference>,
) : MutableState<ThemePreference> {
    override var value: ThemePreference
        get() = backing.value
        set(value) {
            if (backing.value != value) ThemePreferenceStore.write(storage, value)
        }

    override fun component1(): ThemePreference = value
    override fun component2(): (ThemePreference) -> Unit = { value = it }
}

/**
 * The live theme preference as Compose state. Setting `value` persists it and updates every
 * reader in the process.
 */
@Composable
fun rememberThemePreference(): MutableState<ThemePreference> {
    val storage = rememberPlatformThemePreferenceStorage()
    return remember(storage) {
        PersistedThemePreference(storage, ThemePreferenceStore.state(storage))
    }
}
