package org.roundtable.ui
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
@Composable internal actual fun rememberRoundtableSystemDarkTheme(): Boolean = isSystemInDarkTheme()
