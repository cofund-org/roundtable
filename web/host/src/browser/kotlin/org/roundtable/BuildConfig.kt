/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
package org.roundtable

private fun bundleBuild(): String = js("String((globalThis.roundtableSettings || {}).build ?? '')")

/**
 * The build's facts, under the name the Android and desktop builds generate. The browser's
 * build is its bundle's identifier, which the page reads from itself and passes in the
 * settings; a page served straight from a build folder has none and is "development".
 */
internal object BuildConfig {
    val VERSION_NAME: String get() = bundleBuild().ifEmpty { "development" }
}
