/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.tween
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.IntOffset
import kotlin.math.roundToInt
import org.roundtable.ui.components.LocalBrowserViewLayers
import org.roundtable.ui.theme.rememberMotionScale

internal enum class SetupPage { Welcome, Create, Join, Restore }

// Match the horizontal push and pop in Bitcoin Core GUI QML's PageStack.
private const val SlideDurationMs = 500
private val InOutCubic = Easing { fraction ->
    val t = if (fraction < 0.5f) fraction else 1f - fraction
    val half = 4f * t * t * t
    if (fraction < 0.5f) half else 1f - half
}

@Composable
internal fun SetupPageTransition(
    target: SetupPage?,
    content: @Composable (SetupPage?, active: Boolean) -> Unit,
) {
    if (target == null) {
        content(null, true)
        return
    }

    val motionScale = rememberMotionScale()
    AnimatedContent(
        targetState = target,
        modifier = Modifier.fillMaxSize().clipToBounds(),
        transitionSpec = {
            val direction = if (targetState == SetupPage.Welcome) -1 else 1
            val slide = tween<IntOffset>(
                durationMillis = (SlideDurationMs * motionScale).roundToInt(),
                easing = InOutCubic,
            )
            (slideInHorizontally(slide) { width -> direction * width } togetherWith
                slideOutHorizontally(slide) { width -> -direction * width }).using(null)
        },
        label = "Setup page",
    ) { page ->
        val active = page == target
        // Only the current page owns browser layers. The outgoing page is still drawn for the slide.
        val layers = if (active) LocalBrowserViewLayers.current else null
        val input = if (active) Modifier else Modifier.pointerInput(Unit) {
            awaitPointerEventScope {
                while (true) awaitPointerEvent(PointerEventPass.Initial).changes.forEach { it.consume() }
            }
        }
        CompositionLocalProvider(LocalBrowserViewLayers provides layers) {
            Box(Modifier.fillMaxSize().then(input)) { content(page, active) }
        }
    }
}
