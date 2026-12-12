/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.sqrt
import org.roundtable.ui.theme.postQuantumIcon
import org.roundtable.ui.theme.roundtableColors

/**
 * Post-quantum's counterpart to FROST's snowflakes: while this device makes its post-quantum keys,
 * padlocks (the type's mark in the wallet-type picker) cut from the mark's characters drift past in
 * the ember accent, upright, rocking and turning to and fro.
 */
@Composable
internal fun PostQuantumKeyPadlocks(active: Boolean, modifier: Modifier = Modifier) {
    val colors = roundtableColors
    val contours = remember { padlockOutlines() }
    val color = lerp(colors.postQuantumIcon, colors.ink, if (colors.isDark) .17f else .24f)
    val reflection = if (colors.isDark) Color(0xFFF9CDAA) else Color(0xFFE86A24)
    GlyphCrystalBand(active, contours, color, reflection, CrystalMotion.SWAY, modifier)
}

private fun arc(center: Offset, radius: Float, from: Double, to: Double, steps: Int = 14): List<Offset> =
    (0..steps).map { step ->
        val at = from + (to - from) * step / steps
        center + Offset((radius * cos(at)).toFloat(), (radius * sin(at)).toFloat())
    }

/**
 * A padlock centred on the origin, y down: a body with rounded corners and a shackle over it, with
 * the shackle's opening and a keyhole as holes. Drawn at y -56..48 and x ±46, then scaled by
 * [PadlockScale] to about the snowflake's size: y -73..62, x ±60.
 */
private fun padlockOutlines(): List<List<Offset>> {
    val left = -46f; val right = 46f; val top = -16f; val bottom = 48f; val corner = 8f
    val shackle = Offset(0f, -24f)
    val outer = 32f; val inner = 20f
    val body = buildList {
        add(Offset(left + corner, top))
        add(Offset(-outer, top))
        add(Offset(-outer, shackle.y))
        addAll(arc(shackle, outer, PI, 2 * PI, 20))
        add(Offset(outer, top))
        add(Offset(right - corner, top))
        addAll(arc(Offset(right - corner, top + corner), corner, -PI / 2, 0.0, 4))
        addAll(arc(Offset(right - corner, bottom - corner), corner, 0.0, PI / 2, 4))
        addAll(arc(Offset(left + corner, bottom - corner), corner, PI / 2, PI, 4))
        addAll(arc(Offset(left + corner, top + corner), corner, PI, 1.5 * PI, 4))
    }
    val opening = buildList {
        add(Offset(-inner, top))
        add(Offset(-inner, shackle.y))
        addAll(arc(shackle, inner, PI, 2 * PI, 16))
        add(Offset(inner, top))
    }
    // The keyhole: a round head and a slot below it, one outline.
    val head = Offset(0f, 8f); val radius = 8f; val slot = 3.5f
    val drop = sqrt(radius * radius - slot * slot)
    val keyhole = buildList {
        add(Offset(-slot, 32f))
        addAll(arc(head, radius, atan2(drop, -slot).toDouble(), atan2(drop, slot).toDouble() + 2 * PI, 18))
        add(Offset(slot, 32f))
    }
    return listOf(body, opening, keyhole).map { outline -> outline.map { it * PadlockScale } }
}

private const val PadlockScale = 1.3f
