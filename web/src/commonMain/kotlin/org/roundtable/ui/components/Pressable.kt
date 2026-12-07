package org.roundtable.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.selection.selectable
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.PointerIcon
import androidx.compose.ui.input.pointer.pointerHoverIcon
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics

/**
 * The design's press feedback: `transform: scale(.985)` on pills, `.97` on small pills, no
 * transition. Reads the pressed state of [interactionSource] and scales through a graphics layer.
 */
@Composable
fun Modifier.pressScale(interactionSource: InteractionSource, scale: Float): Modifier {
    val pressed by interactionSource.collectIsPressedAsState()
    return graphicsLayer {
        val s = if (pressed) scale else 1f
        scaleX = s
        scaleY = s
    }
}

/**
 * The design's other press feedback, for targets that are not pills: `opacity:.6` on the wallet's
 * table switcher (HTML 830), the Paste action (1101), the invitation file rows (167, 177, 182) and
 * the unit toggle (848); `.55` on the picker and Tables rows (450, 1662); `.65` on the DEV badge
 * (64). Those are every `style-active` opacity the design declares — `.55`, `.6` and `.65`. `.7` and
 * `.75` appear only as `style-hover`. Like [pressScale] there is no transition — the design declares
 * none on any of them.
 *
 * So a caller passing `.75` (the Receive verify action, `ReceivePanel.kt`) is reading a hover value
 * as a press value, and that is deliberate. Hover and press are the same affordance seen on two
 * input devices: each is the "you are on this control" state, and the design only ever declares the
 * one its own frame can produce. A touch screen has no hover, so mapping the hover dimming onto the
 * press is how that intent survives the port — the alternative is a control that gives no feedback
 * at all on the platform the app actually ships to. Do not "correct" these to a `style-active`
 * value. See `DESIGN_DEVIATIONS.md` X7.
 */
@Composable
fun Modifier.pressAlpha(interactionSource: InteractionSource, alpha: Float): Modifier =
    interactionAlpha(interactionSource, pressedAlpha = alpha)

/**
 * The design's hover dimming, the desktop sibling of [pressAlpha]: `opacity:.75` (15 sites), `.7`
 * (13) and `.65` (3) — 31 of its 68 `style-hover` declarations and by far the largest hover family.
 * Representative sites: HTML 1533 / 3331 the Receive verify action (`.75`), 2906 the send screen's
 * Paste (`.7`), 859 / 868 the wallet's alarm actions (`.7`), 1975 / 1985 / 1990 the wide invite rows
 * (`.65`).
 *
 * Inert on a touch screen: hover is driven by pointer Enter/Exit, which Compose synthesises for a
 * mouse and nothing else, so this reads 1f under a finger. See [isHovered].
 */
@Composable
fun Modifier.hoverAlpha(interactionSource: InteractionSource, alpha: Float): Modifier =
    interactionAlpha(interactionSource, hoveredAlpha = alpha)

/**
 * One alpha for both input devices, in one graphics layer.
 *
 * A control that wants a press value *and* a hover value must use this rather than chaining
 * [pressAlpha] and [hoverAlpha]: on a desktop a pressed control is also hovered, so two layers
 * multiply (`.6 × .7` = `.42`, a dimming the design declares nowhere). Press wins outright — it is
 * the more emphatic feedback, and the design's press values (`.55`/`.6`/`.65`) are all at or below
 * its hover values (`.65`/`.7`/`.75`).
 */
@Composable
fun Modifier.interactionAlpha(
    interactionSource: InteractionSource,
    pressedAlpha: Float = 1f,
    hoveredAlpha: Float = 1f,
): Modifier {
    val pressed by interactionSource.collectIsPressedAsState()
    val hovered by interactionSource.collectIsHoveredAsState()
    return graphicsLayer { this.alpha = interactionAlphaValue(pressed, hovered, pressedAlpha, hoveredAlpha) }
}

/** [interactionAlpha]'s decision, without a composition, so a test can read it. */
fun interactionAlphaValue(pressed: Boolean, hovered: Boolean, pressedAlpha: Float, hoveredAlpha: Float): Float = when {
    pressed -> pressedAlpha
    hovered -> hoveredAlpha
    else -> 1f
}

/**
 * The design's other 37 hover declarations are all one colour swapping for another while the
 * pointer is on the control, and this resolves any of them:
 *
 * - tint to ink — `color:var(--ink)`, 17 sites, the largest single value (HTML 2285 / 2378 `‹ Back`,
 *   1833 the sidebar's "+ New table", 1729 / 3428 the device panel's `×`).
 * - tint to dead — `color:var(--dead)`, 8 sites (HTML 706 / 2500 "Reject this setup",
 *   1760 / 1775 / 3459 / 3474 "Stop", 1121 / 2926 a batch row's `×`).
 * - border change — 7 sites (HTML 2757 / 2758 the carousel nudges and 989 / 2792 the browse card,
 *   ink 18%/20% → ink 40%; 1862 the needs chip, accent 22% → 45%; 3111 Decline, → `var(--dead)`).
 * - background fill — 5 sites (HTML 1824 / 2264 ink 4%, 2674 / 3338 ink 5%, 3492 `var(--surf3)`);
 *   pass `Color.Transparent` as [resting].
 *
 * [pressed] folds in because the design lights the same targets on press and the two states are the
 * same affordance on two input devices — see [pressAlpha]'s note and `DESIGN_DEVIATIONS.md` X7. A
 * caller whose design site declares only one of the two passes only that one.
 */
fun interactionTint(
    resting: Color,
    lit: Color,
    disabled: Color = resting,
    enabled: Boolean = true,
    pressed: Boolean = false,
    hovered: Boolean = false,
): Color = when {
    !enabled -> disabled
    pressed || hovered -> lit
    else -> resting
}

/**
 * The nullable form of [interactionTint], for the two families where a component takes an *optional*
 * hover colour and otherwise keeps the one it is already painted with: a background fill (HTML 1824
 * and 2264 ink 4%, 2674 and 3338 ink 5%, 3492 `var(--surf3)`) and a border change (HTML 989 and 2792
 * ink 20% → 40%, 1862 accent 22% → 45%). Null [hover] means the component declares none.
 *
 * A disabled target never lights: it affords nothing, so the pointer resting on it says nothing.
 */
fun hoverTint(resting: Color, hover: Color?, enabled: Boolean, hovered: Boolean): Color =
    if (hover != null && enabled && hovered) hover else resting

/**
 * The design's bare-text accent action at both ends: `style-active="opacity:.6"` (HTML 1101, the
 * send screen's Paste) and `style-hover="opacity:.7"` (HTML 2906, the same control on the wide
 * frame; 859, 868, 2657 and 2666, the wallet's alarm actions).
 *
 * Named once because two components carry the pair and because the two numbers must not be swapped.
 * The design's press set is `.55`/`.6`/`.65` and its hover set `.65`/`.7`/`.75`; `.7` is a hover
 * value it never uses for a press, and using it as one is the mistake [pressAlpha]'s note is about.
 */
internal const val BARE_TEXT_ACTION_PRESS_ALPHA: Float = 0.6f
internal const val BARE_TEXT_ACTION_HOVER_ALPHA: Float = 0.7f

/**
 * [interactionTint] reading [InteractionSource] itself: the one-liner a call site wants.
 *
 * [respondToPress] and [respondToHover] are for a control whose design site declares only one of the
 * two — HTML 1833's "+ New table" has a `style-hover` and no `style-active`, HTML 1662's Tables rows
 * the reverse. Leave both on unless the design says otherwise.
 */
@Composable
fun InteractionSource.tint(
    resting: Color,
    lit: Color,
    disabled: Color = resting,
    enabled: Boolean = true,
    respondToPress: Boolean = true,
    respondToHover: Boolean = true,
): Color = interactionTint(
    resting = resting,
    lit = lit,
    disabled = disabled,
    enabled = enabled,
    pressed = respondToPress && isPressed(),
    hovered = respondToHover && isHovered(),
)

/** Whether [interactionSource] is currently pressed. */
@Composable
fun InteractionSource.isPressed(): Boolean {
    val pressed by collectIsPressedAsState()
    return pressed
}

/**
 * Whether a pointer is resting on [interactionSource]'s target. `clickable` and `selectable` feed
 * `HoverInteraction` into the source they are given, so every [rtClickable] / [rtSelectable] target
 * that passes its own source can read this without a `Modifier.hoverable` of its own.
 *
 * False on a touch screen, always, and by construction rather than by a platform check of ours.
 * Compose synthesises the `PointerEventType.Enter` / `Exit` that a hover interaction comes from only
 * for a mouse: `HitPathTracker`'s `Node.buildCache` filters the pointer list through
 * `InternalPointerEvent.activeHoverEvent(id)`, which is `changes[id]?.type == PointerType.Mouse`,
 * and the whole Enter/Exit block sits behind that filter (read out of the shipped 1.8.2 bytecode,
 * which is common code and therefore the same on all four targets). A finger is `PointerType.Touch`,
 * so it produces no hover event, no hover interaction, and no way to get stuck in one.
 *
 * A disabled control is inert too, and again not by our arrangement: `AbstractClickableNode`
 * .onPointerEvent — the node behind both `clickable` and `selectable`, since `SelectableNode`
 * extends `ClickableNode` — opens with `getfield enabled / ifeq`, skipping its entire Enter/Exit
 * block when the target is disabled.
 */
@Composable
fun InteractionSource.isHovered(): Boolean {
    val hovered by collectIsHoveredAsState()
    return hovered
}

/**
 * The hand cursor, applied by [rtClickable] and [rtSelectable] and by nothing else.
 *
 * The design declares `cursor:pointer` 233 times and no other `cursor` value anywhere. It is not a
 * per-element decision there either: of its 243 tags carrying an `onClick`, 233 carry
 * `cursor:pointer` and *none* carries one without an `onClick`. The hand means "this has a click
 * handler", so it belongs on the two helpers that give a Roundtable element one rather than at 233
 * call sites — and a clickable added tomorrow gets it with no one having to remember.
 *
 * The two exclusions fall out of that placement rather than needing a rule:
 *
 * - a disabled control. The design drops the hand itself when the target is not actionable — HTML
 *   4573 `cursor: f.valid ? 'pointer' : 'default'` for a file row, HTML 4978
 *   `cursor: dec || joined || sent ? 'default' : 'pointer'` for the invitation action — which is the
 *   `enabled` flag both helpers already take.
 * - a dismiss scrim. All six of the design's (HTML 421, 440, 1695, 2231, 2250, 3487) carry an
 *   `onClick` and no cursor: a backdrop is not a control. `Sheet.kt`'s scrim is deliberately the one
 *   raw `Modifier.clickable` in the module, so it stays outside this and must not be "tidied" in.
 *
 * `overrideDescendants` stays at its default `false` so the innermost node wins: a `BasicTextField`
 * inside a clickable row keeps the I-beam Compose gives it.
 */
private val HandCursor: Modifier = Modifier.pointerHoverIcon(PointerIcon.Hand)

/** [HandCursor] when [enabled], and nothing at all when not. Internal so a test can read it. */
internal fun handCursor(enabled: Boolean): Modifier = if (enabled) HandCursor else Modifier

/**
 * A button-role click target without Material ripple: exposes `enabled` (via `disabled()` when
 * false), `Role.Button`, an optional `testTag` and `contentDescription`.
 */
@Composable
fun Modifier.rtClickable(
    onClick: () -> Unit,
    enabled: Boolean = true,
    interactionSource: MutableInteractionSource? = null,
    testTag: String? = null,
    contentDescription: String? = null,
    role: Role = Role.Button,
): Modifier {
    val source = interactionSource ?: remember { MutableInteractionSource() }
    return this
        .then(if (testTag != null) Modifier.testTag(testTag) else Modifier)
        .then(
            if (contentDescription != null) {
                Modifier.semantics { this.contentDescription = contentDescription }
            } else {
                Modifier
            },
        )
        .clickable(
            interactionSource = source,
            indication = null,
            enabled = enabled,
            role = role,
            onClick = onClick,
        )
        .then(handCursor(enabled))
}

/** A segmented-choice target: `selected` semantics plus `enabled` and `Role.Button`. */
@Composable
fun Modifier.rtSelectable(
    selected: Boolean,
    onClick: () -> Unit,
    enabled: Boolean = true,
    interactionSource: MutableInteractionSource? = null,
    testTag: String? = null,
): Modifier {
    val source = interactionSource ?: remember { MutableInteractionSource() }
    return this
        .then(if (testTag != null) Modifier.testTag(testTag) else Modifier)
        .selectable(
            selected = selected,
            interactionSource = source,
            indication = null,
            enabled = enabled,
            role = Role.Button,
            onClick = onClick,
        )
        .then(handCursor(enabled))
}

fun Modifier.optionalTestTag(tag: String?): Modifier =
    if (tag != null) testTag(tag) else this
