package org.roundtable.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.layout.layout
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.roundToInt
import org.roundtable.ui.platform.PlatformSheetHost
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableMotion
import org.roundtable.ui.theme.roundtableColors
import org.roundtable.ui.theme.rtIn
import org.roundtable.ui.theme.rtUp

/**
 * The design draws several overlays with distinct treatments. On the phone each variant
 * carries its own scrim, ground, radius, padding and grabber, and they sit on the bottom edge.
 * On the wide frame [PANEL] leaves the bottom edge and becomes the 420 dp right rail.
 *
 * Only the picker declares the `rtUp .26s` entrance (HTML 441); the design gives the other two no
 * `animation` at all, and the port rises all three on the picker's curve. That is ours, and it is
 * a deliberate reading rather than an oversight: a bottom sheet that slides up is one motion idiom,
 * and a mockup that animates one of three is far more likely to have animated the one being
 * demonstrated than to be asserting that the other two must appear instantly. Two sheets snapping
 * into place while the third glides would read as a bug to a user and as unfinished work to a
 * reviewer. Flagged for the designer as `DESIGN_DEVIATIONS.md` X8 — if the stillness is intended,
 * drop [SheetVariant.SWITCHER] and [SheetVariant.PANEL] from the `rtUp` below.
 *
 * - [PICKER] the file picker (HTML 440-442): `page` 62% scrim, `panel` ground, 22 dp top radii,
 *   `padding 10 0 30`, a 34×4 r2 ink 16% grabber with 14 dp under it, no leading edge. Its rows
 *   carry their own side padding, so the sheet spends none.
 * - [SWITCHER] the table switcher (HTML 1695-1697): `scrim` backdrop, `surf` ground, a 1 dp ink
 *   10% leading edge, 28 dp top radii, `padding 20 20 40`, a 44×4 r4 ink 18% grabber with 18 dp
 *   under it.
 * - [PANEL] the device sheet (HTML 1718-1720): `sheetScrim` backdrop, `sheet` ground, a 1 dp
 *   `glassEdge` leading edge, 28 dp top radii, `padding 14 20 36`, a 44×4 r4 ink 18% grabber with
 *   16 dp under it, and a 90% height cap so a strip of scrim always shows.
 * - [WALLET_TYPE] uses that phone treatment at an 88% height cap, as specified in design-9.
 */
/** WALLET_TYPE follows design-9: a 520 dp desktop dialog and an 88%-height phone sheet. */
enum class SheetVariant { PICKER, SWITCHER, PANEL, WALLET_TYPE }

/** Everything one [SheetVariant] fixes about a sheet's look. */
private data class SheetRecipe(
    val scrim: Color,
    val ground: Color,
    val leadingEdge: Color?,
    val topRadius: Dp,
    val sidePadding: Dp,
    val topPadding: Dp,
    val bottomPadding: Dp,
    val grabberWidth: Dp,
    val grabberRadius: Dp,
    val grabberInk: Int,
    val grabberGap: Dp,
    val maxHeightFraction: Float?,
)

@Composable
private fun SheetVariant.recipe(): SheetRecipe {
    val colors = roundtableColors
    return when (this) {
        SheetVariant.PICKER -> SheetRecipe(
            scrim = colors.page(62),
            ground = colors.panel,
            leadingEdge = null,
            topRadius = 22.dp,
            sidePadding = 0.dp,
            topPadding = 10.dp,
            bottomPadding = 30.dp,
            grabberWidth = 34.dp,
            grabberRadius = 2.dp,
            grabberInk = 16,
            grabberGap = 14.dp,
            maxHeightFraction = null,
        )
        SheetVariant.SWITCHER -> SheetRecipe(
            scrim = colors.scrim,
            ground = colors.surf,
            leadingEdge = colors.ink(10),
            topRadius = 28.dp,
            sidePadding = 20.dp,
            topPadding = 20.dp,
            bottomPadding = 40.dp,
            grabberWidth = 44.dp,
            grabberRadius = 4.dp,
            grabberInk = 18,
            grabberGap = 18.dp,
            maxHeightFraction = null,
        )
        SheetVariant.PANEL, SheetVariant.WALLET_TYPE -> SheetRecipe(
            scrim = colors.sheetScrim,
            ground = colors.sheet,
            leadingEdge = colors.glassEdge,
            topRadius = 28.dp,
            sidePadding = 20.dp,
            topPadding = 14.dp,
            bottomPadding = 36.dp,
            grabberWidth = 44.dp,
            grabberRadius = 4.dp,
            grabberInk = 18,
            grabberGap = 16.dp,
            maxHeightFraction = if (this == SheetVariant.WALLET_TYPE) 0.88f else 0.90f,
        )
    }
}

/** Caps the measured height at [fraction] of the incoming maximum without adding a layout node. */
private fun Modifier.maxHeightFraction(fraction: Float?): Modifier {
    if (fraction == null) return this
    return layout { measurable, constraints ->
        val cap = if (constraints.hasBoundedHeight) {
            (constraints.maxHeight * fraction).roundToInt().coerceAtLeast(constraints.minHeight)
        } else {
            constraints.maxHeight
        }
        val placeable = measurable.measure(constraints.copy(maxHeight = cap))
        layout(placeable.width, placeable.height) { placeable.place(0, 0) }
    }
}

/**
 * Escape pressed in a sheet or dialog closes it, even while one of its text fields has focus.
 * Compose closes a dialog on Escape itself, but in the browser (Compose 1.12) a focused field
 * keeps the key, so it never gets there.
 */
internal fun Modifier.dismissOnEscape(onDismiss: () -> Unit): Modifier = onKeyEvent { event ->
    if (event.type == KeyEventType.KeyDown && event.key == Key.Escape) {
        onDismiss()
        true
    } else {
        false
    }
}

/**
 * A sheet drawn over the current screen. Tapping the scrim or pressing back / Escape calls
 * [onDismiss]. The host is the platform's ([PlatformSheetHost]: Android a bottom-gravity dialog
 * window, desktop an in-window layer).
 *
 * PHONE — one of the three recipes above, chosen by [variant].
 *
 * WIDE — [PICKER] and [SWITCHER] stay the OS-style centred 620 dp dialog: `page` 55% scrim,
 * `panel` ground, radius 14 with a shadow, `rtUp .22s` (HTML 2251), no grabber.
 * [PANEL] is the design's device drawer (HTML 3418-3420): a 420 dp rail pinned to the right edge,
 * `sheet` ground, `glassEdge` leading border, padding 28/28/32, no dimming scrim, `rtIn .22s`.
 * The design's `--glass` plus backdrop-filter is P1; without the frost the translucent colour
 * just shows the screen through the rail, so the ground is the opaque `sheet` used on the phone.
 *
 * WALLET_TYPE follows design-9's 520 dp centred dialog (22 dp corners, 26 dp padding),
 * or its bottom sheet on a phone; both scroll when text or content needs more room.
 *
 * The node tree inside [content] is identical across every variant — the phone's tree (scrim
 * sibling, panel column, tap consumer) is kept node for node because the instrumentation tests
 * depend on it, so a variant changes only paint, padding and the height cap.
 */
@Composable
fun Sheet(
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    testTag: String? = null,
    dismissOnScrim: Boolean = true,
    variant: SheetVariant = SheetVariant.PICKER,
    scrimColor: Color? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val rail = wide && variant == SheetVariant.PANEL
    val walletType = variant == SheetVariant.WALLET_TYPE
    val recipe = variant.recipe()
    PlatformSheetHost(onDismiss = onDismiss) {
        // The scrim is a SIBLING behind the panel, never its ancestor: a clickable merges every
        // descendant's semantics, which would swallow the tagged rows inside the sheet.
        Box(
            modifier = modifier.fillMaxSize().dismissOnEscape(onDismiss),
            contentAlignment = when {
                rail -> Alignment.CenterEnd
                wide -> Alignment.Center
                else -> Alignment.BottomCenter
            },
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        scrimColor ?: when {
                            walletType -> colors.sheetScrim
                            rail -> Color.Transparent
                            wide -> colors.page(55)
                            else -> recipe.scrim
                        },
                    )
                    .then(
                        if (dismissOnScrim) {
                            Modifier.clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null,
                                role = Role.Button,
                                onClick = onDismiss,
                            ).semantics { contentDescription = "Dismiss" }
                        } else {
                            Modifier
                        },
                    ),
            )
            val panelShape = when {
                rail -> RectangleShape
                wide && walletType -> RoundedCornerShape(22.dp)
                wide -> RoundedCornerShape(SheetDialogRadius)
                else -> RoundedCornerShape(topStart = recipe.topRadius, topEnd = recipe.topRadius)
            }
            Column(
                modifier = Modifier
                    .then(
                        when {
                            rail -> Modifier.fillMaxHeight().width(SheetRailWidth)
                            wide && walletType -> Modifier.widthIn(max = 520.dp).fillMaxWidth().maxHeightFraction(.80f)
                            wide -> Modifier
                                .widthIn(max = SheetDialogWidth)
                                .fillMaxWidth()
                                .padding(vertical = 40.dp)
                            else -> Modifier.fillMaxWidth().maxHeightFraction(recipe.maxHeightFraction)
                        },
                    )
                    .then(
                        if (rail) {
                            Modifier.rtIn(steps = null, durationMillis = RoundtableMotion.IN_REVEAL_MS)
                        } else {
                            Modifier.rtUp(
                                durationMillis = if (wide) {
                                    RoundtableMotion.DIALOG_UP_DURATION_MS
                                } else {
                                    RoundtableMotion.UP_DURATION_MS
                                },
                            )
                        },
                    )
                    .then(
                        when {
                            rail && colors.glassShadow.alpha > 0f ->
                                Modifier.shadow(
                                    elevation = 24.dp,
                                    shape = panelShape,
                                    ambientColor = colors.glassShadow,
                                    spotColor = colors.glassShadow,
                                )
                            wide && !rail -> Modifier.shadow(SheetDialogElevation, panelShape)
                            else -> Modifier
                        },
                    )
                    .clip(panelShape)
                    .background(
                        when {
                            rail || walletType -> colors.sheet
                            wide -> colors.panel
                            else -> recipe.ground
                        },
                    )
                    .then(if (wide && walletType) Modifier.border(1.dp, colors.glassEdge, panelShape) else Modifier)
                    // Phone: 1 dp hairline along the sheet's top. Wide PANEL: the rail's left
                    // `glassEdge`. Both are drawn inside the clip so they follow the shape.
                    .then(
                        when {
                            rail -> Modifier.hairline(colors.glassEdge, top = false, start = true)
                            !wide && recipe.leadingEdge != null -> Modifier.hairline(recipe.leadingEdge, top = true)
                            else -> Modifier
                        },
                    )
                    // Consume taps so they do not fall through to the scrim (no semantics).
                    .pointerInput(Unit) { detectTapGestures { } }
                    .optionalTestTag(testTag)
                    .navigationBarsPadding()
                    .verticalScroll(rememberScrollState())
                    .padding(
                        start = when {
                            rail -> SheetRailSidePadding
                            wide && walletType -> 26.dp
                            wide -> 0.dp
                            else -> recipe.sidePadding
                        },
                        end = when {
                            rail -> SheetRailSidePadding
                            wide && walletType -> 26.dp
                            wide -> 0.dp
                            else -> recipe.sidePadding
                        },
                        top = when {
                            rail -> SheetRailTopPadding
                            wide && walletType -> 26.dp
                            wide -> 22.dp
                            else -> recipe.topPadding
                        },
                        bottom = when {
                            rail -> SheetRailBottomPadding
                            wide && walletType -> 26.dp
                            wide -> 22.dp
                            else -> recipe.bottomPadding
                        },
                    ),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                if (!wide) {
                    Box(
                        Modifier
                            .size(width = recipe.grabberWidth, height = 4.dp)
                            .clip(RoundedCornerShape(recipe.grabberRadius))
                            .background(colors.ink(recipe.grabberInk)),
                    )
                    Spacer(Modifier.height(recipe.grabberGap))
                }
                Column(modifier = Modifier.fillMaxWidth(), content = content)
            }
        }
    }
}

/** The wide dialog's panel: 620 dp wide, radius 14, a soft shadow under it. */
private val SheetDialogWidth = 620.dp
private val SheetDialogRadius = 14.dp
private val SheetDialogElevation = 24.dp

/** The wide device drawer (design HTML 3418): 420 dp, flush to the right edge. */
private val SheetRailWidth = 420.dp
private val SheetRailSidePadding = 28.dp
private val SheetRailTopPadding = 28.dp
private val SheetRailBottomPadding = 32.dp
