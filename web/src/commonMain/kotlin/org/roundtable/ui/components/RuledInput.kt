package org.roundtable.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.roundtable.ui.platform.rememberClipboardTextRead
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

/**
 * TITLE    700 28 Inter on a 28 sp line (HTML 250, 467: `font:700 28px/1`), h 56, bottom rule
 *          ink 12%.
 * INLINE   a `400 14px/1` ink 45% label 14 dp left of a `500 16px/1` right-aligned value, h 56,
 *          1 dp ink 7% rules on the top and bottom edges (a hairline row, not an input rule).
 * ADDRESS  monoInput (500 15 mono), h 46, bottom rule ink 12%, optional trailing accent "Paste".
 *          With `singleLine = false` a long value wraps onto further 22 sp lines and the row
 *          grows, so the whole of an address can be read; one line is still 46 dp high.
 * LABEL44  `500 14px/1` Inter, h 44, bottom rule ink 12% (HTML 1103, the payment label).
 * VALUE52  `500 15px/1` Inter right-aligned, h 52, no rule of its own — it sits in a settings row
 *          that already carries the ink 7% hairline (HTML 1370, in the row opened at 1365).
 * CENTRED  `500 13px/1.4` Inter, centred, no rule (HTML 1528, the receive label).
 * AMOUNT   see [AmountInput].
 */
enum class RuledInputStyle { TITLE, INLINE, ADDRESS, LABEL44, VALUE52, CENTRED, AMOUNT }

/** 1 dp bottom rule in ink 12% — the only input decoration the design has. */
fun Modifier.inputRule(color: Color): Modifier = drawBehind {
    val stroke = 1.dp.toPx()
    drawLine(color, Offset(0f, size.height - stroke / 2f), Offset(size.width, size.height - stroke / 2f), stroke)
}

/**
 * A bottom-ruled text field built on [BasicTextField] so `EditableText` semantics exist.
 * Placeholder ink 32%. [label] is the INLINE variant's left label; [trailing] is drawn after the
 * field (ADDRESS uses [PasteAction]).
 */
@Composable
fun RuledInput(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    style: RuledInputStyle = RuledInputStyle.TITLE,
    enabled: Boolean = true,
    testTag: String? = null,
    label: String? = null,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    singleLine: Boolean = true,
    trailing: (@Composable () -> Unit)? = null,
    /** Overrides the bottom rule, so a field can show it is refusing what was typed. */
    ruleColor: Color? = null,
    /** Desktop create-form fields use the larger title and seat-row metrics. */
    wide: Boolean = false,
    titleTextStyle: TextStyle? = null,
) {
    val colors = roundtableColors
    val textStyle: TextStyle = when (style) {
        // `700 28px/1`: the line box is the font size, so the glyphs sit on the 56 dp row's centre.
        RuledInputStyle.TITLE -> (titleTextStyle ?: if (wide) RoundtableType.title38 else RoundtableType.title28)
            .let { it.copy(lineHeight = it.fontSize) }
        RuledInputStyle.INLINE -> RoundtableType.rowName16.copy(
            fontWeight = androidx.compose.ui.text.font.FontWeight.W500,
            fontSize = if (wide) 17.sp else 16.sp,
            lineHeight = if (wide) 17.sp else 16.sp,
            textAlign = TextAlign.End,
        )
        RuledInputStyle.ADDRESS ->
            if (singleLine) RoundtableType.monoInput else RoundtableType.monoInput.copy(lineHeight = 22.sp)
        // `500 14px/1` and `500 15px/1` are exactly [RoundtableType.textPill] and `textPill15`.
        RuledInputStyle.LABEL44 -> RoundtableType.textPill
        RuledInputStyle.VALUE52 -> RoundtableType.textPill15.copy(textAlign = TextAlign.End)
        // `500 13px/1.4` — textPill13 on an 18 sp line.
        RuledInputStyle.CENTRED -> RoundtableType.textPill13.copy(lineHeight = 18.sp, textAlign = TextAlign.Center)
        RuledInputStyle.AMOUNT -> RoundtableType.amountInput
    }
    val height = when (style) {
        RuledInputStyle.TITLE -> if (wide) 72.dp else 56.dp
        RuledInputStyle.INLINE -> if (wide) 60.dp else 56.dp
        RuledInputStyle.ADDRESS -> 46.dp
        RuledInputStyle.LABEL44 -> 44.dp
        RuledInputStyle.VALUE52 -> 52.dp
        else -> 56.dp
    }
    val alignment = when (style) {
        RuledInputStyle.INLINE, RuledInputStyle.VALUE52 -> Alignment.CenterEnd
        RuledInputStyle.CENTRED -> Alignment.Center
        else -> Alignment.CenterStart
    }
    val inkColor = if (enabled) colors.ink else colors.ink(45)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .then(
                when (style) {
                    RuledInputStyle.INLINE -> Modifier.hairline(ruleColor ?: hairlineColor(), top = true, bottom = true)
                    // The settings row draws its own hairline, and the receive label has none.
                    RuledInputStyle.VALUE52, RuledInputStyle.CENTRED ->
                        ruleColor?.let { Modifier.inputRule(it) } ?: Modifier
                    else -> Modifier.inputRule(ruleColor ?: colors.ink(12))
                },
            )
            .heightIn(min = height),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (label != null) {
            // `400 14px/1` with a 14 dp gap (HTML 495-497): the label's line box is its font size,
            // so it centres on the same line as the value inside the fixed row.
            Text(
                text = label,
                style = (if (wide) RoundtableType.key15 else RoundtableType.key14).let { it.copy(lineHeight = it.fontSize) },
                color = colors.ink(45),
            )
            Spacer(Modifier.width(14.dp))
        }
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = Modifier
                .weight(1f)
                .optionalTestTag(testTag),
            enabled = enabled,
            textStyle = textStyle.copy(color = inkColor),
            cursorBrush = SolidColor(colors.ink),
            singleLine = singleLine,
            keyboardOptions = keyboardOptions,
            decorationBox = { inner ->
                // The box is the whole height of the row, so a click anywhere in the row lands
                // in the field and not just on its line of text. For a wrapping address, one
                // 22 sp line and this padding make the 46 dp row and each further line adds 22.
                Box(
                    modifier = Modifier
                        .heightIn(min = height)
                        .then(if (style == RuledInputStyle.ADDRESS && !singleLine) Modifier.padding(vertical = 12.dp) else Modifier),
                    contentAlignment = alignment,
                ) {
                    if (value.isEmpty() && placeholder.isNotEmpty()) {
                        Text(
                            text = placeholder,
                            style = textStyle,
                            color = colors.ink(32),
                            modifier = Modifier.fillMaxWidth(),
                            maxLines = 1,
                        )
                    }
                    inner()
                }
            },
        )
        if (trailing != null) {
            Spacer(Modifier.width(12.dp))
            trailing()
        }
    }
}

/**
 * The address field's trailing accent `Paste` (600 13 Inter, HTML 1101): reads the clipboard into
 * [onPaste] and presses to 60% opacity like the design's other bare-text targets — HTML 1101's own
 * `style-active="opacity:.6"`. Under a pointer it dims to 70% instead, which is what the wide frame
 * declares for the same control (HTML 2906, `style-hover="opacity:.7"`). One [interactionAlpha]
 * carries both, because chaining two alpha layers would multiply them on a desktop click.
 *
 * The design draws it as bare text with no box; the 36 dp minimum and 6 dp of side padding here
 * are a tap target, and are the one place this control is wider than the mockup.
 */
@Composable
fun PasteAction(
    onPaste: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
    label: String = "Paste",
    onUnavailable: () -> Unit = {},
) {
    val colors = roundtableColors
    val paste by androidx.compose.runtime.rememberUpdatedState(onPaste)
    val unavailable by androidx.compose.runtime.rememberUpdatedState(onUnavailable)
    val readClipboardText = rememberClipboardTextRead()
    val scope = rememberCoroutineScope()
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .interactionAlpha(
                interaction,
                pressedAlpha = BARE_TEXT_ACTION_PRESS_ALPHA,
                hoveredAlpha = BARE_TEXT_ACTION_HOVER_ALPHA,
            )
            .rtClickable(
                onClick = {
                    // Started inside the tap: a browser allows the read only there.
                    val reading = readClipboardText()
                    scope.launch {
                        val text = reading()?.trim().orEmpty()
                        if (text.isNotEmpty()) paste(text) else unavailable()
                    }
                },
                enabled = enabled,
                interactionSource = interaction,
                testTag = testTag,
                contentDescription = "Paste address from clipboard",
            )
            .heightIn(min = 36.dp)
            .padding(horizontal = 6.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text = label, style = RoundtableType.pill13, color = if (enabled) colors.accent else colors.ink(32))
    }
}

/**
 * The hero amount field (design SENDING row): amountInput (700 40 mono, −.045em) sized to its
 * content (`IntrinsicSize.Min`), ink 25% while empty, and the unit (monoUnit15, ink 45%) 8 dp
 * after it on the same baseline; the row carries the 1 dp ink 12% bottom rule with 12 dp above
 * it. Digits only by default (the design strips non-digits).
 */
@Composable
fun AmountInput(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    unit: String = "sats",
    placeholder: String = "0",
    enabled: Boolean = true,
    testTag: String? = null,
) {
    val colors = roundtableColors
    val empty = value.isEmpty() || value.all { it == '0' }
    val textStyle = RoundtableType.amountInput
    // The field is only as wide as its digits, so that the unit sits beside them. A click on the
    // rest of the line (the unit, the space after it) goes to the field all the same, with the
    // cursor after the last digit. The text is the caller's; the cursor is kept here.
    val focus = remember { FocusRequester() }
    var held by remember { mutableStateOf(TextFieldValue(value, TextRange(value.length))) }
    val field = if (held.text == value) held else TextFieldValue(value, TextRange(value.length))
    Row(
        modifier = modifier
            .fillMaxWidth()
            .inputRule(colors.ink(12))
            .then(if (enabled) Modifier.pointerInput(Unit) {
                detectTapGestures {
                    held = held.copy(selection = TextRange(held.text.length))
                    focus.requestFocus()
                }
            } else Modifier)
            .padding(bottom = 12.dp),
        horizontalArrangement = Arrangement.Start,
    ) {
        BasicTextField(
            value = field,
            onValueChange = { next ->
                held = next
                if (next.text != value) onValueChange(next.text)
            },
            modifier = Modifier
                .alignByBaseline()
                .width(IntrinsicSize.Min)
                .widthIn(min = 28.dp)
                .focusRequester(focus)
                .optionalTestTag(testTag),
            enabled = enabled,
            textStyle = textStyle.copy(color = if (empty) colors.ink(25) else colors.ink),
            cursorBrush = SolidColor(colors.ink),
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            decorationBox = { inner ->
                Box(contentAlignment = Alignment.CenterStart) {
                    if (value.isEmpty()) {
                        Text(text = placeholder, style = textStyle, color = colors.ink(25), maxLines = 1)
                    }
                    inner()
                }
            },
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = unit,
            style = RoundtableType.monoUnit15,
            color = colors.ink(45),
            modifier = Modifier.alignByBaseline(),
        )
    }
}

/** surf2, r 12, padding 12×14, mono 500 14/22, 3–5 lines; no autocorrect or capitalisation. */
@Composable
fun RelayTextArea(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    enabled: Boolean = true,
    testTag: String? = null,
    minLines: Int = 3,
    maxLines: Int = 5,
    keyboardOptions: KeyboardOptions = KeyboardOptions(
        capitalization = KeyboardCapitalization.None,
        autoCorrectEnabled = false,
        keyboardType = KeyboardType.Uri,
    ),
) {
    val colors = roundtableColors
    val textStyle = RoundtableType.monoTextArea
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier
            .fillMaxWidth()
            .background(colors.surf2, RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 12.dp)
            .optionalTestTag(testTag),
        enabled = enabled,
        textStyle = textStyle.copy(color = if (enabled) colors.ink else colors.ink(45)),
        cursorBrush = SolidColor(colors.ink),
        minLines = minLines,
        maxLines = maxLines,
        keyboardOptions = keyboardOptions,
        decorationBox = { inner ->
            Box {
                if (value.isEmpty() && placeholder.isNotEmpty()) {
                    Text(text = placeholder, style = textStyle, color = colors.ink(32))
                }
                inner()
            }
        },
    )
}
