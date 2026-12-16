package app.piry.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.input.KeyboardActionHandler
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedIconButton
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextFieldLabelPosition
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.piry.ui.theme.Mono
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import uniffi.piry_ffi.strength
import app.piry.ui.theme.PiryTokens as T

private val Corner = RoundedCornerShape(T.radiusMd)
private val Hairline = 1.dp
private val IconSize = 16.dp

enum class Tone { Default, Primary, Danger, Ghost }

/** The console's button: raised and outlined, amber when primary, red when it destroys something. */
@Composable
fun PButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tone: Tone = Tone.Default,
    enabled: Boolean = true,
    icon: ImageVector? = null,
) {
    val colors = when (tone) {
        Tone.Primary -> ButtonDefaults.buttonColors(T.colorAccent, T.colorOnAccent, T.colorAccentDim, T.colorOnAccentDim)
        Tone.Danger -> ButtonDefaults.buttonColors(T.colorBadBg, T.colorBad, T.colorPanel, T.colorMuted)
        Tone.Default -> ButtonDefaults.buttonColors(T.colorRaised, T.colorText, T.colorPanel, T.colorMuted)
        Tone.Ghost -> ButtonDefaults.buttonColors(Color.Transparent, T.colorText, Color.Transparent, T.colorMuted)
    }
    val border = when (tone) {
        Tone.Default -> BorderStroke(Hairline, if (enabled) T.colorLineStrong else T.colorLine)
        Tone.Danger -> BorderStroke(Hairline, if (enabled) T.colorBadLine else T.colorLine)
        else -> null
    }
    Button(
        onClick, modifier.heightIn(min = T.sizeControlLg), enabled = enabled, shape = Corner, colors = colors, border = border,
        contentPadding = PaddingValues(horizontal = T.space14),
    ) {
        if (icon != null) {
            Icon(icon, null, Modifier.size(IconSize))
            Spacer(Modifier.width(T.space8))
        }
        Text(
            text, style = MaterialTheme.typography.labelLarge, maxLines = 1, overflow = TextOverflow.Ellipsis,
            fontWeight = if (tone == Tone.Primary) T.fontWeightSemibold else null,
        )
    }
}

/** A square icon button. `label` is its accessible name. */
@Composable
fun PIconButton(icon: ImageVector, label: String, onClick: () -> Unit, modifier: Modifier = Modifier, tone: Tone = Tone.Default, enabled: Boolean = true, tint: Color? = null) {
    val content = tint ?: if (tone == Tone.Danger) T.colorBad else T.colorText
    OutlinedIconButton(
        onClick, modifier, enabled = enabled, shape = Corner,
        border = BorderStroke(Hairline, if (tone == Tone.Danger) T.colorBadLine else T.colorLineStrong),
        colors = IconButtonDefaults.outlinedIconButtonColors(containerColor = T.colorRaised, contentColor = content, disabledContentColor = T.colorMuted),
    ) { Icon(icon, contentDescription = label, modifier = Modifier.size(IconSize)) }
}

@Composable
private fun fieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = T.colorText,
    unfocusedTextColor = T.colorText,
    disabledTextColor = T.colorMuted,
    focusedContainerColor = T.colorWell,
    unfocusedContainerColor = T.colorWell,
    disabledContainerColor = T.colorPanel,
    errorContainerColor = T.colorWell,
    cursorColor = T.colorAccent,
    focusedBorderColor = T.colorAccent,
    unfocusedBorderColor = T.colorControlLine,
    disabledBorderColor = T.colorLine,
    errorBorderColor = T.colorBad,
    focusedLabelColor = T.colorText,
    unfocusedLabelColor = T.colorMuted,
    disabledLabelColor = T.colorMuted,
    errorLabelColor = T.colorBad,
    focusedSupportingTextColor = T.colorMuted,
    unfocusedSupportingTextColor = T.colorMuted,
    errorSupportingTextColor = T.colorBad,
    focusedTrailingIconColor = T.colorText,
    unfocusedTrailingIconColor = T.colorMuted,
)

/**
 * A labelled text field. Autocorrect is off everywhere in Piry: names, usernames and
 * notes can all be sensitive, and a keyboard that corrects also learns.
 */
@Composable
fun PField(
    state: TextFieldState,
    label: String,
    modifier: Modifier = Modifier,
    hint: String? = null,
    error: String? = null,
    keyboardType: KeyboardType = KeyboardType.Text,
    capitalization: KeyboardCapitalization = KeyboardCapitalization.None,
    multiLine: Boolean = false,
    mono: Boolean = false,
    enabled: Boolean = true,
    imeAction: ImeAction = ImeAction.Default,
    onSubmit: (() -> Unit)? = null,
) {
    OutlinedTextField(
        state = state,
        modifier = modifier.fillMaxWidth(),
        enabled = enabled,
        textStyle = if (mono) Mono.style(T.fontSizeXl) else MaterialTheme.typography.bodyLarge,
        labelPosition = TextFieldLabelPosition.Above(),
        label = { Text(label) },
        supportingText = (error ?: hint)?.let { { Text(it) } },
        isError = error != null,
        lineLimits = if (multiLine) TextFieldLineLimits.MultiLine(minHeightInLines = 3) else TextFieldLineLimits.SingleLine,
        keyboardOptions = KeyboardOptions(capitalization = capitalization, autoCorrectEnabled = false, keyboardType = keyboardType, imeAction = imeAction),
        onKeyboardAction = onSubmit?.let { submit -> KeyboardActionHandler { submit() } },
        shape = Corner,
        colors = fieldColors(),
    )
}

/**
 * A secret field: hidden while typed, a password keyboard (no suggestions, no learning),
 * copy and cut disabled, and a show/hide toggle named for the field.
 */
@Composable
fun PSecretField(
    state: TextFieldState,
    label: String,
    modifier: Modifier = Modifier,
    hint: String? = null,
    error: String? = null,
    enabled: Boolean = true,
    numeric: Boolean = false,
    imeAction: ImeAction = ImeAction.Default,
    onSubmit: (() -> Unit)? = null,
) {
    var shown by remember { mutableStateOf(false) }
    OutlinedSecureTextField(
        state = state,
        modifier = modifier.fillMaxWidth(),
        enabled = enabled,
        textStyle = Mono.style(T.fontSizeXl),
        labelPosition = TextFieldLabelPosition.Above(),
        label = { Text(label) },
        supportingText = (error ?: hint)?.let { { Text(it) } },
        isError = error != null,
        textObfuscationMode = if (shown) TextObfuscationMode.Visible else TextObfuscationMode.Hidden,
        trailingIcon = {
            IconButton({ shown = !shown }) {
                Icon(if (shown) PiryIcons.eyeOff else PiryIcons.eye, if (shown) "Hide $label" else "Show $label", Modifier.size(IconSize))
            }
        },
        keyboardOptions = KeyboardOptions(
            autoCorrectEnabled = false,
            keyboardType = if (numeric) KeyboardType.NumberPassword else KeyboardType.Password,
            imeAction = imeAction,
        ),
        onKeyboardAction = onSubmit?.let { submit -> KeyboardActionHandler { submit() } },
        shape = Corner,
        colors = fieldColors(),
    )
}

private val STRENGTH = listOf("Too guessable", "Very weak", "Weak", "Good", "Strong")

/**
 * The core's zxcvbn estimate of a new master password (docs/decisions.md D38): four bars,
 * a label and advice. Reports whether the password is acceptable after each estimate.
 */
@Composable
fun StrengthMeter(password: String, minChars: Int, onAcceptable: (Boolean) -> Unit) {
    var score by remember { mutableStateOf<Int?>(null) }
    var advice by remember { mutableStateOf("") }
    LaunchedEffect(password) {
        if (password.isEmpty()) {
            score = null
            advice = ""
            return@LaunchedEffect onAcceptable(false)
        }
        delay(120)
        val s = withContext(Dispatchers.Default) { strength(password) }
        val n = password.codePointCount(0, password.length)
        score = s.score.toInt()
        advice = when {
            n < minChars -> "Use at least $minChars characters ($n so far)."
            else -> (listOf(s.warning) + s.suggestions).filter(String::isNotBlank).joinToString(" ")
                .ifEmpty { if (s.acceptable) "" else "Add another word or two." }
        }
        onAcceptable(s.acceptable)
    }
    val sc = score
    val color = when (sc) {
        null -> T.colorMuted
        in 0..2 -> T.colorBad
        3 -> T.colorAccent
        else -> T.colorOk
    }
    val lit = when (sc) {
        null -> 0
        0, 1 -> 1
        else -> sc
    }
    Column(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }, verticalArrangement = Arrangement.spacedBy(T.space4)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space10)) {
            Row(horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                repeat(4) { i -> Box(Modifier.size(T.space22, T.space6).background(if (i < lit) color else T.colorLine, RoundedCornerShape(1.dp))) }
            }
            Text(if (sc == null) "Strength" else "Strength: ${STRENGTH[sc]}", style = Mono.style(T.fontSizeSm), color = color)
        }
        if (advice.isNotEmpty()) Text(advice, style = MaterialTheme.typography.bodySmall, color = T.colorMuted)
    }
}

/** A new master password typed twice, with the strength meter. */
class NewPassword {
    val first = TextFieldState()
    val again = TextFieldState()
    var acceptable by mutableStateOf(false)
    val matches: Boolean get() = first.text.toString() == again.text.toString()
    val ready: Boolean get() = acceptable && matches
    val value: String get() = first.text.toString()

    fun clear() {
        first.clearText()
        again.clearText()
    }
}

@Composable
fun NewPasswordFields(np: NewPassword, label: String, minChars: Int, enabled: Boolean) {
    PSecretField(np.first, label, enabled = enabled, imeAction = ImeAction.Next)
    StrengthMeter(np.first.text.toString(), minChars) { np.acceptable = it }
    val again = np.again.text.toString()
    PSecretField(
        np.again, "Repeat ${label.lowercase()}", enabled = enabled, imeAction = ImeAction.Done,
        error = if (again.isNotEmpty() && !np.matches && again.length >= np.value.length) "Passwords do not match." else null,
        hint = if (again.isNotEmpty() && np.matches) "Passwords match." else null,
    )
}

/** A scrolling page of a form, centred and capped in width on tablets and landscape. */
@Composable
fun Page(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = T.space16, vertical = T.space18),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(Modifier.widthIn(max = 560.dp).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(T.space14), content = content)
    }
}

/** A page heading. */
@Composable
fun Title(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)
}

/** Body copy under a heading. */
@Composable
fun Lede(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = T.colorMuted)
}

/** Small print. */
@Composable
fun Fine(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = T.colorFaint)
}

/** An inline error, announced when it appears. */
@Composable
fun ErrorLine(text: String?) {
    if (text == null) return
    Text(
        text, Modifier.semantics { liveRegion = LiveRegionMode.Assertive },
        style = MaterialTheme.typography.bodyMedium, color = T.colorBad,
    )
}

/** Numbered setup steps, as in desktop's setup rail: done, current, to come. */
@Composable
fun Steps(steps: List<String>, current: Int) {
    Row(
        Modifier.fillMaxWidth().semantics(mergeDescendants = true) { stateDescription = "Step ${current + 1} of ${steps.size}: ${steps[current]}" },
        horizontalArrangement = Arrangement.spacedBy(T.space4),
    ) {
        steps.forEachIndexed { i, s ->
            val color = when {
                i < current -> T.colorOk
                i == current -> T.colorAccent
                else -> T.colorFaint
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(T.space4)) {
                Box(Modifier.fillMaxWidth().height(2.dp).background(color))
                Text(
                    "${(i + 1).toString().padStart(2, '0')} ${s.uppercase()}", style = Mono.style(T.fontSizeXs, T.fontWeightBold),
                    color = color, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

/** A titled group of settings or form fields. */
@Composable
fun Section(title: String, help: String? = null, content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(T.space10)) {
        HorizontalDivider(color = T.colorLine)
        Text(title, Modifier.padding(top = T.space8).semantics { heading() }, style = MaterialTheme.typography.titleSmall)
        if (help != null) Text(help, style = MaterialTheme.typography.bodySmall, color = T.colorMuted)
        content()
    }
}

enum class DotKind { Ok, Warn, Bad, Off }

/** The status lamp from the strip: filled for a state, hollow for off. */
@Composable
fun Dot(kind: DotKind, pulse: Boolean = false) {
    val alpha = if (pulse) {
        rememberInfiniteTransition(label = "pulse").animateFloat(
            1f, 0.35f, infiniteRepeatable(tween(1000, easing = T.motionEasingStandard), RepeatMode.Reverse), label = "pulse",
        ).value
    } else 1f
    Canvas(Modifier.size(7.dp).alpha(alpha)) {
        val r = size.minDimension / 2
        when (kind) {
            DotKind.Off -> drawCircle(T.colorFaint, r - 0.75.dp.toPx(), style = Stroke(1.5.dp.toPx()))
            DotKind.Ok -> drawCircle(T.colorOk, r)
            DotKind.Warn -> drawCircle(T.colorAccent, r)
            DotKind.Bad -> drawCircle(T.colorBad, r)
        }
    }
}

/** An item's two-letter mark. */
@Composable
fun Glyph(name: String, large: Boolean = false) {
    val size = if (large) 44.dp else 32.dp
    Box(
        Modifier.size(size).background(T.colorWell, RoundedCornerShape(T.radiusSm)).border(Hairline, T.colorLineStrong, RoundedCornerShape(T.radiusSm)),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            name.trim().take(2).uppercase().ifEmpty { "?" },
            style = Mono.style(if (large) T.fontSizeXl else T.fontSizeXs, T.fontWeightBold),
        )
    }
}

/** An amber notice that something cannot be undone or shown again. */
@Composable
fun WarnLine(text: String) {
    Row(
        Modifier.fillMaxWidth().background(T.colorWarnBg).border(Hairline, T.colorWarnLine).padding(T.space12),
        horizontalArrangement = Arrangement.spacedBy(T.space10), verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(PiryIcons.warn, null, Modifier.size(IconSize), tint = T.colorAccent)
        Text(text, style = MaterialTheme.typography.bodyMedium, color = T.colorWarnText)
    }
}

/** A modal question. `confirm` runs the action; the dialog stays up until the caller dismisses it. */
@Composable
fun ConfirmDialog(
    title: String,
    confirm: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
    danger: Boolean = false,
    enabled: Boolean = true,
    body: @Composable ColumnScope.() -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = if (danger) T.colorDangerBg else T.colorPanel,
        shape = Corner,
        title = { Text(title, style = MaterialTheme.typography.titleMedium) },
        text = { Column(verticalArrangement = Arrangement.spacedBy(T.space12), content = body) },
        confirmButton = { PButton(confirm, onConfirm, tone = if (danger) Tone.Danger else Tone.Primary, enabled = enabled) },
        dismissButton = { PButton("Cancel", onDismiss, tone = Tone.Ghost) },
    )
}

/** A row of mutually exclusive choices, such as the auto-lock interval. */
@Composable
fun <O> Segmented(options: List<O>, selected: O, label: (O) -> String, describe: (O) -> String, onSelect: (O) -> Unit, enabled: Boolean = true) {
    Row(Modifier.fillMaxWidth().border(Hairline, T.colorControlLine, Corner).selectableGroup()) {
        options.forEachIndexed { i, o ->
            val on = o == selected
            Box(
                Modifier
                    .weight(1f)
                    .heightIn(min = T.sizeTouch)
                    .background(if (on) T.colorAccent else T.colorWell)
                    .selectable(on, enabled = enabled, role = Role.RadioButton) { onSelect(o) }
                    .semantics { stateDescription = describe(o) },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    label(o),
                    style = Mono.style(T.fontSizeLg, if (on) T.fontWeightBold else T.fontWeightRegular),
                    color = if (on) T.colorOnAccent else T.colorText,
                )
            }
            if (i < options.lastIndex) Box(Modifier.width(Hairline).heightIn(min = T.sizeTouch).background(T.colorLineStrong))
        }
    }
}

/** A setting that is on or off. The whole row toggles. */
@Composable
fun SwitchRow(text: String, checked: Boolean, onChange: (Boolean) -> Unit, enabled: Boolean = true, help: String? = null) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = T.sizeTouch).toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space12),
    ) {
        Column(Modifier.weight(1f)) {
            Text(text, style = MaterialTheme.typography.bodyMedium, color = if (enabled) T.colorText else T.colorMuted)
            if (help != null) Text(help, style = MaterialTheme.typography.bodySmall, color = T.colorMuted)
        }
        Switch(
            checked, null, enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = T.colorOnAccent, checkedTrackColor = T.colorAccent,
                uncheckedThumbColor = T.colorFaint, uncheckedTrackColor = T.colorWell, uncheckedBorderColor = T.colorControlLine,
            ),
        )
    }
}

/** A checkbox with its sentence. The whole row toggles. */
@Composable
fun CheckRow(text: String, checked: Boolean, onChange: (Boolean) -> Unit, enabled: Boolean = true) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = T.sizeTouch).toggleable(checked, enabled = enabled, role = Role.Checkbox, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space10),
    ) {
        Checkbox(checked, null, enabled = enabled, colors = CheckboxDefaults.colors(checkedColor = T.colorAccent, checkmarkColor = T.colorOnAccent, uncheckedColor = T.colorControlLine))
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}

/** A screen's top bar: Back, a title, and actions on the right. */
@Composable
fun TopBar(title: String, onBack: (() -> Unit)?, actions: @Composable RowScope.() -> Unit = {}) {
    Row(
        Modifier.fillMaxWidth().background(T.colorPanel).padding(horizontal = T.space8, vertical = T.space6),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space8),
    ) {
        if (onBack != null) IconButton(onBack) { Icon(PiryIcons.back, "Back", Modifier.size(IconSize)) }
        Text(
            title, Modifier.weight(1f).padding(start = if (onBack == null) T.space8 else 0.dp).semantics { heading() },
            style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis,
        )
        actions()
    }
    HorizontalDivider(color = T.colorLine)
}

/** The console's grid paper, behind the lock and setup screens. */
fun Modifier.gridBackground(): Modifier = drawBehind {
    drawRect(T.colorBg)
    val step = 48.dp.toPx() // as desktop's .grid-bg
    var y = 0f
    while (y < size.height) {
        drawLine(T.colorGrid, Offset(0f, y), Offset(size.width, y), 1f)
        y += step
    }
    var x = 0f
    while (x < size.width) {
        drawLine(T.colorGrid, Offset(x, 0f), Offset(x, size.height), 1f)
        x += step
    }
}

/** A panel with the console's amber corner brackets, for the lock card. */
fun Modifier.bracketed(color: Color = T.colorAccent): Modifier = drawBehind {
    val len = T.space14.toPx()
    val w = 2.dp.toPx()
    drawLine(color, Offset(0f, w / 2), Offset(len, w / 2), w)
    drawLine(color, Offset(w / 2, 0f), Offset(w / 2, len), w)
    drawLine(color, Offset(size.width - len, size.height - w / 2), Offset(size.width, size.height - w / 2), w)
    drawLine(color, Offset(size.width - w / 2, size.height - len), Offset(size.width - w / 2, size.height), w)
}

/** A bordered card on the panel colour. */
fun Modifier.card(border: Color = T.colorLineStrong): Modifier =
    background(T.colorPanel).border(Hairline, border)

/** A link-styled text button. */
@Composable
fun LinkButton(text: String, onClick: () -> Unit, enabled: Boolean = true) {
    Text(
        text,
        Modifier.heightIn(min = T.sizeTouch).clickable(enabled = enabled, role = Role.Button, onClick = onClick).padding(vertical = T.space12),
        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
        color = if (enabled) T.colorAccent else T.colorMuted,
    )
}
