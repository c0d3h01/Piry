package app.piry.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.piry.SCHEMA
import app.piry.Vault
import app.piry.kindOf
import app.piry.ui.theme.Mono
import org.json.JSONArray
import org.json.JSONObject
import uniffi.piry_ffi.FieldInput
import uniffi.piry_ffi.FieldSpec
import uniffi.piry_ffi.generatePassword
import app.piry.ui.theme.PiryTokens as T

/**
 * The add/edit form's state, built from the core's schema. Saving starts from the
 * original JSON, so fields this form does not show (from other apps or newer clients) survive.
 */
private class ItemForm(private val original: JSONObject, kind: String) {
    private val originalKind = original.optString("type")
    var kind by mutableStateOf(kind)
    val name = TextFieldState(original.optString("name"))
    val notes = TextFieldState(original.optString("notes"))
    var favorite by mutableStateOf(original.optBoolean("favorite"))
    private val byKind = mutableMapOf<String, Map<String, TextFieldState>>()
    private val initial = mutableMapOf<String, String>()

    /** The current type's field values; each type keeps what was typed if the user switches back. */
    fun values(k: String = kind): Map<String, TextFieldState> = byKind.getOrPut(k) {
        val sub = if (originalKind == k) original.optJSONObject(k) else null
        kindOf(k)?.fields.orEmpty().associate { f ->
            val v = when (val x = sub?.opt(f.key)) {
                is JSONArray -> (0 until x.length()).joinToString("\n") { x.optString(it) }
                null, JSONObject.NULL -> ""
                else -> x.toString()
            }
            initial["$k.${f.key}"] = v
            f.key to TextFieldState(v)
        }
    }

    val dirty: Boolean
        get() = name.text.toString() != original.optString("name") ||
            notes.text.toString() != original.optString("notes") ||
            favorite != original.optBoolean("favorite") ||
            byKind.any { (k, m) -> m.any { (key, st) -> st.text.toString() != initial["$k.$key"] } }

    val customFields: Int get() = original.optJSONArray("fields")?.length() ?: 0

    fun json(): String {
        val out = JSONObject(original.toString())
        if (originalKind.isNotEmpty() && originalKind != kind) out.remove(originalKind)
        out.put("type", kind).put("name", name.text.toString().trim()).put("notes", notes.text.toString()).put("favorite", favorite)
        val specs = kindOf(kind)?.fields.orEmpty()
        if (specs.isNotEmpty()) {
            val sub = (if (originalKind == kind) original.optJSONObject(kind) else null)?.let { JSONObject(it.toString()) } ?: JSONObject()
            val vals = values()
            for (f in specs) {
                val v = vals.getValue(f.key).text.toString()
                sub.put(f.key, if (f.input == FieldInput.LIST) JSONArray(v.lines().map(String::trim).filter(String::isNotEmpty)) else v)
            }
            out.put(kind, sub)
        }
        return out.toString()
    }
}

/** Add or edit an item. Back with unsaved changes asks first. */
@Composable
fun EditScreen(ui: AppUi, route: Route.Edit) {
    val id = route.id
    val original = remember(id) {
        if (id == null) JSONObject().put("type", route.kind).put("name", "")
        else runCatching { JSONObject(Vault.open().getJson(id)) }.getOrNull()
    }
    if (original == null) {
        LaunchedEffect(Unit) { ui.go(Route.Vault) }
        return
    }
    val form = remember(original) { ItemForm(original, route.kind) }
    var nameError by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var discarding by remember { mutableStateOf(false) }
    val idle = ui.busy == null

    fun leave() {
        if (form.dirty) discarding = true else ui.go(route.parent)
    }

    fun save() {
        if (!idle) return
        if (form.name.text.isBlank()) {
            nameError = "Give the item a name."
            return
        }
        nameError = null
        error = null
        val json = form.json()
        ui.run("Saving…", onError = { error = it }, work = { Vault.edit { c -> c.upsertJson(id, id?.let { shareOf(c, it) }, json) } }) { newId ->
            ui.go(Route.Item(newId))
            ui.changed()
            ui.notify(if (id == null) "Item added." else "Changes saved.")
            ui.syncNow()
        }
    }

    BackHandler { leave() }

    Column(Modifier.fillMaxSize()) {
        TopBar(if (id == null) "New item" else "Edit ${original.optString("name")}", ::leave) {
            PButton("Save", ::save, tone = Tone.Primary, enabled = idle)
        }
        Page {
            if (id == null) {
                Lede("Choose a type, then fill in what you need.")
                TypePicker(form.kind) { form.kind = it }
            } else {
                Text(kindOf(form.kind)?.label.orEmpty(), style = Mono.style(T.fontSizeSm), color = T.colorMuted)
            }
            PField(form.name, "Name", error = nameError, enabled = idle, imeAction = ImeAction.Next)
            val specs = kindOf(form.kind)?.fields.orEmpty()
            val values = form.values()
            specs.forEach { f -> SchemaField(f, values.getValue(f.key), idle) }
            PField(form.notes, if (form.kind == "note") "Note" else "Notes", multiLine = true, enabled = idle)
            CheckRow("Favorite", form.favorite, { form.favorite = it }, enabled = idle)
            form.customFields.takeIf { it > 0 }?.let { n ->
                Fine(if (n == 1) "1 custom field from another app is kept as it is." else "$n custom fields from another app are kept as they are.")
            }
            ErrorLine(error)
            Row(horizontalArrangement = Arrangement.spacedBy(T.space10)) {
                PButton("Cancel", ::leave, Modifier.weight(1f), enabled = idle)
                PButton("Save", ::save, Modifier.weight(1f), tone = Tone.Primary, enabled = idle)
            }
        }
    }

    if (discarding) {
        ConfirmDialog(
            "Discard changes?", "Discard", danger = true,
            onDismiss = { discarding = false },
            onConfirm = {
                discarding = false
                ui.go(route.parent)
            },
        ) { Text("Your edits to this item have not been saved.", style = MaterialTheme.typography.bodyMedium) }
    }
}

/** One field from the schema, with the keyboard that suits it. */
@Composable
private fun SchemaField(f: FieldSpec, state: TextFieldState, enabled: Boolean) {
    val label = cap(f.label)
    when {
        f.input == FieldInput.LIST -> PField(state, label, hint = "One per line.", keyboardType = KeyboardType.Uri, multiLine = true, mono = true, enabled = enabled)
        f.input == FieldInput.TOTP -> PSecretField(state, "One-time code", hint = "The otpauth:// link or the setup key the site shows.", enabled = enabled, imeAction = ImeAction.Next)
        f.input == FieldInput.GENERATED -> {
            var open by remember { mutableStateOf(false) }
            PSecretField(state, label, enabled = enabled, imeAction = ImeAction.Next)
            PButton(if (open) "Close generator" else "Generate", { open = !open }, icon = PiryIcons.dice, enabled = enabled)
            if (open) Generator { pw ->
                state.setTextAndPlaceCursorAtEnd(pw)
                open = false
            }
        }
        f.secret -> PSecretField(state, label, enabled = enabled, numeric = f.key in NUMERIC_SECRETS, imeAction = ImeAction.Next)
        else -> PField(state, label, keyboardType = KEYBOARDS[f.key] ?: KeyboardType.Text, mono = f.key in MONO_TEXT, enabled = enabled, imeAction = ImeAction.Next)
    }
}

private val NUMERIC_SECRETS = setOf("number", "code")
private val MONO_TEXT = setOf("endpoint", "exp_month", "exp_year")
private val KEYBOARDS = mapOf(
    "email" to KeyboardType.Email,
    "phone" to KeyboardType.Phone,
    "exp_month" to KeyboardType.Number,
    "exp_year" to KeyboardType.Number,
    "endpoint" to KeyboardType.Uri,
)

/** The type of a new item, as a wrapping group of choices. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TypePicker(selected: String, onSelect: (String) -> Unit) {
    FlowRow(Modifier.fillMaxWidth().selectableGroup(), horizontalArrangement = Arrangement.spacedBy(T.space8), verticalArrangement = Arrangement.spacedBy(T.space8)) {
        SCHEMA.kinds.forEach { k ->
            val on = k.kind == selected
            val fg = if (on) T.colorOnAccent else T.colorText
            Row(
                Modifier
                    .heightIn(min = T.sizeTouch)
                    .background(if (on) T.colorAccent else T.colorWell, RoundedCornerShape(T.radiusMd))
                    .border(1.dp, if (on) T.colorAccent else T.colorControlLine, RoundedCornerShape(T.radiusMd))
                    .selectable(on, role = Role.RadioButton) { onSelect(k.kind) }
                    .padding(horizontal = T.space12),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space6),
            ) {
                Icon(PiryIcons.kind(k.kind), null, Modifier.size(14.dp), tint = fg)
                Text(k.label, style = MaterialTheme.typography.labelLarge, color = fg)
            }
        }
    }
}

/** The password generator: length and symbols start at the core's defaults. */
@Composable
private fun Generator(onUse: (String) -> Unit) {
    val d = SCHEMA.defaults
    var length by remember { mutableFloatStateOf(d.passwordLength.toFloat()) }
    var symbols by remember { mutableStateOf(d.passwordSymbols) }
    var round by remember { mutableIntStateOf(0) }
    val n = length.toInt()
    val preview = remember(n, symbols, round) { generatePassword(n.toUInt(), symbols) }
    Column(Modifier.fillMaxWidth().card(T.colorAccent).padding(T.space14), verticalArrangement = Arrangement.spacedBy(T.space10)) {
        Text(
            preview, Modifier.fillMaxWidth().background(T.colorWell).padding(T.space10).semantics { liveRegion = LiveRegionMode.Polite },
            style = Mono.style(T.fontSizeLg).copy(letterSpacing = T.fontTrackingCode),
        )
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space10)) {
            Text("Length", style = MaterialTheme.typography.bodyMedium)
            Slider(
                length, { length = it }, Modifier.weight(1f).semantics { contentDescription = "Length" },
                valueRange = 8f..64f, steps = 55,
                colors = SliderDefaults.colors(thumbColor = T.colorAccent, activeTrackColor = T.colorAccent, inactiveTrackColor = T.colorLine, activeTickColor = T.colorAccent, inactiveTickColor = T.colorLine),
            )
            Text(n.toString(), style = Mono.style(T.fontSizeLg))
        }
        SwitchRow("Symbols", symbols, { symbols = it })
        Row(horizontalArrangement = Arrangement.spacedBy(T.space10)) {
            PButton("Again", { round++ }, Modifier.weight(1f), icon = PiryIcons.dice)
            PButton("Use password", { onUse(preview) }, Modifier.weight(1f), tone = Tone.Primary)
        }
    }
}
