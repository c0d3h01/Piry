package app.piry.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.piry.Vault
import app.piry.kindOf
import app.piry.ui.theme.Mono
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import uniffi.piry_ffi.FieldInput
import uniffi.piry_ffi.PiryClient
import uniffi.piry_ffi.strength
import uniffi.piry_ffi.totp
import java.net.URI
import app.piry.ui.theme.PiryTokens as T

private const val MASK = "••••••••••••"

/** The item JSON, or null while it loads. Goes back to the list if the item is gone. */
@Composable
private fun rememberItem(ui: AppUi, id: String): JSONObject? {
    val item by produceState<JSONObject?>(null, id, ui.revision) {
        val json = withContext(Dispatchers.Default) { runCatching { Vault.open().getJson(id) } }
        json.onSuccess { value = JSONObject(it) }.onFailure {
            if (Vault.client != null) {
                ui.notify("That item no longer exists.")
                ui.go(Route.Vault)
            }
        }
    }
    return item
}

/** An item's share, so an edit stays in it rather than moving to the personal vault. */
fun shareOf(c: PiryClient, id: String): String? = c.summaries().find { it.id == id }?.shareId

fun cap(s: String) = s.replaceFirstChar(Char::uppercaseChar)

/** One item: fields from the core's schema, secrets masked until revealed, and its actions. */
@Composable
fun ItemScreen(ui: AppUi, id: String) {
    val item = rememberItem(ui, id) ?: return Column(Modifier.fillMaxSize()) { TopBar("", { ui.go(Route.Vault) }) }
    val kind = item.optString("type")
    val spec = kindOf(kind)
    val name = item.optString("name")
    var deleting by remember { mutableStateOf(false) }
    val idle = ui.busy == null

    fun toggleFavorite() {
        val next = JSONObject(item.toString()).put("favorite", !item.optBoolean("favorite"))
        ui.run("Saving…", work = { Vault.edit { c -> c.upsertJson(id, shareOf(c, id), next.toString()) } }) {
            ui.changed()
            ui.syncNow()
        }
    }

    Column(Modifier.fillMaxSize()) {
        TopBar(spec?.label ?: "Item", { ui.go(Route.Vault) }) {
            val fav = item.optBoolean("favorite")
            PIconButton(
                if (fav) PiryIcons.starOn else PiryIcons.star, if (fav) "Remove from favorites" else "Add to favorites",
                ::toggleFavorite, enabled = idle, tint = if (fav) T.colorAccent else null,
            )
            PButton("Edit", { ui.go(Route.Edit(id, kind)) }, enabled = idle)
            PIconButton(PiryIcons.trash, "Delete $name", { deleting = true }, tone = Tone.Danger, enabled = idle)
        }
        Page {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space12)) {
                Glyph(name, large = true)
                Column(Modifier.weight(1f)) {
                    Title(name)
                    val host = hostOf(item)
                    Text(
                        listOfNotNull(spec?.label ?: kind, host).joinToString("  ·  "),
                        style = Mono.style(T.fontSizeSm), color = T.colorMuted, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Fields(ui, item, kind)
            Notes(ui, item, kind)
            Audit(item, kind)
        }
    }

    if (deleting) {
        ConfirmDialog(
            "Delete “$name”?", "Delete", danger = true, enabled = idle,
            onDismiss = { deleting = false },
            onConfirm = {
                ui.run("Deleting…", work = { Vault.edit { it.delete(id) } }) {
                    deleting = false
                    ui.go(Route.Vault)
                    ui.changed()
                    ui.notify("Deleted $name.")
                    ui.syncNow()
                }
            },
        ) {
            Text(
                if (Vault.syncOn) "It is removed from this device now and from your other devices at the next sync."
                else "It is removed from this device. This cannot be undone.",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

/** The first website's host, shown under the name. */
private fun hostOf(item: JSONObject): String? {
    val uri = item.optJSONObject("login")?.optJSONArray("uris")?.optString(0)?.takeIf { it.isNotBlank() } ?: return null
    val withScheme = if (Regex("^[a-z][a-z0-9+.-]*:", RegexOption.IGNORE_CASE).containsMatchIn(uri)) uri else "https://$uri"
    return runCatching { URI(withScheme).host }.getOrNull() ?: uri
}

@Composable
private fun Fields(ui: AppUi, item: JSONObject, kind: String) {
    val sub = item.optJSONObject(kind)
    val rows = mutableListOf<@Composable () -> Unit>()
    kindOf(kind)?.fields.orEmpty().forEach { f ->
        when (val v = sub?.opt(f.key)) {
            null, JSONObject.NULL -> Unit
            is JSONArray -> (0 until v.length()).map(v::optString).filter(String::isNotEmpty).forEach { x ->
                rows.add { ValueRow(ui, f.label.removeSuffix("s"), x, f.secret) }
            }
            else -> {
                val s = v.toString()
                if (s.isEmpty()) return@forEach
                val row: @Composable () -> Unit =
                    if (f.input == FieldInput.TOTP) { { TotpRow(ui, s) } } else { { ValueRow(ui, f.label, s, f.secret) } }
                rows.add(row)
            }
        }
    }
    item.optJSONArray("fields")?.let { custom ->
        for (i in 0 until custom.length()) {
            val c = custom.optJSONObject(i) ?: continue
            rows.add { ValueRow(ui, c.optString("name"), c.optString("value"), c.optBoolean("hidden")) }
        }
    }
    if (rows.isEmpty()) return
    Column(Modifier.fillMaxWidth().card()) {
        rows.forEachIndexed { i, row ->
            if (i > 0) HorizontalDivider(color = T.colorLineSoft)
            row()
        }
    }
}

/** A field: label, value (masked if secret), Reveal and Copy. */
@Composable
private fun ValueRow(ui: AppUi, label: String, value: String, secret: Boolean) {
    var shown by remember(value) { mutableStateOf(!secret) }
    val name = cap(label)
    Column(Modifier.fillMaxWidth().padding(horizontal = T.space14, vertical = T.space10), verticalArrangement = Arrangement.spacedBy(T.space4)) {
        Text(name.uppercase(), style = Mono.style(T.fontSizeXs, T.fontWeightBold), color = T.colorFaint)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space8)) {
            Text(
                if (shown) value else MASK,
                Modifier.weight(1f).semantics { if (!shown) contentDescription = "$name, hidden" },
                style = if (secret) Mono.style(T.fontSizeLg).copy(letterSpacing = if (shown) T.fontTrackingCode else T.fontTrackingSecret) else MaterialTheme.typography.bodyLarge,
                color = if (secret && !shown) T.colorMuted else T.colorText,
            )
            if (secret) PButton(if (shown) "Hide" else "Reveal", { shown = !shown }, tone = Tone.Ghost)
            PIconButton(PiryIcons.copy, "Copy $label", { ui.copy(name, value) })
        }
    }
}

/** The one-time code with a ring counting down its period, amber in the last seconds. */
@Composable
private fun TotpRow(ui: AppUi, uri: String) {
    var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000) }
    LaunchedEffect(uri) {
        while (true) {
            delay(1_000 - System.currentTimeMillis() % 1_000)
            now = System.currentTimeMillis() / 1000
        }
    }
    val code = remember(uri, now) { runCatching { totp(uri, now.toULong()) }.getOrNull() }
    Column(Modifier.fillMaxWidth().padding(horizontal = T.space14, vertical = T.space10), verticalArrangement = Arrangement.spacedBy(T.space4)) {
        Text("ONE-TIME CODE", style = Mono.style(T.fontSizeXs, T.fontWeightBold), color = T.colorFaint)
        if (code == null) {
            Text("Invalid TOTP secret", style = MaterialTheme.typography.bodyLarge, color = T.colorBad)
            return
        }
        val left = code.remaining.toLong()
        val low = left <= 7
        val half = (code.code.length + 1) / 2
        Row(
            Modifier.semantics(mergeDescendants = true) { contentDescription = "One-time code ${code.code.toList().joinToString(" ")}, $left seconds left" },
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space12),
        ) {
            Box(Modifier.size(40.dp), contentAlignment = Alignment.Center) {
                Ring(left.toFloat() / code.period.toFloat().coerceAtLeast(1f), if (low) T.colorAccent else T.colorOk)
                Text(left.toString(), style = Mono.style(T.fontSizeXs, T.fontWeightBold), color = if (low) T.colorAccent else T.colorMuted)
            }
            Text(
                "${code.code.take(half)} ${code.code.drop(half)}", Modifier.weight(1f),
                style = Mono.style(T.fontSizeCode, T.fontWeightBold).copy(letterSpacing = T.fontTrackingCode),
                color = if (low) T.colorAccent else T.colorText,
            )
            PIconButton(PiryIcons.copy, "Copy one-time code", { ui.copy("One-time code", code.code) })
        }
    }
}

/** The countdown ring: a track, the remaining arc, and tick gaps like desktop's. */
@Composable
private fun Ring(fraction: Float, color: androidx.compose.ui.graphics.Color) {
    Canvas(Modifier.size(40.dp)) {
        val w = 4.dp.toPx()
        val inset = w / 2
        val arc = Size(size.width - w, size.height - w)
        drawArc(T.colorLine, 0f, 360f, false, Offset(inset, inset), arc, style = Stroke(w))
        drawArc(color, -90f, 360f * fraction.coerceIn(0f, 1f), false, Offset(inset, inset), arc, style = Stroke(w))
        for (i in 0 until 30) drawArc(T.colorPanel, -90f + i * 12f - 0.6f, 1.2f, false, Offset(inset, inset), arc, style = Stroke(w + 1))
    }
}

@Composable
private fun Notes(ui: AppUi, item: JSONObject, kind: String) {
    val notes = item.optString("notes")
    if (notes.isEmpty()) return
    val masked = kind == "note"
    var shown by remember(notes) { mutableStateOf(!masked) }
    val label = if (masked) "Note" else "Notes"
    Column(Modifier.fillMaxWidth().card().padding(T.space14), verticalArrangement = Arrangement.spacedBy(T.space8)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space8)) {
            Text(label.uppercase(), Modifier.weight(1f), style = Mono.style(T.fontSizeXs, T.fontWeightBold), color = T.colorFaint)
            if (masked) PButton(if (shown) "Hide" else "Reveal", { shown = !shown }, tone = Tone.Ghost)
            PIconButton(PiryIcons.copy, "Copy ${label.lowercase()}", { ui.copy(label, notes) })
        }
        Text(
            if (shown) notes else MASK, Modifier.semantics { if (!shown) contentDescription = "$label, hidden" },
            style = if (shown) MaterialTheme.typography.bodyLarge else Mono.style(T.fontSizeLg).copy(letterSpacing = T.fontTrackingSecret),
            color = if (shown) T.colorText else T.colorMuted,
        )
    }
}

private val STRENGTH_WORDS = listOf("Too guessable", "Very weak", "Weak", "Good", "Strong")

/** Password strength for logins and passwords, and where the item is stored. */
@Composable
private fun Audit(item: JSONObject, kind: String) {
    val sub = item.optJSONObject(kind)
    val secret = kindOf(kind)?.fields?.firstOrNull { it.secret && it.input != FieldInput.TOTP && sub?.optString(it.key).orEmpty().isNotEmpty() }
    val score by produceState<Int?>(null, item) {
        if (secret != null && kind in setOf("login", "password")) {
            value = withContext(Dispatchers.Default) { strength(sub!!.optString(secret.key)).score.toInt() }
        }
    }
    Row(Modifier.fillMaxWidth().background(T.colorWell).padding(T.space14), horizontalArrangement = Arrangement.spacedBy(T.space22)) {
        if (secret != null && kind in setOf("login", "password")) {
            AuditCell("${cap(secret.label)} strength", score?.let { STRENGTH_WORDS[it] } ?: "Checking…", when {
                score == null -> DotKind.Off
                score!! >= 3 -> DotKind.Ok
                else -> DotKind.Bad
            })
        }
        AuditCell("Stored", if (Vault.syncOn) "This device and sync server" else "This device", if (Vault.syncOn) DotKind.Ok else DotKind.Off)
    }
}

@Composable
private fun AuditCell(label: String, value: String, dot: DotKind) {
    Column(verticalArrangement = Arrangement.spacedBy(T.space4)) {
        Text(label.uppercase(), style = Mono.style(T.fontSizeXs, T.fontWeightBold), color = T.colorFaint)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space6)) {
            Dot(dot)
            Text(value, style = MaterialTheme.typography.bodySmall)
        }
    }
}
