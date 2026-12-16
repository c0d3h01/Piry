package app.piry.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.clearText
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.piry.SCHEMA
import app.piry.Vault
import app.piry.ui.theme.Mono
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.piry_ffi.Summary
import app.piry.ui.theme.PiryTokens as T

/** The vault's items, or null while they load or once the vault is locked. */
@Composable
fun rememberSummaries(ui: AppUi): List<Summary>? {
    val items by produceState<List<Summary>?>(null, ui.revision, Vault.client) {
        value = withContext(Dispatchers.Default) { runCatching { Vault.open().summaries() }.getOrNull() }
    }
    return items
}

/** The vault: search, type filters with counts, the list, and New item. */
@Composable
fun VaultScreen(ui: AppUi) {
    val all = rememberSummaries(ui)
    LaunchedEffect(Unit) {
        if (!ui.syncedOnOpen) {
            ui.syncedOnOpen = true
            ui.syncNow()
        }
    }
    val query = ui.query.text.toString()
    val shown = all?.let { visible(it, ui.category, query) }

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().background(T.colorPanel).padding(horizontal = T.space12, vertical = T.space8),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space8),
        ) {
            SearchField(ui, Modifier.weight(1f))
            if (Vault.syncOn) PIconButton(PiryIcons.sync, "Sync now", ui::syncNow, enabled = ui.sync != SyncStatus.Busy)
            PIconButton(PiryIcons.gear, "Settings", { ui.go(Route.Settings) })
        }
        Filters(ui, all.orEmpty())
        HorizontalDivider(color = T.colorLine)
        Box(Modifier.weight(1f).fillMaxWidth()) {
            when {
                all == null -> Unit
                all.isEmpty() -> EmptyVault(ui)
                shown.isNullOrEmpty() -> NoMatches(ui, query)
                else -> LazyColumn(Modifier.fillMaxSize()) {
                    item(key = "head") {
                        Text(
                            "${plural(shown.size.toLong(), "item")} · Favorites first",
                            Modifier.padding(horizontal = T.space16, vertical = T.space8),
                            style = Mono.style(T.fontSizeXs), color = T.colorFaint,
                        )
                    }
                    items(shown, key = { it.id }) { s -> ItemRow(s) { ui.go(Route.Item(s.id)) } }
                }
            }
        }
        HorizontalDivider(color = T.colorLine)
        Row(Modifier.fillMaxWidth().background(T.colorPanel).padding(T.space12)) {
            PButton("New item", { ui.go(Route.Edit(null, newKind(ui.category))) }, Modifier.fillMaxWidth(), tone = Tone.Primary, icon = PiryIcons.plus)
        }
    }
}

/** A new item takes the type being filtered on, else Login, as on desktop. */
private fun newKind(c: Category): String = (c as? Category.Kind)?.kind ?: "login"

@Composable
private fun SearchField(ui: AppUi, modifier: Modifier) {
    OutlinedTextField(
        state = ui.query,
        modifier = modifier.heightIn(min = T.sizeTouch),
        textStyle = MaterialTheme.typography.bodyLarge,
        placeholder = { Text("Search vault", color = T.colorFaint) },
        leadingIcon = { Icon(PiryIcons.search, null, Modifier.size(16.dp), tint = T.colorMuted) },
        trailingIcon = if (ui.query.text.isEmpty()) null else {
            { IconButton({ ui.query.clearText() }) { Icon(PiryIcons.close, "Clear search", Modifier.size(14.dp)) } }
        },
        lineLimits = TextFieldLineLimits.SingleLine,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Text, imeAction = ImeAction.Search),
        shape = RoundedCornerShape(T.radiusMd),
        colors = OutlinedTextFieldDefaults.colors(
            focusedTextColor = T.colorText, unfocusedTextColor = T.colorText,
            focusedContainerColor = T.colorWell, unfocusedContainerColor = T.colorWell,
            cursorColor = T.colorAccent, focusedBorderColor = T.colorAccent, unfocusedBorderColor = T.colorControlLine,
        ),
    )
}

/** All items, Favorites, then each type, with counts; the selected one is amber. */
@Composable
private fun Filters(ui: AppUi, items: List<Summary>) {
    val options = buildList {
        add(Triple<Category, String, androidx.compose.ui.graphics.vector.ImageVector>(Category.All, "All items", PiryIcons.all))
        add(Triple(Category.Favorites, "Favorites", PiryIcons.star))
        SCHEMA.kinds.forEach { add(Triple(Category.Kind(it.kind), it.plural, PiryIcons.kind(it.kind))) }
    }
    Row(
        Modifier.fillMaxWidth().background(T.colorPanel).horizontalScroll(rememberScrollState()).padding(horizontal = T.space12, vertical = T.space6),
        horizontalArrangement = Arrangement.spacedBy(T.space8),
    ) {
        options.forEach { (c, label, icon) ->
            val on = ui.category == c
            val n = items.count(c::admits)
            Row(
                Modifier
                    .heightIn(min = T.sizeTouch)
                    .background(if (on) T.colorAccent else T.colorWell, RoundedCornerShape(T.radiusMd))
                    .border(1.dp, if (on) T.colorAccent else T.colorControlLine, RoundedCornerShape(T.radiusMd))
                    .selectable(on, role = Role.Tab) { ui.category = c }
                    .semantics(mergeDescendants = true) { contentDescription = "$label, $n" }
                    .padding(horizontal = T.space12),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space6),
            ) {
                val fg = if (on) T.colorOnAccent else T.colorText
                Icon(icon, null, Modifier.size(14.dp), tint = fg)
                Text(label, style = MaterialTheme.typography.labelLarge, color = fg)
                Text(n.toString(), style = Mono.style(T.fontSizeSm), color = if (on) T.colorOnAccent else T.colorMuted)
            }
        }
    }
}

@Composable
private fun ItemRow(s: Summary, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 64.dp).clickable(onClickLabel = "Open", onClick = onClick).padding(horizontal = T.space16, vertical = T.space8),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space12),
    ) {
        Glyph(s.name)
        Column(Modifier.weight(1f)) {
            Text(s.name, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (s.subtitle.isNotBlank()) {
                Text(s.subtitle, style = Mono.style(T.fontSizeSm), color = T.colorMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        if (s.favorite) Text("★", Modifier.semantics { contentDescription = "Favorite" }, color = T.colorAccent)
        if (s.hasTotp) {
            Text(
                "2FA",
                Modifier.border(1.dp, T.colorInfoLine, RoundedCornerShape(T.radiusSm)).padding(horizontal = T.space6, vertical = T.space2)
                    .semantics { contentDescription = "Has a one-time code" },
                style = Mono.style(T.fontSizeXs, T.fontWeightBold), color = T.colorInfo,
            )
        }
    }
    HorizontalDivider(Modifier.padding(start = 64.dp), color = T.colorLineSoft)
}

@Composable
private fun EmptyVault(ui: AppUi) {
    Column(
        Modifier.fillMaxSize().gridBackground().padding(T.space22),
        verticalArrangement = Arrangement.spacedBy(T.space14, Alignment.CenterVertically),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("Your vault is empty", Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)
        Text(
            "Add a login, card, note or API key, or bring your items over from another password manager.",
            Modifier.widthIn(max = 420.dp), style = MaterialTheme.typography.bodyMedium, color = T.colorMuted, textAlign = TextAlign.Center,
        )
        PButton("Import from another manager", { ui.go(Route.Settings) }, icon = PiryIcons.download)
    }
}

@Composable
private fun NoMatches(ui: AppUi, query: String) {
    val c = ui.category
    val text = when {
        query.isNotBlank() -> "No items match “${query.trim()}”."
        c == Category.Favorites -> "No favorites yet. Star an item to pin it here."
        c is Category.Kind -> "No ${SCHEMA.kinds.find { it.kind == c.kind }?.plural?.lowercase() ?: "items"} yet."
        else -> "Nothing here yet."
    }
    Box(Modifier.fillMaxSize().padding(T.space22), contentAlignment = Alignment.TopCenter) {
        Text(text, style = MaterialTheme.typography.bodyMedium, color = T.colorMuted, textAlign = TextAlign.Center)
    }
}
