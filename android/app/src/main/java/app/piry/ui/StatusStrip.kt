package app.piry.ui

import android.os.SystemClock
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.piry.Clipboard
import app.piry.Vault
import app.piry.ui.theme.Mono
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date
import app.piry.ui.theme.PiryTokens as T

/** Elapsed-realtime clock that ticks once a second while composed. */
@Composable
private fun rememberTicker(): Long {
    var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1_000 - now % 1_000)
            now = SystemClock.elapsedRealtime()
        }
    }
    return now
}

/**
 * The persistent strip, as on desktop: lock state, where the vault lives, sync, the
 * auto-lock countdown and Lock now. While a copied secret waits to be cleared, an amber
 * row under it counts down.
 */
@Composable
fun StatusStrip(ui: AppUi, route: Route) {
    val now = rememberTicker()
    Column(Modifier.fillMaxWidth().background(T.colorWell)) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = T.sizeTouch).padding(start = T.space12, end = T.space4),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(T.space12),
        ) {
            Text("PIRY", style = Mono.style(T.fontSizeMd, T.fontWeightBold).copy(letterSpacing = T.fontTrackingBrand), color = T.colorAccent)
            when (route.state) {
                VaultState.None -> {
                    Cell(DotKind.Off, if (route == Route.SignIn) "Sign in" else "New vault")
                    Spacer(Modifier.weight(1f))
                    Text("Nothing leaves this device", Modifier.padding(end = T.space8), style = Mono.style(T.fontSizeSm), color = T.colorFaint, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                VaultState.Locked -> {
                    Cell(DotKind.Off, "Vault locked")
                    Spacer(Modifier.weight(1f))
                    Text(
                        if (Vault.syncOn) "Synced" else "On this device", Modifier.padding(end = T.space8),
                        style = Mono.style(T.fontSizeSm), color = T.colorFaint, maxLines = 1,
                    )
                }
                VaultState.Open -> {
                    // The left cells take what is left, so the countdown and Lock always fit.
                    Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space12)) {
                        Cell(DotKind.Ok, "Unlocked")
                        SyncCell(ui.sync, Vault.syncOn)
                    }
                    AutoLockCell(now)
                    LockButton(ui::lockNow)
                }
            }
        }
        val clip = Clipboard.copied
        if (clip != null && route.state == VaultState.Open) {
            val left = ((clip.untilMs - now + 999) / 1_000).coerceAtLeast(0)
            Row(
                Modifier.fillMaxWidth().background(T.colorWarnBg).padding(horizontal = T.space12, vertical = T.space6)
                    .semantics(mergeDescendants = true) { contentDescription = "${clip.label} on the clipboard, clears in $left seconds" },
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(T.space8),
            ) {
                Dot(DotKind.Warn)
                Text("${clip.label} on clipboard, clears in ${left}s", style = Mono.style(T.fontSizeSm), color = T.colorWarnText, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        HorizontalDivider(color = T.colorLine)
    }
}

@Composable
private fun Cell(dot: DotKind, text: String, pulse: Boolean = false, color: Color = T.colorText) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space6)) {
        Dot(dot, pulse)
        Text(text, style = Mono.style(T.fontSizeSm), color = color, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun SyncCell(sync: SyncStatus, syncOn: Boolean) {
    if (!syncOn) return Cell(DotKind.Off, "Local", color = T.colorMuted)
    when (sync) {
        SyncStatus.Idle -> Cell(DotKind.Off, "Sync", color = T.colorMuted)
        SyncStatus.Busy -> Cell(DotKind.Warn, "Syncing", pulse = true)
        is SyncStatus.Done -> Cell(DotKind.Ok, "Synced ${DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(sync.atMillis))}")
        is SyncStatus.Failed -> Row(Modifier.semantics(mergeDescendants = true) { contentDescription = "Sync failed: ${sync.reason}" }) {
            Cell(DotKind.Bad, "Sync failed", color = T.colorBad)
        }
    }
}

@Composable
private fun AutoLockCell(now: Long) {
    val left = (Vault.autoLockRemainingMs(now) + 999) / 1_000
    LaunchedEffect(left <= 0) { if (left <= 0) Vault.checkAutoLock() }
    Text(
        clock(left), Modifier.semantics { contentDescription = "Locks in ${duration(left)} without use" },
        style = Mono.style(T.fontSizeSm), color = if (left <= 30) T.colorAccent else T.colorMuted,
    )
}

@Composable
private fun LockButton(onClick: () -> Unit) {
    Row(
        Modifier
            .heightIn(min = T.sizeTouch)
            .clickable(role = Role.Button, onClickLabel = "Lock now", onClick = onClick)
            .padding(horizontal = T.space10)
            .semantics(mergeDescendants = true) { contentDescription = "Lock now" },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(PiryIcons.lock, null, Modifier.size(16.dp), tint = T.colorAccent)
        Spacer(Modifier.width(T.space6))
        Text("Lock", style = Mono.style(T.fontSizeSm, T.fontWeightBold), color = T.colorAccent)
    }
}
