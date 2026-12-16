package app.piry.ui

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import app.piry.SCHEMA
import app.piry.Vault
import app.piry.ui.theme.Mono
import java.io.ByteArrayOutputStream
import java.time.LocalDate
import app.piry.ui.theme.PiryTokens as T

private val FORMATS = listOf(
    "bitwarden_json" to "Bitwarden (.json, unencrypted)",
    "chrome_csv" to "Chrome (.csv)",
    "firefox_csv" to "Firefox (.csv)",
    "onepassword_csv" to "1Password (.csv)",
    "lastpass_csv" to "LastPass (.csv)",
)

/** Exports and backups bigger than this are refused rather than read into memory. */
private const val MAX_FILE_BYTES = 16L * 1024 * 1024
private const val MIN_BACKUP_PASSWORD = 12

private fun readText(ctx: Context, uri: Uri): String {
    val input = ctx.contentResolver.openInputStream(uri) ?: throw UserError("Could not open that file.")
    input.use {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = it.read(buf)
            if (n < 0) break
            total += n
            if (total > MAX_FILE_BYTES) throw UserError("That file is too large.")
            out.write(buf, 0, n)
        }
        return out.toString(Charsets.UTF_8.name())
    }
}

private fun writeText(ctx: Context, uri: Uri, text: String) {
    ctx.contentResolver.openOutputStream(uri, "wt")?.use { it.write(text.toByteArray()) } ?: throw UserError("Could not write that file.")
}

/** Settings, in desktop's order: locking, sync, import and backup, this device, erase. */
@Composable
fun SettingsScreen(ui: AppUi) {
    Column(Modifier.fillMaxSize()) {
        TopBar("Settings", { ui.go(Route.Vault) })
        Page {
            LockSection()
            BiometricSection(ui)
            PasswordSection(ui)
            Section("Copied secrets", "Piry clears the clipboard ${SCHEMA.defaults.clipboardClearSecs} seconds after you copy a secret, and when the vault locks, if the clipboard still holds what Piry put there.") {}
            SyncSection(ui)
            DataSection(ui)
            DeviceSection(ui)
            EraseSection(ui)
        }
    }
}

@Composable
private fun LockSection() {
    val choices = SCHEMA.defaults.autoLockChoicesSecs.map { it.toLong() }
    var secs by remember { mutableStateOf(Vault.autoLockSecs) }
    var screenOff by remember { mutableStateOf(Vault.lockOnScreenOff) }
    var background by remember { mutableStateOf(Vault.lockOnBackground) }
    Section("Lock after inactivity", "Piry locks and forgets the key when you stop using it. Currently ${duration(secs)}.") {
        Segmented(choices, secs, ::shortDuration, ::duration, { s ->
            Vault.setAutoLockSecs(s)
            secs = s
        })
    }
    Section("Also lock when") {
        SwitchRow("The screen turns off", screenOff, { on ->
            Vault.lockOnScreenOff = on
            screenOff = on
        })
        SwitchRow(
            "You switch to another app", background, { on ->
                Vault.lockOnBackground = on
                background = on
            },
            help = "Off by default, so copying a password into another app does not lock Piry.",
        )
    }
}

@Composable
private fun BiometricSection(ui: AppUi) {
    val ctx = LocalContext.current
    val available = remember { BiometricManager.from(ctx).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS }
    var on by remember { mutableStateOf(Vault.biometricEnabled) }
    Section("Biometric unlock", if (available) "The vault key is sealed by a key in this device's secure hardware that only opens with your fingerprint or face." else "Set up a strong fingerprint or face unlock in Android settings to use it here.") {
        SwitchRow("Unlock with biometrics", on, { want ->
            if (want) {
                val cipher = runCatching { Vault.biometricEncryptCipher() }.getOrNull()
                    ?: return@SwitchRow ui.notify("Could not set up biometric unlock.")
                ui.activity.biometric(cipher, "Turn on biometric unlock", ui::notify) { ok ->
                    runCatching { Vault.enableBiometric(ok) }.onFailure { ui.notify("Could not set up biometric unlock.") }
                    on = Vault.biometricEnabled
                }
            } else {
                Vault.disableBiometric()
                on = false
            }
        }, enabled = available || on)
    }
}

/** Change the master password of a local vault. The account key, recovery key and biometrics stay as they are. */
@Composable
private fun PasswordSection(ui: AppUi) {
    val idle = ui.busy == null
    var open by remember { mutableStateOf(false) }
    val current = remember { TextFieldState() }
    val np = remember { NewPassword() }
    var error by remember { mutableStateOf<String?>(null) }
    if (Vault.syncOn) {
        return Section("Master password", "With sync on, the master password belongs to your sync account. Changing it from Android is not supported yet.") {}
    }
    Section("Master password", "Your items and recovery key stay as they are.") {
        if (!open) return@Section PButton("Change master password…", { open = true }, enabled = idle)
        PSecretField(current, "Current master password", enabled = idle, imeAction = ImeAction.Next)
        NewPasswordFields(np, "New master password", SCHEMA.defaults.minPasswordChars.toInt(), enabled = idle)
        ErrorLine(error)
        Row(horizontalArrangement = Arrangement.spacedBy(T.space10)) {
            PButton("Cancel", {
                open = false
                current.clearText()
                np.clear()
                error = null
            }, Modifier.weight(1f), enabled = idle)
            PButton("Change", {
                error = null
                val old = current.text.toString()
                val new = np.value
                ui.run("Changing master password…", wrongKey = "Wrong master password.", onError = { error = it }, work = { Vault.changePassword(old, new) }) {
                    open = false
                    current.clearText()
                    np.clear()
                    ui.notify("Master password changed.")
                }
            }, Modifier.weight(1f), tone = Tone.Primary, enabled = idle && np.ready && current.text.isNotEmpty())
        }
    }
}

@Composable
private fun SyncSection(ui: AppUi) {
    var syncOn by remember { mutableStateOf(Vault.syncOn) }
    var confirmOff by remember { mutableStateOf(false) }
    val idle = ui.busy == null
    Section("Sync") {
        if (syncOn) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space8)) {
                Dot(DotKind.Ok)
                Text("On. Signed in as ${Vault.email} on ${Vault.server}.", style = MaterialTheme.typography.bodyMedium)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(T.space10)) {
                PButton("Sync now", ui::syncNow, Modifier.weight(1f), icon = PiryIcons.sync, enabled = idle && ui.sync != SyncStatus.Busy)
                PButton("Turn off sync", { confirmOff = true }, Modifier.weight(1f), enabled = idle)
            }
        } else {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space8)) {
                Dot(DotKind.Off)
                Text("Off. This vault exists only on this device.", style = MaterialTheme.typography.bodyMedium)
            }
            PButton("Turn on sync", { ui.go(Route.TurnOnSync) }, icon = PiryIcons.sync, enabled = idle)
        }
    }
    if (confirmOff) {
        ConfirmDialog(
            "Turn off sync?", "Turn off sync", enabled = idle,
            onDismiss = { confirmOff = false },
            onConfirm = {
                ui.run("Turning off sync…", work = { Vault.disableSync() }) {
                    confirmOff = false
                    syncOn = Vault.syncOn
                    ui.changed()
                    ui.notify("Sync is off.")
                }
            },
        ) {
            Text("This device signs out and keeps its copy of the vault. Your other devices and the sync account are not changed.", style = MaterialTheme.typography.bodyMedium)
        }
    }
}

/** Turn on sync from Settings: a new account holding this vault, or an existing one. */
@Composable
fun TurnOnSyncScreen(ui: AppUi) {
    SyncForm(
        ui,
        title = "Turn on sync",
        lede = "Your vault stays encrypted. The server stores only ciphertext and cannot read your items.",
        onBack = { ui.go(Route.Settings) },
        createAccount = true,
    )
}

@Composable
private fun DataSection(ui: AppUi) {
    val ctx = LocalContext.current
    val idle = ui.busy == null
    var format by remember { mutableStateOf(FORMATS.first().first) }
    val backupPw = remember { TextFieldState() }
    val backupPw2 = remember { TextFieldState() }
    val restorePw = remember { TextFieldState() }
    var exporting by remember { mutableStateOf(false) }
    val exportPw = remember { TextFieldState() }
    var exportError by remember { mutableStateOf<String?>(null) }

    val importer = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val f = format
        ui.run("Importing…", work = { Vault.edit { c -> c.importItems(f, readText(ctx, uri)) } }) { n ->
            ui.changed()
            ui.notify("Imported ${plural(n.toLong(), "item")}.")
            ui.syncNow()
        }
    }
    val backup = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val pw = backupPw.text.toString()
        ui.run("Encrypting…", work = { writeText(ctx, uri, Vault.open().createBackup(pw)) }) {
            backupPw.clearText()
            backupPw2.clearText()
            ui.notify("Backup saved.")
        }
    }
    val restore = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val pw = restorePw.text.toString()
        ui.run("Restoring…", wrongKey = "Wrong backup password.", work = { Vault.edit { c -> c.restoreBackup(readText(ctx, uri), pw) } }) { n ->
            restorePw.clearText()
            ui.changed()
            ui.notify("Restored ${plural(n.toLong(), "item")}.")
            ui.syncNow()
        }
    }
    val export = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        ui.run("Exporting…", work = { writeText(ctx, uri, Vault.open().exportBitwarden()) }) {
            ui.notify("Exported. Delete the file once it is imported elsewhere.")
        }
    }

    // The system file picker sends Piry to the background on purpose; MainActivity.onResume lifts the hold.
    fun <I> pick(launch: (I) -> Unit, input: I) {
        Vault.holdBackgroundLock = true
        launch(input)
    }

    val backupReady = backupPw.text.length >= MIN_BACKUP_PASSWORD && backupPw.text.toString() == backupPw2.text.toString()

    Section("Import from another manager", "Imported items are added; nothing is overwritten. Delete the export file afterwards: it holds your passwords in plain text.") {
        Column(Modifier.selectableGroup()) {
            FORMATS.forEach { (key, label) ->
                Row(
                    Modifier.fillMaxWidth().heightIn(min = T.sizeTouch).selectable(format == key, enabled = idle, role = Role.RadioButton) { format = key },
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(T.space8),
                ) {
                    RadioButton(format == key, null, enabled = idle, colors = RadioButtonDefaults.colors(selectedColor = T.colorAccent, unselectedColor = T.colorControlLine))
                    Text(label, style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        PButton("Choose export file", { pick(importer::launch, arrayOf("*/*")) }, icon = PiryIcons.download, enabled = idle)
    }
    Section("Encrypted backup", "A backup has its own password, so you can keep it apart from your master password. Without it the backup cannot be opened.") {
        PSecretField(backupPw, "Backup password", hint = "$MIN_BACKUP_PASSWORD or more characters.", enabled = idle, imeAction = ImeAction.Next)
        PSecretField(
            backupPw2, "Repeat backup password", enabled = idle, imeAction = ImeAction.Done,
            error = if (backupPw2.text.isNotEmpty() && backupPw2.text.length >= backupPw.text.length && backupPw.text.toString() != backupPw2.text.toString()) "Passwords do not match." else null,
        )
        PButton("Save backup file", { pick(backup::launch, "piry-backup-${LocalDate.now()}.json") }, icon = PiryIcons.upload, enabled = idle && backupReady)
    }
    Section("Restore a backup", "Restored items are added next to the ones you have.") {
        PSecretField(restorePw, "Backup password", enabled = idle, imeAction = ImeAction.Done)
        PButton("Choose backup file", { pick(restore::launch, arrayOf("*/*")) }, icon = PiryIcons.folder, enabled = idle && restorePw.text.isNotEmpty())
    }
    Section("Plaintext export", "Bitwarden-compatible JSON with every password readable. Only for moving to another manager.") {
        PButton("Export plaintext…", { exporting = true }, icon = PiryIcons.warn, enabled = idle)
    }

    if (exporting) {
        val close = {
            exporting = false
            exportPw.clearText()
            exportError = null
        }
        ConfirmDialog(
            "Export every password in plain text?", "Export plaintext", danger = true, enabled = idle && exportPw.text.isNotEmpty(),
            onDismiss = close,
            onConfirm = {
                val pw = exportPw.text.toString()
                ui.run("Checking…", wrongKey = "Wrong master password.", onError = { exportError = it }, work = { Vault.checkPassword(pw) }) {
                    close()
                    pick(export::launch, "piry-export-PLAINTEXT-${LocalDate.now()}.json")
                }
            },
        ) {
            Text("The file can be read by anyone who gets it. Delete it as soon as you have imported it elsewhere.", style = MaterialTheme.typography.bodyMedium)
            PSecretField(exportPw, "Master password", error = exportError, enabled = idle)
        }
    }
}

@Composable
private fun DeviceSection(ui: AppUi) {
    val fingerprint = remember { runCatching { Vault.open().ownFingerprint() }.getOrNull() }
    Section("This device", "Your key fingerprint. Compare it with someone before sharing with them.") {
        fingerprint?.let { Text(it, style = Mono.style(T.fontSizeMd).copy(letterSpacing = T.fontTrackingCode)) }
        if (ui.version.isNotEmpty()) Text("Piry ${ui.version}", style = Mono.style(T.fontSizeSm), color = T.colorFaint)
    }
}

/** Erase sits behind a guard, then asks for the master password. */
@Composable
private fun EraseSection(ui: AppUi) {
    var lifted by remember { mutableStateOf(false) }
    var asking by remember { mutableStateOf(false) }
    val password = remember { TextFieldState() }
    var error by remember { mutableStateOf<String?>(null) }
    val idle = ui.busy == null
    val syncOn = Vault.syncOn
    Section("Erase vault from this device", if (syncOn) "The sync account keeps your items." else "Sync is off, so no other copy exists. Save an encrypted backup first.") {
        Column(Modifier.fillMaxWidth().border(1.dp, T.colorDangerLine).background(T.colorDangerBg).padding(T.space12), verticalArrangement = Arrangement.spacedBy(T.space10)) {
            Box(
                Modifier.fillMaxWidth().heightIn(min = T.sizeTouch).hazard()
                    .clickable(role = Role.Button, onClickLabel = if (lifted) "Lower guard" else "Lift guard") { lifted = !lifted },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    if (lifted) "Lower guard" else "Lift guard",
                    Modifier.background(T.colorHazardDark).padding(horizontal = T.space10, vertical = T.space4),
                    style = Mono.style(T.fontSizeSm, T.fontWeightBold), color = T.colorAccent,
                )
            }
            if (lifted) PButton("Erase vault…", { asking = true }, Modifier.fillMaxWidth(), tone = Tone.Danger, icon = PiryIcons.trash, enabled = idle)
        }
    }
    if (asking) {
        val close = {
            asking = false
            password.clearText()
            error = null
        }
        ConfirmDialog(
            "Erase this vault from this device?", "Erase vault", danger = true, enabled = idle && password.text.isNotEmpty(),
            onDismiss = close,
            onConfirm = {
                val pw = password.text.toString()
                ui.run(
                    "Erasing…", wrongKey = "Wrong master password.", onError = { error = it },
                    work = {
                        Vault.checkPassword(pw)
                        Vault.erase()
                    },
                ) {
                    close()
                    ui.go(Route.Welcome)
                    ui.notify("The vault was erased from this device.")
                }
            },
        ) {
            Text(
                if (syncOn) "Your items stay in your sync account. This device signs out and forgets the vault."
                else "Sync is off, so this is the only copy. Every item is deleted for good. Save an encrypted backup first if you may need them.",
                style = MaterialTheme.typography.bodyMedium,
            )
            PSecretField(password, "Master password", error = error, enabled = idle)
        }
    }
}

/** Amber and black hazard stripes, like desktop's guard cover. */
private fun Modifier.hazard(): Modifier = drawBehind {
    drawRect(T.colorHazardDark)
    val step = 14.dp.toPx()
    var x = -size.height
    while (x < size.width) {
        drawLine(T.colorAccent, Offset(x, size.height), Offset(x + size.height, 0f), step / 2)
        x += step
    }
}
