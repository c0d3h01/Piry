package app.piry

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import uniffi.piry_ffi.Summary
import uniffi.piry_ffi.generatePassword
import uniffi.piry_ffi.totp
import javax.crypto.Cipher

sealed interface Screen {
    data object Setup : Screen
    data object Locked : Screen
    data object Recover : Screen
    data class SyncSetup(val firstRun: Boolean) : Screen
    data object List : Screen
    data class Detail(val id: String) : Screen
    data class Edit(val id: String?, val kind: String) : Screen
    data object Settings : Screen
}

class MainActivity : FragmentActivity() {
    private var screen by mutableStateOf<Screen>(Screen.Setup)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots or recents thumbnails of the vault.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContent { MaterialTheme { Surface(Modifier.fillMaxSize()) { App() } } }
    }

    override fun onResume() {
        super.onResume()
        Vault.checkAutoLock()
        screen = when {
            !Vault.isSetUp -> if (screen is Screen.SyncSetup) screen else Screen.Setup
            !Vault.isUnlocked -> if (screen == Screen.Recover) screen else Screen.Locked
            screen == Screen.Setup || screen == Screen.Locked || screen == Screen.Recover -> Screen.List
            else -> screen
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        Vault.touch()
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    /** Copy as sensitive (hidden from clipboard previews) and clear after 30 s. */
    fun copy(label: String, value: String) {
        val cm = getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText(label, value).apply {
            description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        }
        cm.setPrimaryClip(clip)
        Handler(Looper.getMainLooper()).postDelayed({ runCatching { cm.clearPrimaryClip() } }, 30_000)
        toast("$label copied")
    }

    fun biometric(cipher: Cipher, title: String, onOk: (Cipher) -> Unit) {
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                result.cryptoObject?.cipher?.let(onOk)
            }
            override fun onAuthenticationError(code: Int, msg: CharSequence) = toast(msg.toString())
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setNegativeButtonText("Use password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    /** Run blocking work off the main thread and show a short error on failure (never secret values). */
    private suspend fun <T> work(block: () -> T): T? = try {
        withContext(Dispatchers.IO) { block() }
    } catch (e: Api.HttpException) {
        toast(e.code.ifEmpty { "Server error ${e.status}" }); null
    } catch (e: uniffi.piry_ffi.PiryException) {
        toast(e.message ?: "Error"); null
    } catch (e: java.io.IOException) {
        toast("Network error"); null
    } catch (e: IllegalStateException) {
        toast(e.message ?: "Error"); null
    }

    @Composable
    fun App() {
        val scope = rememberCoroutineScope()
        var busy by remember { mutableStateOf(false) }
        fun run(block: () -> Unit, then: () -> Unit = {}) = scope.launch {
            busy = true
            if (work(block) != null) then()
            busy = false
        }
        Box(Modifier.fillMaxSize().systemBarsPadding().imePadding()) {
            when (val s = screen) {
                Screen.Setup -> SetupScreen(::run)
                Screen.Locked -> LockedScreen(::run)
                Screen.Recover -> RecoverScreen(::run)
                is Screen.SyncSetup -> SyncSetupScreen(s.firstRun, ::run)
                Screen.List -> ListScreen(::run)
                is Screen.Detail -> DetailScreen(s.id)
                is Screen.Edit -> EditScreen(s.id, s.kind)
                Screen.Settings -> SettingsScreen(::run)
            }
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth().align(androidx.compose.ui.Alignment.TopCenter))
        }
    }

    @Composable
    fun RecoveryKeyDialog(rk: String, text: String, onDone: () -> Unit) {
        AlertDialog(
            onDismissRequest = {},
            title = { Text("Save your recovery key") },
            text = { Text("$text\n\n$rk") },
            confirmButton = { TextButton(onDone) { Text("I saved it") } },
        )
    }

    /** First run: create a vault on this device. No account or server is needed. */
    @Composable
    fun SetupScreen(run: (() -> Unit, () -> Unit) -> Any) {
        var password by remember { mutableStateOf("") }
        var repeat by remember { mutableStateOf("") }
        var recovery by remember { mutableStateOf<String?>(null) }
        Column(Modifier.padding(24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Piry", style = MaterialTheme.typography.headlineLarge)
            Text("Your vault is stored encrypted on this device. No account is needed. You can turn on sync later in Settings.")
            PasswordField(password, { password = it }, "Master password")
            PasswordField(repeat, { repeat = it }, "Repeat master password")
            Text("At least 12 characters. Nobody can reset it for you.", style = MaterialTheme.typography.bodySmall)
            Button({
                if (password != repeat) toast("Passwords do not match")
                else {
                    var rk = ""
                    run({ rk = Vault.create(password) }) { password = ""; repeat = ""; recovery = rk }
                }
            }) { Text("Create vault") }
            TextButton({ screen = Screen.SyncSetup(firstRun = true) }) { Text("I already use Piry sync") }
        }
        recovery?.let { rk ->
            RecoveryKeyDialog(rk, "This is the only way back in if you forget your master password. Write it down and keep it offline. It will not be shown again.") {
                recovery = null; screen = Screen.List
            }
        }
    }

    @Composable
    fun LockedScreen(run: (() -> Unit, () -> Unit) -> Any) {
        var password by remember { mutableStateOf("") }
        fun bio() = Vault.biometricDecryptCipher()?.let { c ->
            biometric(c, "Unlock Piry") { ok -> run({ Vault.unlockWithBiometric(ok) }) { screen = Screen.List } }
        }
        LaunchedEffect(Unit) { if (Vault.biometricEnabled) bio() }
        Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Piry is locked", style = MaterialTheme.typography.headlineSmall)
            Text(if (Vault.syncOn) "Synced as ${Vault.email}" else "Local vault")
            PasswordField(password, { password = it }, "Master password")
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button({ run({ Vault.unlockWithPassword(password) }) { password = ""; screen = Screen.List } }) { Text("Unlock") }
                if (Vault.biometricEnabled) OutlinedButton({ bio() }) { Text("Biometrics") }
            }
            if (Vault.canRecover && !Vault.syncOn) TextButton({ screen = Screen.Recover }) { Text("Forgot password?") }
        }
    }

    @Composable
    fun RecoverScreen(run: (() -> Unit, () -> Unit) -> Any) {
        BackHandler { screen = Screen.Locked }
        var rk by remember { mutableStateOf("") }
        var password by remember { mutableStateOf("") }
        var repeat by remember { mutableStateOf("") }
        Column(Modifier.padding(24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Reset master password", style = MaterialTheme.typography.headlineSmall)
            OutlinedTextField(rk, { rk = it }, label = { Text("Recovery key") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false))
            PasswordField(password, { password = it }, "New master password")
            PasswordField(repeat, { repeat = it }, "Repeat new master password")
            Button({
                if (password != repeat) toast("Passwords do not match")
                else run({ Vault.recover(rk, password) }) { rk = ""; password = ""; repeat = ""; toast("Master password changed"); screen = Screen.List }
            }) { Text("Reset") }
            TextButton({ screen = Screen.Locked }) { Text("Back") }
        }
    }

    /** Opt-in sync: create a sync account for this vault, or sign in to an existing one. */
    @Composable
    fun SyncSetupScreen(firstRun: Boolean, run: (() -> Unit, () -> Unit) -> Any) {
        val back = { screen = if (firstRun) Screen.Setup else Screen.Settings }
        BackHandler { back() }
        var server by remember { mutableStateOf("https://") }
        var email by remember { mutableStateOf("") }
        var password by remember { mutableStateOf("") }
        var recovery by remember { mutableStateOf<String?>(null) }
        Column(Modifier.padding(24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(if (firstRun) "Sign in to Piry sync" else "Turn on sync", style = MaterialTheme.typography.headlineSmall)
            Text(
                if (firstRun) "Your vault is downloaded and kept on this device, and stays in sync with your other devices."
                else "Sync keeps this vault on your other devices. The server only stores encrypted data. Signing in to an existing account adds this vault's items to it, and that account's master password is used from then on.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedTextField(server, { server = it }, label = { Text("Server URL") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(email, { email = it }, label = { Text("Email") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email))
            PasswordField(password, { password = it }, if (firstRun) "Master password" else "Current master password")
            Button({
                var n = 0
                run({ n = Vault.enableSyncExisting(server, email, password) }) {
                    password = ""
                    toast(if (n > 0) "Sync on. $n local item(s) added to your account." else "Sync on")
                    screen = Screen.List
                }
            }) { Text("Sign in to existing account") }
            if (!firstRun) OutlinedButton({
                var rk = ""
                run({ rk = Vault.enableSyncNew(server, email, password) }) { password = ""; recovery = rk }
            }) { Text("Create sync account") }
            TextButton({ back() }) { Text("Back") }
        }
        recovery?.let { rk ->
            RecoveryKeyDialog(rk, "Sync is on. This new recovery key replaces the old one, which no longer works. Write it down and keep it offline. It will not be shown again.") {
                recovery = null; screen = Screen.List
            }
        }
    }

    @Composable
    fun ListScreen(run: (() -> Unit, () -> Unit) -> Any) {
        var query by remember { mutableStateOf("") }
        var items by remember { mutableStateOf(Vault.client?.summaries() ?: emptyList()) }
        var addMenu by remember { mutableStateOf(false) }
        fun refresh() { items = Vault.client?.summaries() ?: emptyList() }
        LaunchedEffect(Unit) { if (Vault.syncOn) run({ Vault.sync() }) { refresh() } }
        Scaffold(
            topBar = {
                Row(Modifier.padding(12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(query, { query = it }, placeholder = { Text("Search") }, singleLine = true, modifier = Modifier.weight(1f))
                    if (Vault.syncOn) TextButton({ run({ Vault.sync() }) { refresh() } }) { Text("Sync") }
                    TextButton({ screen = Screen.Settings }) { Text("⋮") }
                }
            },
            floatingActionButton = {
                Box {
                    FloatingActionButton({ addMenu = true }) { Text("+") }
                    DropdownMenu(addMenu, { addMenu = false }) {
                        listOf("login", "password", "card", "identity", "note", "api_key").forEach { k ->
                            DropdownMenuItem({ Text(kindLabel(k)) }, { addMenu = false; screen = Screen.Edit(null, k) })
                        }
                    }
                }
            },
        ) { pad ->
            val shown = items.filter { query.isBlank() || it.name.contains(query, true) || it.subtitle.contains(query, true) }
            LazyColumn(Modifier.padding(pad)) {
                items(shown, key = Summary::id) { s ->
                    ListItem(
                        headlineContent = { Text((if (s.favorite) "★ " else "") + s.name) },
                        supportingContent = { Text(listOf(kindLabel(s.kind), s.subtitle).filter(String::isNotBlank).joinToString(" · ")) },
                        trailingContent = { if (s.shareId != null) Text("shared") },
                        modifier = Modifier.clickable { screen = Screen.Detail(s.id) },
                    )
                }
            }
        }
    }

    @Composable
    fun DetailScreen(id: String) {
        BackHandler { screen = Screen.List }
        val item = remember(id) { runCatching { JSONObject(Vault.client!!.getJson(id)) }.getOrNull() } ?: run { screen = Screen.List; return }
        val kind = item.getString("type")
        Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row { TextButton({ screen = Screen.List }) { Text("← Back") }; Spacer(Modifier.weight(1f)); TextButton({ screen = Screen.Edit(id, kind) }) { Text("Edit") } }
            Text(item.getString("name"), style = MaterialTheme.typography.headlineSmall)
            val sub = item.optJSONObject(kind)
            if (sub != null) for (key in sub.keys()) {
                val v = sub.get(key)
                if (key == "totp" && v is String && v.isNotBlank()) TotpRow(v)
                else if (v is JSONArray) for (i in 0 until v.length()) FieldRow(key, v.getString(i), false)
                else FieldRow(key, v.toString(), key in SECRET_KEYS)
            }
            val fields = item.optJSONArray("fields")
            if (fields != null) for (i in 0 until fields.length()) fields.getJSONObject(i).let { FieldRow(it.getString("name"), it.getString("value"), it.optBoolean("hidden")) }
            if (item.optString("notes").isNotBlank()) FieldRow("notes", item.getString("notes"), kind == "note")
            Spacer(Modifier.height(24.dp))
            OutlinedButton({
                Vault.client!!.delete(id); Vault.save(); screen = Screen.List
            }) { Text("Delete") }
        }
    }

    @Composable
    fun FieldRow(label: String, value: String, secret: Boolean) {
        var reveal by remember { mutableStateOf(false) }
        Row(Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f)) {
                Text(label.replace('_', ' '), style = MaterialTheme.typography.labelSmall)
                Text(if (secret && !reveal) "••••••••" else value)
            }
            if (secret) TextButton({ reveal = !reveal }) { Text(if (reveal) "Hide" else "Show") }
            TextButton({ copy(label, value) }) { Text("Copy") }
        }
    }

    @Composable
    fun TotpRow(uri: String) {
        var now by remember { mutableStateOf(System.currentTimeMillis() / 1000) }
        LaunchedEffect(uri) { while (true) { delay(1000); now = System.currentTimeMillis() / 1000 } }
        val code = remember(uri, now) { runCatching { totp(uri, now.toULong()) }.getOrNull() }
        if (code == null) FieldRow("totp", "invalid TOTP secret", false)
        else FieldRow("one-time code (${code.remaining}s)", code.code, false)
    }

    @Composable
    fun EditScreen(id: String?, kind: String) {
        BackHandler { screen = if (id != null) Screen.Detail(id) else Screen.List }
        val original = remember(id) { id?.let { JSONObject(Vault.client!!.getJson(it)) } ?: JSONObject().put("type", kind).put("name", "") }
        val sub = original.optJSONObject(kind) ?: JSONObject()
        var name by remember { mutableStateOf(original.optString("name")) }
        var notes by remember { mutableStateOf(original.optString("notes")) }
        var favorite by remember { mutableStateOf(original.optBoolean("favorite")) }
        val fieldNames = EDIT_FIELDS[kind] ?: emptyList()
        val values = remember { mutableStateMapOf<String, String>().apply {
            fieldNames.forEach { f -> put(f, if (f == "uris") sub.optJSONArray("uris")?.let { a -> (0 until a.length()).joinToString("\n") { a.getString(it) } } ?: "" else sub.optString(f)) }
        } }
        Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(if (id == null) "New ${kindLabel(kind)}" else "Edit", style = MaterialTheme.typography.headlineSmall)
            OutlinedTextField(name, { name = it }, label = { Text("Name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            fieldNames.forEach { f ->
                if (f in SECRET_KEYS) {
                    PasswordField(values[f] ?: "", { values[f] = it }, f.replace('_', ' '))
                    if (f == "password" || f == "secret") TextButton({ values[f] = generatePassword(20u, true) }) { Text("Generate") }
                } else {
                    OutlinedTextField(values[f] ?: "", { values[f] = it }, label = { Text(if (f == "uris") "Websites (one per line)" else f.replace('_', ' ')) },
                        singleLine = f != "uris", modifier = Modifier.fillMaxWidth())
                }
            }
            OutlinedTextField(notes, { notes = it }, label = { Text("Notes") }, modifier = Modifier.fillMaxWidth().heightIn(min = 96.dp))
            Row { Checkbox(favorite, { favorite = it }); Text("Favorite", Modifier.padding(top = 12.dp)) }
            Button({
                // Start from the original JSON so fields this form does not show are kept.
                val out = JSONObject(original.toString()).put("name", name.ifBlank { "Untitled" }).put("notes", notes).put("favorite", favorite)
                if (fieldNames.isNotEmpty()) {
                    val s = out.optJSONObject(kind) ?: JSONObject()
                    fieldNames.forEach { f ->
                        val v = values[f] ?: ""
                        if (f == "uris") s.put(f, JSONArray(v.lines().map(String::trim).filter(String::isNotEmpty))) else s.put(f, v)
                    }
                    out.put(kind, s)
                }
                val newId = Vault.client!!.upsertJson(id, null, out.toString())
                Vault.save()
                screen = Screen.Detail(newId)
            }) { Text("Save") }
        }
    }

    @Composable
    fun SettingsScreen(run: (() -> Unit, () -> Unit) -> Any) {
        BackHandler { screen = Screen.List }
        var bio by remember { mutableStateOf(Vault.biometricEnabled) }
        var syncOn by remember { mutableStateOf(Vault.syncOn) }
        var confirmErase by remember { mutableStateOf(false) }
        val canBio = BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
        Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            TextButton({ screen = Screen.List }) { Text("← Back") }
            Text("Your key fingerprint: ${Vault.client?.ownFingerprint()}", style = MaterialTheme.typography.bodySmall)
            Row {
                Text("Unlock with biometrics", Modifier.weight(1f).padding(top = 12.dp))
                Switch(bio, { on ->
                    if (on) biometric(Vault.biometricEncryptCipher(), "Enable biometric unlock") { c -> Vault.enableBiometric(c); bio = true }
                    else { Vault.disableBiometric(); bio = false }
                }, enabled = canBio)
            }
            Button({ Vault.lock(); screen = Screen.Locked }) { Text("Lock now") }

            Text("Sync", style = MaterialTheme.typography.titleMedium)
            if (syncOn) {
                Text("On. Signed in as ${Vault.email}.")
                OutlinedButton({ run({ Vault.disableSync() }) { syncOn = false; toast("Sync off. Your vault stays on this device.") } }) { Text("Turn off sync") }
            } else {
                Text("Off. Your vault is only on this device.")
                Button({ screen = Screen.SyncSetup(firstRun = false) }) { Text("Turn on sync") }
            }

            Text("This device", style = MaterialTheme.typography.titleMedium)
            OutlinedButton({ confirmErase = true }) { Text("Erase vault from this device") }
        }
        if (confirmErase) AlertDialog(
            onDismissRequest = { confirmErase = false },
            title = { Text("Erase vault?") },
            text = { Text(if (syncOn) "The copy on this device is deleted. Your synced account is kept." else "Sync is off, so no other copy exists. Your items are gone for good unless you have a backup.") },
            confirmButton = { TextButton({ confirmErase = false; run({ Vault.erase() }) { screen = Screen.Setup } }) { Text("Erase") } },
            dismissButton = { TextButton({ confirmErase = false }) { Text("Cancel") } },
        )
    }

    @Composable
    fun PasswordField(value: String, onChange: (String) -> Unit, label: String) {
        OutlinedTextField(value, onChange, label = { Text(label) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false))
    }

    companion object {
        val SECRET_KEYS = setOf("password", "secret", "number", "code", "totp")
        val EDIT_FIELDS = mapOf(
            "login" to listOf("username", "password", "uris", "totp"),
            "password" to listOf("secret"),
            "card" to listOf("cardholder", "number", "brand", "exp_month", "exp_year", "code"),
            "identity" to listOf("title", "first_name", "last_name", "email", "phone", "address", "city", "postal_code", "country"),
            "api_key" to listOf("key", "secret", "endpoint"),
            "note" to emptyList(),
        )
        fun kindLabel(k: String) = when (k) {
            "login" -> "Login"; "password" -> "Password"; "card" -> "Card"; "identity" -> "Identity"
            "note" -> "Secure note"; "api_key" -> "API key"; else -> k
        }
    }
}
