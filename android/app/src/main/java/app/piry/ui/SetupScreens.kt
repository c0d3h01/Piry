package app.piry.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.piry.SCHEMA
import app.piry.Vault
import app.piry.ui.theme.Mono
import kotlinx.coroutines.delay
import app.piry.ui.theme.PiryTokens as T

private val CREATE_STEPS = listOf("Master password", "Recovery key", "Done")
private val SYNC_STEPS = listOf("Sync account", "Recovery key", "Done")

/** First run: create a local vault (docs/decisions.md D26), or sign in to sync instead. */
@Composable
fun WelcomeScreen(ui: AppUi) {
    val np = remember { NewPassword() }
    val idle = ui.busy == null
    var error by remember { mutableStateOf<String?>(null) }
    val create = {
        if (np.ready && idle) {
            error = null
            val password = np.value
            ui.run("Creating vault…", onError = { error = it }, work = { Vault.create(password) }) { key ->
                np.clear()
                ui.go(Route.RecoveryKey(key, afterSync = false))
            }
        }
    }
    Page(Modifier.gridBackground()) {
        Steps(CREATE_STEPS, 0)
        Title("Create your vault")
        Lede("Piry keeps your vault encrypted on this device. No account is needed. You can turn on sync later in Settings.")
        NewPasswordFields(np, "Master password", SCHEMA.defaults.minPasswordChars.toInt(), enabled = idle)
        ErrorLine(error)
        PButton("Create vault", create, Modifier.fillMaxWidth(), tone = Tone.Primary, enabled = np.ready && idle)
        Fine("A long phrase of four or more uncommon words is strong and easy to type. The key is derived with Argon2id, so creating and unlocking take about a second.")
        LinkButton("I already use Piry sync", { ui.go(Route.SignIn) }, enabled = idle)
    }
}

/** First run with an existing sync account: download the vault and keep it in sync. */
@Composable
fun SignInScreen(ui: AppUi) {
    SyncForm(
        ui,
        title = "Sign in to Piry sync",
        lede = "Your vault is downloaded, kept encrypted on this device, and stays in sync with your other devices.",
        onBack = { ui.go(Route.Welcome) },
        createAccount = false,
    )
}

/**
 * The server, email and password form for turning on sync. On first run it can only
 * sign in; from Settings it can also create an account holding this vault.
 */
@Composable
fun SyncForm(ui: AppUi, title: String, lede: String, onBack: () -> Unit, createAccount: Boolean) {
    val server = remember { TextFieldState() }
    val email = remember { TextFieldState() }
    val password = remember { TextFieldState() }
    var serverError by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val idle = ui.busy == null
    val filled = server.text.isNotBlank() && email.text.isNotBlank() && password.text.isNotEmpty()

    fun submit(existing: Boolean) {
        if (!filled || !idle) return
        val (url, problem) = ui.server(server.text.toString())
        serverError = problem
        if (url == null) return
        error = null
        val mail = email.text.toString().trim()
        val pw = password.text.toString()
        if (existing) {
            ui.run("Signing in…", onError = { error = it }, work = { Vault.enableSyncExisting(url, mail, pw) }) { n ->
                password.clearText()
                ui.changed()
                ui.notify(if (n > 0) "Sync is on. ${plural(n.toLong(), "item")} from this device were added to your account." else "Sync is on.")
                ui.go(Route.Vault)
            }
        } else {
            ui.run("Creating account…", onError = { error = it }, work = { Vault.enableSyncNew(url, mail, pw) }) { key ->
                password.clearText()
                ui.changed()
                ui.go(Route.RecoveryKey(key, afterSync = true))
            }
        }
    }

    Column(Modifier.fillMaxSize()) {
        TopBar(title, onBack)
        Page {
            Lede(lede)
            PField(
                server, "Server", hint = "For example https://sync.example.com", error = serverError,
                keyboardType = KeyboardType.Uri, mono = true, enabled = idle, imeAction = ImeAction.Next,
            )
            PField(email, "Email", keyboardType = KeyboardType.Email, enabled = idle, imeAction = ImeAction.Next)
            PSecretField(
                password, "Master password", enabled = idle, imeAction = ImeAction.Done,
                hint = if (createAccount) "For a new account, this vault's master password." else null,
                onSubmit = { submit(existing = !createAccount) },
            )
            ErrorLine(error)
            if (createAccount) {
                PButton("Create sync account", { submit(existing = false) }, Modifier.fillMaxWidth(), tone = Tone.Primary, enabled = filled && idle, icon = PiryIcons.sync)
                PButton("Sign in to existing account", { submit(existing = true) }, Modifier.fillMaxWidth(), enabled = filled && idle)
                Fine("Sync keeps this vault on your other devices. The server only stores encrypted data. Signing in to an existing account adds this vault's items to it, and that account's master password is used from then on.")
            } else {
                PButton("Sign in", { submit(existing = true) }, Modifier.fillMaxWidth(), tone = Tone.Primary, enabled = filled && idle)
            }
        }
    }
}

/**
 * The recovery key, shown once. The user types one group back from their copy before
 * finishing. While that box has focus the key is hidden, so the group must come from
 * the copy and not the screen. The screen stays on and the vault open while it shows.
 */
@Composable
fun RecoveryKeyScreen(ui: AppUi, route: Route.RecoveryKey) {
    val groups = remember(route.key) { route.key.split('-') }
    val confirm = remember(route.key) { RecoveryConfirm.of(route.key) }
    val typed = remember { TextFieldState() }
    var saved by remember { mutableStateOf(false) }
    var typing by remember { mutableStateOf(false) }
    val status = confirm.check(typed.text.toString())
    val n = confirm.group

    val view = LocalView.current
    DisposableEffect(view) {
        view.keepScreenOn = true
        onDispose { view.keepScreenOn = false }
    }
    // Writing 52 characters down takes longer than the shortest auto-lock interval.
    LaunchedEffect(Unit) {
        while (true) {
            Vault.touch()
            delay(5_000)
        }
    }

    Page {
        Steps(if (route.afterSync) SYNC_STEPS else CREATE_STEPS, 1)
        Title("Write down your recovery key")
        Lede(
            if (route.afterSync) "Sync is on. This new recovery key replaces the old one, which no longer works. It is the only way back in if you forget your master password."
            else "It is the only way into this vault if you forget your master password. Piry cannot reset it for you. Keep it on paper, somewhere offline.",
        )
        KeyGrid(groups, hidden = typing)
        WarnLine("Shown once. It will not appear again after you finish this step.")
        PButton("Copy key", { ui.copy("Recovery key", route.key) }, icon = PiryIcons.copy)
        PField(
            typed, "Group $n, from your copy",
            Modifier.onFocusChanged { typing = it.isFocused },
            keyboardType = KeyboardType.Password, capitalization = KeyboardCapitalization.Characters, mono = true,
            error = if (status == RecoveryConfirm.Status.Wrong) "That is not group $n. Check your copy." else null,
            hint = when (status) {
                RecoveryConfirm.Status.Empty -> "Type the 4 characters of group $n."
                RecoveryConfirm.Status.Typing -> "Keep typing."
                RecoveryConfirm.Status.Match -> "Group matches."
                RecoveryConfirm.Status.Wrong -> null
            },
            imeAction = ImeAction.Done,
        )
        CheckRow("I wrote the key down and stored it offline. I understand Piry cannot recover it.", saved, { saved = it })
        PButton(
            if (route.afterSync) "Back to my vault" else "Finish setup",
            {
                if (route.afterSync) ui.notify("Sync is on.")
                ui.go(Route.Vault)
                ui.syncNow()
            },
            Modifier.fillMaxWidth(), tone = Tone.Primary, enabled = status == RecoveryConfirm.Status.Match && saved,
        )
    }
}

/** The key in numbered groups of four, as on desktop. */
@Composable
private fun KeyGrid(groups: List<String>, hidden: Boolean) {
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val cols = if (maxWidth >= 420.dp) 4 else 3
        Column(
            Modifier.fillMaxWidth().background(T.colorWell).border(1.dp, T.colorLineStrong).padding(T.space12)
                .semantics { liveRegion = LiveRegionMode.Polite },
            verticalArrangement = Arrangement.spacedBy(T.space10),
        ) {
            if (hidden) {
                Text("Hidden while you type. Use your written copy.", style = Mono.style(T.fontSizeSm), color = T.colorMuted)
            }
            groups.chunked(cols).forEachIndexed { row, chunk ->
                Row(horizontalArrangement = Arrangement.spacedBy(T.space8)) {
                    chunk.forEachIndexed { col, g ->
                        val i = row * cols + col + 1
                        Column(
                            Modifier.weight(1f).semantics(mergeDescendants = true) {
                                contentDescription = if (hidden) "Group $i, hidden" else "Group $i: ${g.toList().joinToString(" ")}"
                            },
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Text(
                                if (hidden) "••••" else g,
                                style = Mono.style(T.fontSize2xl, T.fontWeightBold).copy(letterSpacing = T.fontTrackingKey),
                                color = if (hidden) T.colorFaint else T.colorText,
                            )
                            Text(i.toString().padStart(2, '0'), style = Mono.style(T.fontSizeXs), color = T.colorFaint)
                        }
                    }
                    repeat(cols - chunk.size) { Spacer(Modifier.weight(1f)) }
                }
            }
        }
    }
}
