package app.piry.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.withResumed
import app.piry.SCHEMA
import app.piry.Vault
import app.piry.ui.theme.Mono
import app.piry.ui.theme.PiryTokens as T

private const val RECOVERY_KEY_CHARS = 52

/** The lock screen: master password, biometrics if set up, and the way to reset a forgotten password. */
@Composable
fun LockedScreen(ui: AppUi) {
    val password = remember { TextFieldState() }
    var error by remember { mutableStateOf<String?>(null) }
    val idle = ui.busy == null

    fun unlock() {
        if (!idle || password.text.isEmpty()) return
        error = null
        val pw = password.text.toString()
        ui.run("Unlocking…", wrongKey = "Wrong master password.", onError = { error = it }, work = { Vault.unlockWithPassword(pw) }) {
            password.clearText()
        }
    }

    fun biometric() {
        val cipher = Vault.biometricDecryptCipher() ?: return
        ui.activity.biometric(cipher, "Unlock Piry", onError = { error = it }) { ok ->
            ui.run("Unlocking…", onError = { error = it }, work = { Vault.unlockWithBiometric(ok) })
        }
    }

    // Offer biometrics when the lock screen appears, once the activity is in front: the
    // vault can lock while Piry is in the background, and the prompt needs a resumed activity.
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(Unit) { if (Vault.biometricEnabled) lifecycle.withResumed { biometric() } }

    Box(Modifier.fillMaxSize().gridBackground().verticalScroll(rememberScrollState()).padding(T.space16), contentAlignment = Alignment.Center) {
        Column(
            Modifier.widthIn(max = 420.dp).fillMaxWidth().card().bracketed().padding(T.space22),
            verticalArrangement = Arrangement.spacedBy(T.space14),
        ) {
            Box(
                Modifier.size(44.dp).border(1.dp, T.colorAccent, RoundedCornerShape(T.radiusSm)),
                contentAlignment = Alignment.Center,
            ) { Icon(PiryIcons.lock, null, Modifier.size(20.dp), tint = T.colorAccent) }
            Text("Vault locked", Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)
            Text(
                if (Vault.syncOn) "Synced as ${Vault.email}." else "Encrypted on this device.",
                style = Mono.style(T.fontSizeMd), color = T.colorMuted,
            )
            PSecretField(
                password, "Master password", error = error, enabled = idle,
                imeAction = ImeAction.Done, onSubmit = ::unlock,
            )
            PButton("Unlock", ::unlock, Modifier.fillMaxWidth(), tone = Tone.Primary, enabled = idle && password.text.isNotEmpty())
            if (Vault.biometricEnabled) PButton("Unlock with biometrics", ::biometric, Modifier.fillMaxWidth(), enabled = idle)
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (Vault.canRecover && !Vault.syncOn) LinkButton("Forgot master password?", { ui.go(Route.Recover) }, enabled = idle)
                Spacer(Modifier.weight(1f))
                Vault.kdfMib?.let { Text("Argon2id $it MiB", style = Mono.style(T.fontSizeXs), color = T.colorFaint, textAlign = TextAlign.End) }
            }
        }
    }
}

/** Forgotten master password on a local vault: the recovery key and a new password. */
@Composable
fun RecoverScreen(ui: AppUi) {
    val key = remember { TextFieldState() }
    val np = remember { NewPassword() }
    var error by remember { mutableStateOf<String?>(null) }
    val idle = ui.busy == null
    val keyChars = key.text.count { it.isLetterOrDigit() }
    val ready = np.ready && keyChars == RECOVERY_KEY_CHARS && idle

    fun reset() {
        if (!ready) return
        error = null
        val rk = key.text.toString()
        val pw = np.value
        ui.run(
            "Resetting master password…", wrongKey = "That recovery key does not open this vault.", onError = { error = it },
            work = { Vault.recover(rk, pw) },
        ) {
            key.clearText()
            np.clear()
            ui.notify("Master password changed.")
        }
    }

    Column(Modifier.fillMaxSize()) {
        TopBar("Reset master password", { ui.go(Route.Locked) })
        Page {
            Lede("Enter your recovery key and choose a new master password. Your items stay as they are.")
            PField(
                key, "Recovery key", hint = "13 groups of 4 characters. Dashes and spaces are optional.",
                keyboardType = KeyboardType.Password, capitalization = KeyboardCapitalization.Characters,
                mono = true, enabled = idle, imeAction = ImeAction.Next,
            )
            NewPasswordFields(np, "New master password", SCHEMA.defaults.minPasswordChars.toInt(), enabled = idle)
            ErrorLine(error)
            PButton("Reset master password", ::reset, Modifier.fillMaxWidth(), tone = Tone.Primary, enabled = ready)
        }
    }
}
