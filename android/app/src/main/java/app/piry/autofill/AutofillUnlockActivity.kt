package app.piry.autofill

import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.piry.Vault
import app.piry.ui.PButton
import app.piry.ui.PSecretField
import app.piry.ui.Tone
import app.piry.ui.bracketed
import app.piry.ui.card
import app.piry.ui.gridBackground
import app.piry.ui.theme.PiryTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.piry.ui.theme.PiryTokens as T

/** Shown by the autofill service when the vault is locked. Unlocks, then returns datasets. */
class AutofillUnlockActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContent {
            PiryTheme {
                val password = remember { TextFieldState() }
                var error by remember { mutableStateOf<String?>(null) }
                var busy by remember { mutableStateOf(false) }
                val scope = rememberCoroutineScope()
                LaunchedEffect(Unit) { if (Vault.biometricEnabled) bio() }
                fun unlock() {
                    if (busy || password.text.isEmpty()) return
                    busy = true
                    val pw = password.text.toString()
                    scope.launch {
                        val ok = withContext(Dispatchers.Default) { runCatching { Vault.unlockWithPassword(pw) }.isSuccess }
                        busy = false
                        if (ok) finishWithDatasets() else error = "Wrong master password."
                    }
                }
                Box(Modifier.fillMaxSize().gridBackground().padding(T.space16), contentAlignment = Alignment.Center) {
                    Column(
                        Modifier.widthIn(max = 420.dp).fillMaxWidth().card().bracketed().padding(T.space22),
                        verticalArrangement = Arrangement.spacedBy(T.space14),
                    ) {
                        Text("Unlock Piry to fill", style = MaterialTheme.typography.headlineSmall)
                        PSecretField(password, "Master password", error = error, enabled = !busy, imeAction = ImeAction.Done, onSubmit = ::unlock)
                        PButton(if (busy) "Unlocking…" else "Unlock", ::unlock, Modifier.fillMaxWidth(), tone = Tone.Primary, enabled = !busy && password.text.isNotEmpty())
                    }
                }
            }
        }
    }

    private fun bio() {
        val cipher = Vault.biometricDecryptCipher() ?: return
        val canBio = BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
        if (!canBio) return
        BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                result.cryptoObject?.cipher?.let { runCatching { Vault.unlockWithBiometric(it) } }
                if (Vault.isUnlocked) finishWithDatasets()
            }
        }).authenticate(
            BiometricPrompt.PromptInfo.Builder().setTitle("Unlock Piry").setNegativeButtonText("Use password")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build(),
            BiometricPrompt.CryptoObject(cipher),
        )
    }

    private fun finishWithDatasets() {
        @Suppress("DEPRECATION")
        val structure: AssistStructure? = intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        val form = structure?.let { AutofillParser.parse(it, packageManager) }
        val client = Vault.client
        val response = if (form != null && client != null) PiryAutofillService.buildResponse(this, client, form) else null
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
        finish()
    }
}
