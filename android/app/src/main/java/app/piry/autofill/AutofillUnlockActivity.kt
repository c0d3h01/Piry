package app.piry.autofill

import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.piry.Vault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Shown by the autofill service when the vault is locked. Unlocks, then returns datasets. */
class AutofillUnlockActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContent {
            MaterialTheme {
                Surface {
                    var password by remember { mutableStateOf("") }
                    var error by remember { mutableStateOf<String?>(null) }
                    val scope = rememberCoroutineScope()
                    LaunchedEffect(Unit) { if (Vault.biometricEnabled) bio() }
                    Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Unlock Piry to fill", style = MaterialTheme.typography.titleLarge)
                        OutlinedTextField(password, { password = it }, label = { Text("Master password") }, singleLine = true,
                            visualTransformation = PasswordVisualTransformation())
                        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                        Button({
                            scope.launch {
                                val ok = withContext(Dispatchers.Default) { runCatching { Vault.unlockWithPassword(password) }.isSuccess }
                                if (ok) finishWithDatasets() else error = "Wrong password"
                            }
                        }) { Text("Unlock") }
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
