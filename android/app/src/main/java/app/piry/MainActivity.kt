package app.piry

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.piry.ui.AppUi
import app.piry.ui.Root
import app.piry.ui.theme.PiryTheme
import javax.crypto.Cipher

/**
 * The only activity. Screens live in `ui/`; this class holds what needs the activity
 * itself: the secure window flag, the biometric prompt, and lifecycle hooks for auto-lock.
 * It handles configuration changes itself (docs/decisions.md D54), so typed text survives
 * rotation without being written to the saved-state bundle.
 */
class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots, screen recording or recents thumbnails of the vault.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        setContent {
            val scope = rememberCoroutineScope()
            val ui = remember { AppUi(this, scope) }
            PiryTheme { Root(ui) }
        }
    }

    override fun onResume() {
        super.onResume()
        // Back from the file picker, or any other return: background locking applies again.
        Vault.holdBackgroundLock = false
        Vault.checkAutoLock()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        Vault.touch()
    }

    /** Ask for a strong biometric to unlock `cipher`. Cancelling is silent; other errors are shown. */
    fun biometric(cipher: Cipher, title: String, onError: (String) -> Unit, onOk: (Cipher) -> Unit) {
        val prompt = BiometricPrompt(
            this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    result.cryptoObject?.cipher?.let(onOk)
                }

                override fun onAuthenticationError(code: Int, msg: CharSequence) {
                    if (code !in SILENT) onError(msg.toString())
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setNegativeButtonText("Use password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private companion object {
        val SILENT = setOf(
            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_CANCELED,
        )
    }
}
