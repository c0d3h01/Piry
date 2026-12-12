package app.piry

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed AES-GCM keys in the Android Keystore. The platform does the crypto;
 * we only pick the parameters.
 *
 * - [BIOMETRIC]: needs a strong biometric for every use and dies when a new fingerprint
 *   or face is enrolled. Wraps the account key for biometric unlock.
 * - [DEVICE]: no user auth. Wraps the session token at rest (defense in depth).
 */
object Keystore {
    const val BIOMETRIC = "piry_biometric_v1"
    const val DEVICE = "piry_device_v1"
    private const val TRANSFORM = "AES/GCM/NoPadding"

    private val ks: KeyStore get() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun key(alias: String): SecretKey {
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .apply {
                if (alias == BIOMETRIC) {
                    setUserAuthenticationRequired(true)
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    setInvalidatedByBiometricEnrollment(true)
                }
            }
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(spec)
            generateKey()
        }
    }

    fun delete(alias: String) = ks.deleteEntry(alias)

    /** Cipher for encryption. For [BIOMETRIC] it must be passed to BiometricPrompt before use. */
    fun encryptCipher(alias: String): Cipher = try {
        Cipher.getInstance(TRANSFORM).apply { init(Cipher.ENCRYPT_MODE, key(alias)) }
    } catch (e: KeyPermanentlyInvalidatedException) {
        delete(alias)
        Cipher.getInstance(TRANSFORM).apply { init(Cipher.ENCRYPT_MODE, key(alias)) }
    }

    /** Throws [KeyPermanentlyInvalidatedException] if biometrics changed; caller falls back to password. */
    fun decryptCipher(alias: String, iv: ByteArray): Cipher =
        Cipher.getInstance(TRANSFORM).apply { init(Cipher.DECRYPT_MODE, key(alias), GCMParameterSpec(128, iv)) }

    fun sealDevice(plain: ByteArray): Pair<ByteArray, ByteArray> {
        val c = encryptCipher(DEVICE)
        return c.iv to c.doFinal(plain)
    }

    fun openDevice(iv: ByteArray, ct: ByteArray): ByteArray = decryptCipher(DEVICE, iv).doFinal(ct)
}
