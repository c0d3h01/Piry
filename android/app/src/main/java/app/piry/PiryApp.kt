package app.piry

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import org.json.JSONObject
import uniffi.piry_ffi.PiryClient
import uniffi.piry_ffi.deriveLogin
import uniffi.piry_ffi.openWithAccountKey
import java.io.File
import javax.crypto.Cipher

class PiryApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Vault.init(this)
    }
}

/**
 * App-wide vault state. Everything persisted here is ciphertext or public:
 * the sync cache, the wrapped account bundle, KDF params, and Keystore-wrapped
 * token/account key. Plaintext exists only inside [client] while unlocked.
 */
object Vault {
    private lateinit var prefs: SharedPreferences
    private lateinit var cacheFile: File

    @Volatile
    var client: PiryClient? = null
        private set
    private var lastActive = 0L
    const val AUTO_LOCK_MS = 5 * 60 * 1000L

    fun init(ctx: Context) {
        prefs = ctx.getSharedPreferences("piry", Context.MODE_PRIVATE)
        cacheFile = File(ctx.noBackupFilesDir, "vault.json")
    }

    val isSetUp get() = prefs.contains("bundle")
    val isUnlocked get() = client != null
    val email get() = prefs.getString("email", "") ?: ""
    val server get() = prefs.getString("server", "") ?: ""
    val biometricEnabled get() = prefs.contains("bio_ct")

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun unb64(s: String) = Base64.decode(s, Base64.NO_WRAP)

    private var token: String?
        get() {
            val iv = prefs.getString("token_iv", null) ?: return null
            val ct = prefs.getString("token_ct", null) ?: return null
            return String(Keystore.openDevice(unb64(iv), unb64(ct)))
        }
        set(v) {
            if (v == null) {
                prefs.edit().remove("token_iv").remove("token_ct").apply()
            } else {
                val (iv, ct) = Keystore.sealDevice(v.toByteArray())
                prefs.edit().putString("token_iv", b64(iv)).putString("token_ct", b64(ct)).apply()
            }
        }

    private fun api(auth: Boolean = true) = Api(server, if (auth) token else null)

    private fun readCache(): String? = cacheFile.takeIf { it.exists() }?.readText()

    /** Persist the ciphertext cache atomically. */
    fun save() {
        val c = client ?: return
        val tmp = File(cacheFile.path + ".tmp")
        tmp.writeText(c.cacheJson())
        tmp.renameTo(cacheFile)
    }

    private fun afterLogin(server: String, email: String, prelogin: String, login: JSONObject, c: PiryClient) {
        prefs.edit()
            .putString("server", server.trimEnd('/'))
            .putString("email", email)
            .putString("prelogin", prelogin)
            .putString("bundle", login.getJSONObject("bundle").toString())
            .apply()
        token = login.getString("token")
        client = c
        touch()
        save()
    }

    /** Blocking (network + Argon2id). Returns the recovery key to show once. */
    fun register(server: String, email: String, password: String): String {
        val r = uniffi.piry_ffi.register(email, password)
        val api = Api(server)
        api.register(r.registrationJson)
        val reg = JSONObject(r.registrationJson)
        val prelogin = JSONObject().put("kdf", reg.getJSONObject("kdf")).put("salt", reg.getString("salt")).toString()
        val login = api.login(reg.getString("email"), reg.getString("auth_key"))
        prefs.edit().remove("bio_iv").remove("bio_ct").apply()
        afterLogin(server, reg.getString("email"), prelogin, login, r.client)
        return r.recoveryKey
    }

    /** Blocking. Full login on a new device. */
    fun login(server: String, email: String, password: String) {
        val api = Api(server)
        val e = email.trim().lowercase()
        val prelogin = api.prelogin(e)
        val keys = deriveLogin(password, prelogin)
        val login = api.login(e, keys.authKey())
        val c = keys.open(login.getJSONObject("bundle").toString(), null)
        prefs.edit().remove("bio_iv").remove("bio_ct").apply()
        afterLogin(server, e, prelogin, login, c)
    }

    /** Blocking (Argon2id). Offline unlock with the stored KDF params and bundle. */
    fun unlockWithPassword(password: String) {
        val keys = deriveLogin(password, prefs.getString("prelogin", null)!!)
        client = keys.open(prefs.getString("bundle", null)!!, readCache())
        touch()
    }

    // Biometric unlock: the account key is sealed with a biometric-bound Keystore key.

    fun biometricEncryptCipher(): Cipher = Keystore.encryptCipher(Keystore.BIOMETRIC)

    fun biometricDecryptCipher(): Cipher? {
        val iv = prefs.getString("bio_iv", null) ?: return null
        return runCatching { Keystore.decryptCipher(Keystore.BIOMETRIC, unb64(iv)) }.getOrElse {
            disableBiometric() // enrollment changed: key is gone, fall back to password
            null
        }
    }

    fun enableBiometric(authenticated: Cipher) {
        val key = client!!.accountKeyForKeystore()
        try {
            val ct = authenticated.doFinal(key)
            prefs.edit().putString("bio_iv", b64(authenticated.iv)).putString("bio_ct", b64(ct)).apply()
        } finally {
            key.fill(0)
        }
    }

    fun unlockWithBiometric(authenticated: Cipher) {
        val key = authenticated.doFinal(unb64(prefs.getString("bio_ct", null)!!))
        try {
            client = openWithAccountKey(key, prefs.getString("bundle", null)!!, readCache())
            touch()
        } finally {
            key.fill(0)
        }
    }

    fun disableBiometric() {
        prefs.edit().remove("bio_iv").remove("bio_ct").apply()
        Keystore.delete(Keystore.BIOMETRIC)
    }

    fun touch() {
        lastActive = System.currentTimeMillis()
    }

    /** Lock if idle too long. Call on resume. */
    fun checkAutoLock() {
        if (client != null && System.currentTimeMillis() - lastActive > AUTO_LOCK_MS) lock()
    }

    fun lock() {
        client?.destroy()
        client = null
    }

    fun logout() {
        runCatching { api().logout() }
        lock()
        disableBiometric()
        token = null
        cacheFile.delete()
        prefs.edit().clear().apply()
    }

    /** Blocking. Pull, push pending edits, resolve conflicts, pull again. Returns rollback warnings. */
    fun sync(): List<String> {
        val c = client ?: return emptyList()
        val api = api()
        val warnings = c.applyPull(api.sync(c.cursor())).rollbackSuspected.toMutableList()
        repeat(2) { // second pass pushes conflict copies created by the first
            for (op in c.pushOps()) {
                try {
                    val res = JSONObject(api.call(op.method, "/v1/items/${op.id}", op.bodyJson))
                    c.ackPush(op.id, res.getLong("rev"))
                } catch (e: Api.HttpException) {
                    if (e.status != 409) throw e
                    c.resolveConflict(op.id, JSONObject(e.body).getJSONObject("current").toString())
                }
            }
        }
        warnings += c.applyPull(api.sync(c.cursor())).rollbackSuspected
        save()
        return warnings
    }
}
