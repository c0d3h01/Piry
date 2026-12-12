package app.piry

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import android.util.Base64
import org.json.JSONObject
import uniffi.piry_ffi.PiryClient
import uniffi.piry_ffi.createLocalVault
import uniffi.piry_ffi.deriveLogin
import uniffi.piry_ffi.headerFromLogin
import uniffi.piry_ffi.itemSchema
import uniffi.piry_ffi.openWithAccountKey
import uniffi.piry_ffi.unlockLocal
import uniffi.piry_ffi.unlockLocalWithRecovery
import java.io.File
import javax.crypto.Cipher

class PiryApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Vault.init(this)
    }
}

/**
 * App-wide vault state. The vault is local first (docs/decisions.md D26): it is created
 * and unlocked on the device with no account, and sync is an opt-in from Settings.
 * Everything persisted here is ciphertext or public: the vault cache, the local header
 * (wrapped keys, salt, KDF params), and the Keystore-wrapped sync token and account key.
 * Plaintext exists only inside [client] while unlocked.
 */
object Vault {
    private lateinit var prefs: SharedPreferences
    private lateinit var cacheFile: File

    @Volatile
    var client: PiryClient? = null
        private set

    @Volatile
    private var lastActive = 0L
    private val autoLockMs = itemSchema().defaults.autoLockSecs.toLong() * 1000

    fun init(ctx: Context) {
        prefs = ctx.getSharedPreferences("piry", Context.MODE_PRIVATE)
        cacheFile = File(ctx.noBackupFilesDir, "vault.json")
        migrateSignedInInstall()
    }

    /** Installs from before local-first stored the sync login's params and bundle separately. */
    private fun migrateSignedInInstall() {
        if (header != null) return
        val prelogin = prefs.getString("prelogin", null) ?: return
        val bundle = prefs.getString("bundle", null) ?: return
        prefs.edit().putString("header", headerFromLogin(prelogin, bundle)).remove("prelogin").remove("bundle").apply()
    }

    private val header: String? get() = prefs.getString("header", null)
    val isSetUp get() = header != null
    val isUnlocked get() = client != null
    val syncOn get() = server.isNotEmpty()
    val canRecover get() = header?.let { JSONObject(it).optString("wrapped_by_recovery").isNotEmpty() } ?: false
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

    private fun api() = Api(server, token)

    private fun readCache(): String? = cacheFile.takeIf { it.exists() }?.readText()

    /** Persist the ciphertext cache atomically. */
    fun save() {
        val c = client ?: return
        val tmp = File(cacheFile.path + ".tmp")
        tmp.writeText(c.cacheJson())
        tmp.renameTo(cacheFile)
    }

    private fun setClient(c: PiryClient) {
        if (client !== c) client?.destroy()
        client = c
        touch()
    }

    /** First run. Blocking (Argon2id). Returns the recovery key to show once. */
    fun create(password: String): String {
        check(!isSetUp) { "a vault already exists" }
        val r = createLocalVault(password)
        prefs.edit().clear().putString("header", r.headerJson).apply()
        setClient(r.client)
        save()
        return r.recoveryKey
    }

    /** Blocking (Argon2id). Offline unlock with the stored header. */
    fun unlockWithPassword(password: String) {
        setClient(unlockLocal(header!!, password, readCache()))
    }

    /** Forgotten password, local vaults only: unlock with the recovery key and set a new password. */
    fun recover(recoveryKey: String, newPassword: String) {
        check(!syncOn) { "turn off sync first" }
        val c = unlockLocalWithRecovery(header!!, recoveryKey, readCache())
        val newHeader = c.localChangePassword(header!!, newPassword)
        prefs.edit().putString("header", newHeader).apply()
        setClient(c)
    }

    /** Turn on sync with a new account holding this vault. Blocking. Returns the new recovery key. */
    fun enableSyncNew(server: String, email: String, password: String): String {
        val c = client ?: error("locked")
        val s = c.syncSignup(header!!, email, password)
        val api = Api(server)
        api.register(s.registrationJson)
        val reg = JSONObject(s.registrationJson)
        val login = api.login(reg.getString("email"), reg.getString("auth_key"))
        c.detachSync()
        prefs.edit()
            .putString("header", s.headerJson)
            .putString("server", server.trimEnd('/'))
            .putString("email", reg.getString("email"))
            .apply()
        token = login.getString("token")
        save()
        return s.recoveryKey
    }

    /**
     * Turn on sync by signing in to an existing account. Blocking. On first run this is
     * the whole setup; otherwise the unlocked local vault is merged into the account.
     * Returns how many local items were copied in.
     */
    fun enableSyncExisting(server: String, email: String, password: String): Int {
        val local = client
        check(local != null || !isSetUp) { "locked" }
        val api = Api(server)
        val e = email.trim().lowercase()
        val prelogin = api.prelogin(e)
        val keys = deriveLogin(password, prelogin)
        val login = api.login(e, keys.authKey())
        val bundle = login.getJSONObject("bundle").toString()
        val c = keys.open(bundle, null)
        val sameKey = local != null && c.sameAccount(local)
        val copied = local?.let { c.mergeLocal(it).toInt() } ?: 0
        // A different account key means the biometric copy no longer opens this vault.
        if (!sameKey) disableBiometric()
        prefs.edit()
            .putString("header", headerFromLogin(prelogin, bundle))
            .putString("server", server.trimEnd('/'))
            .putString("email", e)
            .apply()
        token = login.getString("token")
        setClient(c)
        save()
        return copied
    }

    /** Stop syncing. The vault stays on this device. */
    fun disableSync() {
        if (token != null) runCatching { api().logout() }
        token = null
        prefs.edit().remove("server").remove("email").apply()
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
            val bundle = JSONObject(header!!).getJSONObject("bundle").toString()
            setClient(openWithAccountKey(key, bundle, readCache()))
        } finally {
            key.fill(0)
        }
    }

    fun disableBiometric() {
        prefs.edit().remove("bio_iv").remove("bio_ct").apply()
        Keystore.delete(Keystore.BIOMETRIC)
    }

    fun touch() {
        lastActive = SystemClock.elapsedRealtime()
    }

    /** Lock if idle too long. Call on resume, and before any use the user did not start in Piry, such as autofill. */
    fun checkAutoLock() {
        if (client != null && AutoLock.expired(lastActive, SystemClock.elapsedRealtime(), autoLockMs)) lock()
    }

    fun lock() {
        client?.destroy()
        client = null
    }

    /** Delete the vault from this device, signing out of sync if it was on. */
    fun erase() {
        disableSync()
        lock()
        disableBiometric()
        cacheFile.delete()
        prefs.edit().clear().apply()
    }

    /** Blocking. Pull, push pending edits, resolve conflicts, pull again. Returns rollback warnings. */
    fun sync(): List<String> {
        val c = client ?: return emptyList()
        if (!syncOn) return emptyList()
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
