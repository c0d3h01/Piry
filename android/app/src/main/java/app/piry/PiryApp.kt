package app.piry

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Base64
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import org.json.JSONObject
import uniffi.piry_ffi.PiryClient
import uniffi.piry_ffi.SignInFlow
import uniffi.piry_ffi.SignUpFlow
import uniffi.piry_ffi.SyncFlow
import uniffi.piry_ffi.createLocalVault
import uniffi.piry_ffi.headerFromLogin
import uniffi.piry_ffi.openWithAccountKey
import uniffi.piry_ffi.unlockLocal
import uniffi.piry_ffi.unlockLocalWithRecovery
import java.io.File
import javax.crypto.Cipher

class PiryApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Vault.init(this)
        Clipboard.init(this)
        // SCREEN_OFF is a protected broadcast only the system sends, so the receiver needs no export flag.
        registerReceiver(
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    if (Vault.lockOnScreenOff) Vault.lock()
                }
            },
            IntentFilter(Intent.ACTION_SCREEN_OFF),
        )
        // ON_STOP comes once no Piry activity is visible, about a second after the last one stops,
        // so rotating the screen does not count.
        ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStop(owner: LifecycleOwner) {
                if (Vault.lockOnBackground && !Vault.holdBackgroundLock) Vault.lock()
            }
        })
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
    private val main = Handler(Looper.getMainLooper())

    /** Snapshot state, so screens follow a lock that happens elsewhere (watchdog, screen off, autofill). */
    private val clientState = mutableStateOf<PiryClient?>(null)

    /** The open vault, or null while locked. */
    val client: PiryClient? get() = clientState.value

    @Volatile
    private var lastActive = 0L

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

    /** Argon2id memory cost of the stored header, for the lock screen. */
    val kdfMib: Int? get() = header?.let { JSONObject(it).optJSONObject("kdf")?.optInt("m")?.div(1024) }

    /** The open vault. Throws when locked, which `run` in the UI reports as nothing done. */
    fun open(): PiryClient = client ?: throw IllegalStateException("locked")

    // Lock preferences (docs/decisions.md D53). Not secret: anyone who can write them can also replace the app.

    /** Idle time before the vault locks: one of the core's choices, else the default (D39). */
    val autoLockSecs: Long
        get() {
            val d = SCHEMA.defaults
            val stored = runCatching { prefs.getLong(AUTO_LOCK, 0) }.getOrNull()?.takeIf { prefs.contains(AUTO_LOCK) }
            return AutoLock.intervalSecs(stored, d.autoLockChoicesSecs.map { it.toLong() }, d.autoLockSecs.toLong())
        }

    fun setAutoLockSecs(secs: Long) {
        require(SCHEMA.defaults.autoLockChoicesSecs.any { it.toLong() == secs }) { "not an auto-lock choice" }
        prefs.edit().putLong(AUTO_LOCK, secs).apply()
        touch()
    }

    /** On by default: turning the screen off is a clear sign the user has stepped away. */
    var lockOnScreenOff: Boolean
        get() = prefs.getBoolean(LOCK_SCREEN_OFF, true)
        set(v) = prefs.edit().putBoolean(LOCK_SCREEN_OFF, v).apply()

    /** Off by default, as on desktop (D40): copying a password into another app would lock every time. */
    var lockOnBackground: Boolean
        get() = prefs.getBoolean(LOCK_BACKGROUND, false)
        set(v) = prefs.edit().putBoolean(LOCK_BACKGROUND, v).apply()

    /** Set while Piry opens the system file picker, which sends it to the background on purpose. */
    @Volatile
    var holdBackgroundLock = false

    private const val AUTO_LOCK = "auto_lock_secs"
    private const val LOCK_SCREEN_OFF = "lock_screen_off"
    private const val LOCK_BACKGROUND = "lock_background"
    private const val WATCH_MS = 5_000L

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

    /** Persist the ciphertext cache atomically. Synchronized: a background sync and a save can overlap. */
    @Synchronized
    fun save() {
        val c = client ?: return
        val tmp = File(cacheFile.path + ".tmp")
        tmp.writeText(c.cacheJson())
        tmp.renameTo(cacheFile)
    }

    /** Change the open vault and persist the result. */
    fun <T> edit(change: (PiryClient) -> T): T = change(open()).also { save() }

    /** Checks the master password against the stored header (Argon2id) without touching the open vault. */
    fun checkPassword(password: String) {
        unlockLocal(header!!, password, null).destroy()
    }

    @Synchronized
    private fun setClient(c: PiryClient) {
        val old = client
        clientState.value = c
        if (old !== c) old?.destroy()
        touch()
        main.removeCallbacks(watchdog)
        main.postDelayed(watchdog, WATCH_MS)
    }

    /** Locks in the background too: a vault left open in a backgrounded app still locks on time. */
    private val watchdog = object : Runnable {
        override fun run() {
            checkAutoLock()
            if (client != null) main.postDelayed(this, WATCH_MS)
        }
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

    /** Local vaults only: rewrap the account key under a new password. Blocking (Argon2id, twice). */
    fun changePassword(current: String, newPassword: String) {
        check(!syncOn) { "turn off sync first" }
        checkPassword(current)
        val newHeader = open().localChangePassword(header!!, newPassword)
        prefs.edit().putString("header", newHeader).apply()
    }

    /** Turn on sync with a new account holding this vault. Blocking. Returns the new recovery key. */
    fun enableSyncNew(server: ServerUrl, email: String, password: String): String {
        val c = open()
        SignUpFlow(c, header!!, email, password).use { flow ->
            Api(server.value).drive { status, body -> flow.next(c, status, body) }
            val (account, recoveryKey) = flow.result()!!
            prefs.edit()
                .putString("header", account.headerJson)
                .putString("server", server.value)
                .putString("email", account.email)
                .apply()
            token = account.token
            save()
            return recoveryKey
        }
    }

    /**
     * Turn on sync by signing in to an existing account. Blocking. On first run this is
     * the whole setup; otherwise the unlocked local vault is merged into the account.
     * Returns how many local items were copied in.
     */
    fun enableSyncExisting(server: ServerUrl, email: String, password: String): Int {
        val local = client
        check(local != null || !isSetUp) { "locked" }
        SignInFlow(email, password).use { flow ->
            Api(server.value).drive { status, body -> flow.next(status, body) }
            val (account, c) = flow.result()!!
            val sameKey = local != null && c.sameAccount(local)
            val copied = local?.let { c.mergeLocal(it).toInt() } ?: 0
            // A different account key means the biometric copy no longer opens this vault.
            if (!sameKey) disableBiometric()
            prefs.edit()
                .putString("header", account.headerJson)
                .putString("server", server.value)
                .putString("email", account.email)
                .apply()
            token = account.token
            setClient(c)
            save()
            return copied
        }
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
        val key = open().accountKeyForKeystore()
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
        if (client != null && AutoLock.expired(lastActive, SystemClock.elapsedRealtime(), autoLockSecs * 1000)) lock()
    }

    /** Milliseconds until auto-lock, for the status strip. */
    fun autoLockRemainingMs(now: Long = SystemClock.elapsedRealtime()): Long = AutoLock.remainingMs(lastActive, now, autoLockSecs * 1000)

    /** Forget the keys and clear Piry's copy from the clipboard. Safe to call when already locked. */
    @Synchronized
    fun lock() {
        main.removeCallbacks(watchdog)
        val c = client
        clientState.value = null
        c?.destroy()
        Clipboard.clearIfOurs()
    }

    /**
     * Delete the vault from this device, signing out of sync if it was on. The files go
     * before the keys, under the same lock as [save], so a sync finishing meanwhile cannot
     * write the cache back.
     */
    fun erase() {
        disableSync()
        disableBiometric()
        synchronized(this) {
            cacheFile.delete()
            prefs.edit().clear().apply()
            lock()
        }
    }

    /** Blocking. One sync round (docs/design.md §4.1). Returns rollback warnings. */
    fun sync(): List<String> {
        val c = client ?: return emptyList()
        if (!syncOn) return emptyList()
        SyncFlow().use { flow ->
            api().drive { status, body -> flow.next(c, status, body) }
            save()
            return flow.warnings()
        }
    }
}
