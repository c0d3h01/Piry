package app.piry

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.util.UUID

/**
 * Piry's copies on the system clipboard (docs/decisions.md D52). Each copy is marked
 * sensitive, so Android hides it from clipboard previews, and carries a random tag in its
 * description. It is cleared after the core's timeout and when the vault locks, but only
 * while the clipboard still holds that tagged copy ([ClipboardRule]).
 *
 * A handler clears it on time while the process lives. An alarm is the backstop if Android
 * ends the process first: the tag is kept on disk, so the receiver can still tell.
 */
object Clipboard {
    private const val TAG = "app.piry.clip_tag"
    private lateinit var cm: ClipboardManager
    private lateinit var alarms: AlarmManager
    private lateinit var alarm: PendingIntent
    private lateinit var store: SharedPreferences
    private val main = Handler(Looper.getMainLooper())
    private val expire = Runnable { clearIfOurs() }

    /** What Piry copied and when it clears (elapsedRealtime), for the status strip. */
    data class Copied(val label: String, val tag: String, val untilMs: Long)

    var copied by mutableStateOf<Copied?>(null)
        private set

    fun init(ctx: Context) {
        cm = ctx.getSystemService(ClipboardManager::class.java)
        alarms = ctx.getSystemService(AlarmManager::class.java)
        alarm = PendingIntent.getBroadcast(ctx, 0, Intent(ctx, ClipboardClearReceiver::class.java), PendingIntent.FLAG_IMMUTABLE)
        store = ctx.getSharedPreferences("piry_clipboard", Context.MODE_PRIVATE)
        val tag = store.getString("tag", null) ?: return
        val until = store.getLong("until", 0)
        copied = Copied(store.getString("label", null) ?: "Secret", tag, until)
        main.postDelayed(expire, (until - SystemClock.elapsedRealtime()).coerceAtLeast(0))
    }

    /** Copy `value` and clear it after the core's clipboard timeout. */
    fun copy(label: String, value: String) {
        val tag = UUID.randomUUID().toString()
        val clip = ClipData.newPlainText("Piry", value).apply {
            description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                putString(TAG, tag)
            }
        }
        cm.setPrimaryClip(clip)
        val ms = SCHEMA.defaults.clipboardClearSecs.toLong() * 1000
        val until = SystemClock.elapsedRealtime() + ms
        copied = Copied(label, tag, until)
        store.edit().putString("tag", tag).putString("label", label).putLong("until", until).apply()
        main.removeCallbacks(expire)
        main.postDelayed(expire, ms)
        alarms.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, until, alarm)
    }

    /** Clear the clipboard if it still holds Piry's last copy. Safe to call at any time, from any thread. */
    @Synchronized
    fun clearIfOurs() {
        val tag = copied?.tag ?: store.getString("tag", null) ?: return
        // Only the description: reading the clip itself would make Android announce a paste.
        val description = runCatching { cm.primaryClipDescription }.getOrNull()
        val seen = if (description == null) ClipSeen.Hidden else ClipSeen.Visible(description.extras?.getString(TAG))
        if (ClipboardRule.shouldClear(tag, seen)) runCatching { cm.clearPrimaryClip() }
        copied = null
        store.edit().clear().apply()
        main.removeCallbacks(expire)
        alarms.cancel(alarm)
    }
}

/** The alarm backstop for [Clipboard]: runs even if Android ended Piry's process after the copy. */
class ClipboardClearReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = Clipboard.clearIfOurs()
}
