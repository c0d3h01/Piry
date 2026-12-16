package app.piry.ui

import android.content.pm.ApplicationInfo
import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import app.piry.Clipboard
import app.piry.MainActivity
import app.piry.SCHEMA
import app.piry.ServerUrl
import app.piry.Vault
import app.piry.ui.theme.Mono
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.piry_ffi.PiryException
import java.io.IOException
import app.piry.ui.theme.PiryTokens as T

/** The last sync, as the status strip shows it. */
sealed interface SyncStatus {
    data object Idle : SyncStatus
    data object Busy : SyncStatus
    data class Done(val atMillis: Long) : SyncStatus
    data class Failed(val reason: String) : SyncStatus
}

data class Notice(val text: String, val id: Long)

/** An error whose message is written for the user. */
class UserError(message: String) : Exception(message)

/**
 * UI state every screen shares. It lives as long as the activity, which handles
 * configuration changes itself (docs/decisions.md D54), and holds no secret once the
 * vault locks: [settle] drops the route, the search and the sync state then.
 */
class AppUi(val activity: MainActivity, private val scope: CoroutineScope) {
    val debugBuild = activity.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
    val version: String = runCatching { activity.packageManager.getPackageInfo(activity.packageName, 0).versionName }.getOrNull().orEmpty()

    private var stored by mutableStateOf(Route.home(vaultState()))

    /** The screen on show: the stored route, moved home when the vault changed state under it. */
    val route: Route get() = stored.reconcile(vaultState())

    /** What is running, such as "Unlocking…". One operation at a time (hardening plan PR8). */
    var busy by mutableStateOf<String?>(null)
        private set
    var notice by mutableStateOf<Notice?>(null)
        private set
    var sync by mutableStateOf<SyncStatus>(SyncStatus.Idle)
        private set

    /** Bumped after every change to the vault, so screens reload what they show. */
    var revision by mutableIntStateOf(0)
        private set

    // The vault list's filter and search, kept while moving between the list and an item.
    var category by mutableStateOf<Category>(Category.All)
    val query = TextFieldState()
    var syncedOnOpen = false

    fun vaultState(): VaultState = when {
        !Vault.isSetUp -> VaultState.None
        Vault.client == null -> VaultState.Locked
        else -> VaultState.Open
    }

    fun go(r: Route) {
        stored = r
    }

    /** Called after each composition with the route on show. */
    fun settle(shown: Route) {
        if (shown == stored) return
        stored = shown
        if (shown.state != VaultState.Open) {
            sync = SyncStatus.Idle
            category = Category.All
            query.clearText()
            syncedOnOpen = false
        }
    }

    fun notify(text: String) {
        notice = Notice(text, SystemClock.uptimeMillis())
    }

    fun changed() {
        revision++
    }

    /**
     * Run blocking work (Argon2id, network, files) off the main thread. Nothing else can
     * start until it ends. Errors reach `onError` as a sentence for the user, never with
     * secret values; a vault locked meanwhile ends it silently.
     */
    fun <R> run(label: String, wrongKey: String? = null, onError: (String) -> Unit = ::notify, work: () -> R, done: (R) -> Unit = {}) {
        if (busy != null) return
        busy = label
        scope.launch {
            val result = try {
                Result.success(withContext(Dispatchers.IO) { work() })
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                busy = null
            }
            result.fold(done) { e -> message(e, wrongKey)?.let(onError) }
        }
    }

    /** Copy to the clipboard, marked sensitive and cleared after the core's timeout. */
    fun copy(label: String, value: String) {
        Clipboard.copy(label, value)
        notify("$label copied. Clears in ${SCHEMA.defaults.clipboardClearSecs} s.")
    }

    /** One sync round in the background, if sync is on. The strip shows its progress. */
    fun syncNow() {
        if (!Vault.syncOn || Vault.client == null || sync == SyncStatus.Busy) return
        sync = SyncStatus.Busy
        scope.launch {
            val result = try {
                val warnings = withContext(Dispatchers.IO) { Vault.sync() }
                if (warnings.isNotEmpty()) notify("Warning: ${plural(warnings.size.toLong(), "item")} went back in time on the server.")
                SyncStatus.Done(System.currentTimeMillis())
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                SyncStatus.Failed(message(e, null) ?: "locked")
            }
            // A vault locked or erased meanwhile starts its next session with a clean strip.
            sync = if (Vault.client == null) SyncStatus.Idle else result
            changed()
        }
    }

    fun lockNow() = Vault.lock()

    /** Parse a server address typed by the user, or say what is wrong with it. */
    fun server(input: String): Pair<ServerUrl?, String?> = when (val r = ServerUrl.parse(input, debugBuild)) {
        is ServerUrl.Result.Valid -> r.url to null
        is ServerUrl.Result.Invalid -> null to when (r.problem) {
            ServerUrl.Problem.Empty -> "Enter the sync server's address."
            ServerUrl.Problem.Malformed -> "That is not a server address."
            ServerUrl.Problem.NotHttps ->
                if (debugBuild) "Use https://, or http:// to localhost or 10.0.2.2." else "The address must start with https://."
        }
    }

    private fun message(e: Throwable, wrongKey: String?): String? = when (e) {
        is UserError -> e.message
        is PiryException.Server -> serverMessage(e.status.toInt(), e.code)
        is PiryException.Core -> coreMessage(e.reason, wrongKey)
        is IOException -> "Could not reach the server. Check the address and your connection."
        is IllegalStateException -> if (e.message == "locked") null else "Something went wrong."
        // Other exceptions can quote their input, which may be vault data, so none is shown.
        else -> "Something went wrong."
    }

    /** Core errors are coarse and carry no user data (core/src/lib.rs), so their reason can become a sentence. */
    private fun coreMessage(reason: String, wrongKey: String?): String = when {
        reason.startsWith("decryption failed") -> wrongKey ?: "Could not decrypt: wrong key or damaged data."
        reason == "malformed input" -> "That is not in the expected format."
        reason == "unsupported format version" -> "That was made by a newer version of Piry."
        reason == "invalid recovery key" -> "That is not a valid recovery key."
        reason == "password too short" -> "The password is too short."
        reason == "unknown item" -> "That item no longer exists."
        reason.startsWith("server sent an older revision") -> "The server sent older data than before, so sync stopped to protect your vault."
        else -> reason.replaceFirstChar(Char::uppercaseChar) + "."
    }

    private fun serverMessage(status: Int, code: String?): String = when (code) {
        "bad_credentials" -> "Wrong email or master password."
        "email_taken" -> "An account with this email already exists. Sign in to it instead."
        "rate_limited" -> "Too many attempts. Wait a while and try again."
        "unauthenticated" -> "The server signed this device out. Turn sync off and on again."
        null -> "Server error $status."
        else -> "Server error: $code."
    }
}

/** The whole app: status strip, busy bar, the current screen, and notices. */
@Composable
fun Root(ui: AppUi) {
    val route = ui.route
    SideEffect { ui.settle(route) }
    BackHandler(enabled = route.parent != null || route is Route.RecoveryKey) {
        if (route is Route.RecoveryKey) ui.notify("Confirm the recovery key to finish.") else route.parent?.let(ui::go)
    }
    Box(Modifier.fillMaxSize().background(T.colorWell).windowInsetsPadding(WindowInsets.systemBars)) {
        Column(Modifier.fillMaxSize().background(T.colorBg).imePadding()) {
            StatusStrip(ui, route)
            BusyBar(ui.busy)
            Box(Modifier.weight(1f).fillMaxWidth()) {
                key(route) {
                    when (route) {
                        Route.Welcome -> WelcomeScreen(ui)
                        Route.SignIn -> SignInScreen(ui)
                        Route.Locked -> LockedScreen(ui)
                        Route.Recover -> RecoverScreen(ui)
                        is Route.RecoveryKey -> RecoveryKeyScreen(ui, route)
                        Route.Vault -> VaultScreen(ui)
                        is Route.Item -> ItemScreen(ui, route.id)
                        is Route.Edit -> EditScreen(ui, route)
                        Route.Settings -> SettingsScreen(ui)
                        Route.TurnOnSync -> TurnOnSyncScreen(ui)
                    }
                }
                NoticeHost(ui.notice, Modifier.align(Alignment.BottomCenter))
            }
        }
    }
}

/** A thin bar under the strip while something runs, naming it. */
@Composable
private fun BusyBar(busy: String?) {
    if (busy == null) return
    Column(Modifier.fillMaxWidth().background(T.colorWell).semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }) {
        LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp), color = T.colorAccent, trackColor = T.colorLine)
        Text(busy, Modifier.padding(horizontal = T.space12, vertical = T.space4), style = Mono.style(T.fontSizeSm), color = T.colorMuted)
    }
}

/** A short confirmation at the bottom, like desktop's toast. */
@Composable
private fun NoticeHost(notice: Notice?, modifier: Modifier) {
    var shown by remember { mutableStateOf<Notice?>(null) }
    LaunchedEffect(notice) {
        if (notice == null) return@LaunchedEffect
        shown = notice
        delay(3_200)
        if (shown == notice) shown = null
    }
    val n = shown ?: return
    Row(
        modifier
            .padding(T.space16)
            .widthIn(max = 480.dp)
            .background(T.colorRaised)
            .border(1.dp, T.colorAccent)
            .padding(horizontal = T.space14, vertical = T.space10)
            .semantics { liveRegion = LiveRegionMode.Polite },
        horizontalArrangement = Arrangement.Center,
    ) { Text(n.text, style = Mono.style(T.fontSizeMd), color = T.colorText) }
}
