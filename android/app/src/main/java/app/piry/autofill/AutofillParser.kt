package app.piry.autofill

import android.app.assist.AssistStructure
import android.content.pm.PackageManager
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

enum class FieldKind { USERNAME, PASSWORD }

/** Pure classification so it can be unit tested on the JVM. */
object FieldClassifier {
    private val userWords = listOf("user", "email", "login", "account", "identifier")
    private val passWords = listOf("pass", "pwd", "pin")

    fun classify(hints: List<String>, inputType: Int, idEntry: String?, hint: String?): FieldKind? {
        val h = hints.map { it.lowercase() }
        if (h.any { it == View.AUTOFILL_HINT_PASSWORD.lowercase() || it.contains("password") }) return FieldKind.PASSWORD
        if (h.any { it == View.AUTOFILL_HINT_USERNAME.lowercase() || it == View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase() || it.contains("username") || it.contains("email") }) return FieldKind.USERNAME
        if (inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT) {
            val variation = inputType and InputType.TYPE_MASK_VARIATION
            if (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) return FieldKind.PASSWORD
            if (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) return FieldKind.USERNAME
        }
        val text = listOfNotNull(idEntry, hint).joinToString(" ").lowercase()
        if (passWords.any { text.contains(it) }) return FieldKind.PASSWORD
        if (userWords.any { text.contains(it) }) return FieldKind.USERNAME
        return null
    }
}

/** Pure so it can be unit tested on the JVM. */
object FillTarget {
    /**
     * The URI saved logins must match, or null when nothing should be filled. A web page counts
     * only in a trusted browser; any other app is matched by its package. The page's own scheme
     * is kept, so an https login is never offered on http. A domain reported without a scheme
     * is http, as Android itself reads it.
     */
    fun of(packageName: String, webDomain: String?, webScheme: String?, trustedBrowser: Boolean): String? {
        if (webDomain.isNullOrBlank() || !trustedBrowser) return "androidapp://$packageName"
        val scheme = webScheme?.lowercase() ?: "http"
        return if (scheme == "http" || scheme == "https") "$scheme://$webDomain" else null
    }
}

data class ParsedForm(val username: AutofillId?, val password: AutofillId?, val packageName: String, val target: String) {
    val ids: Array<AutofillId> get() = listOfNotNull(username, password).toTypedArray()
}

object AutofillParser {
    /** Null when the screen has no login fields or nothing may be filled there. */
    fun parse(structure: AssistStructure, pm: PackageManager): ParsedForm? {
        var user: AutofillId? = null
        var pass: AutofillId? = null
        var page: AssistStructure.ViewNode? = null
        fun walk(n: AssistStructure.ViewNode) {
            if (page == null && !n.webDomain.isNullOrBlank()) page = n
            if (n.autofillType == View.AUTOFILL_TYPE_TEXT && n.autofillId != null) {
                when (FieldClassifier.classify(n.autofillHints?.toList() ?: emptyList(), n.inputType, n.idEntry, n.hint)) {
                    FieldKind.PASSWORD -> if (pass == null) pass = n.autofillId
                    FieldKind.USERNAME -> if (user == null) user = n.autofillId
                    null -> {}
                }
            }
            for (i in 0 until n.childCount) walk(n.getChildAt(i))
        }
        for (i in 0 until structure.windowNodeCount) walk(structure.getWindowNodeAt(i).rootViewNode)
        if (user == null && pass == null) return null
        val pkg = structure.activityComponent.packageName
        val trusted = page != null && TrustedBrowsers.isTrusted(pm, pkg)
        val target = FillTarget.of(pkg, page?.webDomain, page?.webScheme, trusted) ?: return null
        return ParsedForm(user, pass, pkg, target)
    }
}
