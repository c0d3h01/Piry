package app.pity.autofill

import android.app.assist.AssistStructure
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

data class ParsedForm(val username: AutofillId?, val password: AutofillId?, val webDomain: String?, val packageName: String) {
    val ids: Array<AutofillId> get() = listOfNotNull(username, password).toTypedArray()

    /** What to match saved URIs against: the web page for browsers, the app package otherwise. */
    val target: String get() = webDomain?.let { "https://$it" } ?: "androidapp://$packageName"
}

object AutofillParser {
    fun parse(structure: AssistStructure): ParsedForm? {
        var user: AutofillId? = null
        var pass: AutofillId? = null
        var domain: String? = null
        fun walk(n: AssistStructure.ViewNode) {
            n.webDomain?.takeIf { it.isNotBlank() }?.let { if (domain == null) domain = it }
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
        return ParsedForm(user, pass, domain, structure.activityComponent.packageName)
    }
}
