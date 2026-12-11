package app.pity.autofill

import android.text.InputType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FieldClassifierTest {
    private val text = InputType.TYPE_CLASS_TEXT

    @Test fun hintsWin() {
        assertEquals(FieldKind.PASSWORD, FieldClassifier.classify(listOf("password"), text, "user", null))
        assertEquals(FieldKind.USERNAME, FieldClassifier.classify(listOf("emailAddress"), text, null, null))
    }

    @Test fun inputTypeVariation() {
        assertEquals(FieldKind.PASSWORD, FieldClassifier.classify(emptyList(), text or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD, null, null))
        assertEquals(FieldKind.USERNAME, FieldClassifier.classify(emptyList(), text or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, null, null))
    }

    @Test fun idAndHintText() {
        assertEquals(FieldKind.PASSWORD, FieldClassifier.classify(emptyList(), text, "login_pwd", null))
        assertEquals(FieldKind.USERNAME, FieldClassifier.classify(emptyList(), text, null, "Email or username"))
        assertNull(FieldClassifier.classify(emptyList(), text, "search_box", "Search"))
    }
}
