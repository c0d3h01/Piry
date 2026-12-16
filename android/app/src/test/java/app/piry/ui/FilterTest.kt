package app.piry.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import uniffi.piry_ffi.Summary

class FilterTest {
    private fun s(id: String, kind: String, name: String, subtitle: String = "", favorite: Boolean = false) =
        Summary(id, kind, name, subtitle, null, favorite, false)

    private val items = listOf(
        s("1", "login", "GitHub", "k.varga@fieldmail.net", favorite = true),
        s("2", "card", "Visa debit", "•••• 4242"),
        s("3", "login", "Fastmail", "k@varga.dev"),
        s("4", "note", "Guest Wi-Fi"),
    )

    private fun ids(c: Category, q: String = "") = visible(items, c, q).map { it.id }

    @Test fun categoriesPickTheirItemsInTheCoresOrder() {
        assertEquals(listOf("1", "2", "3", "4"), ids(Category.All))
        assertEquals(listOf("1"), ids(Category.Favorites))
        assertEquals(listOf("1", "3"), ids(Category.Kind("login")))
        assertEquals(emptyList<String>(), ids(Category.Kind("api_key")))
    }

    @Test fun searchMatchesNameOrSubtitleIgnoringCaseAndSpaces() {
        assertEquals(listOf("1", "3"), ids(Category.All, "  VARGA "))
        assertEquals(listOf("4"), ids(Category.All, "wi-fi"))
        assertEquals(listOf("3"), ids(Category.Kind("login"), "fast"))
        assertEquals(emptyList<String>(), ids(Category.Favorites, "fast"))
    }
}
