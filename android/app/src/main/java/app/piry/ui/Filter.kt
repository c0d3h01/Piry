package app.piry.ui

import uniffi.piry_ffi.Summary

/** A filter over the vault list: everything, favorites, or one item type. */
sealed interface Category {
    fun admits(s: Summary): Boolean

    data object All : Category {
        override fun admits(s: Summary) = true
    }

    data object Favorites : Category {
        override fun admits(s: Summary) = s.favorite
    }

    data class Kind(val kind: String) : Category {
        override fun admits(s: Summary) = s.kind == kind
    }
}

/** The items in `category` whose name or subtitle contains `query`, ignoring case, in the core's order. */
fun visible(items: List<Summary>, category: Category, query: String): List<Summary> {
    val q = query.trim()
    return items.filter { category.admits(it) && (q.isEmpty() || it.name.contains(q, true) || it.subtitle.contains(q, true)) }
}
