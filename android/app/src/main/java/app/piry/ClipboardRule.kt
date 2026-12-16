package app.piry

/**
 * What Piry can see of the clipboard when it is time to clear a copied secret. Android
 * shows the clipboard only to the app in focus, so from the background Piry sees nothing.
 * In focus it reads only the clip's description, never the text, so Android shows no
 * "pasted from your clipboard" notice.
 */
sealed interface ClipSeen {
    /** Piry is not in focus, so Android hides the clipboard. */
    data object Hidden : ClipSeen

    /** The tag Piry put in the description extras of its own copies, or null for any other clip. */
    data class Visible(val tag: String?) : ClipSeen
}

/** When a copied secret's time is up or the vault locks, and whether to clear (docs/decisions.md D52). */
object ClipboardRule {
    /**
     * Clear when the clipboard still holds the copy tagged `ours`. A clipboard Android
     * hides is cleared too: an emptied clipboard is better than a secret left on it.
     */
    fun shouldClear(ours: String, seen: ClipSeen): Boolean = when (seen) {
        ClipSeen.Hidden -> true
        is ClipSeen.Visible -> seen.tag == ours
    }
}
