package app.piry

/** Idle auto-lock rules, pure so they can be unit tested on the JVM. */
object AutoLock {
    /** Times come from SystemClock.elapsedRealtime(), so setting the wall clock back cannot extend the deadline. */
    fun expired(lastActive: Long, now: Long, timeoutMs: Long): Boolean = now - lastActive >= timeoutMs

    /** Milliseconds until [expired] turns true, never below zero. */
    fun remainingMs(lastActive: Long, now: Long, timeoutMs: Long): Long = (timeoutMs - (now - lastActive)).coerceAtLeast(0)

    /**
     * The interval to use for a stored choice. A value that is not one of the core's choices,
     * or none at all, reads as the default, so a damaged or hand-edited preference cannot
     * turn auto-lock off (docs/decisions.md D39).
     */
    fun intervalSecs(stored: Long?, choices: List<Long>, default: Long): Long = stored?.takeIf { it in choices } ?: default
}
