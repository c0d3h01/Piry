package app.piry

/** Idle auto-lock rule, pure so it can be unit tested on the JVM. */
object AutoLock {
    const val TIMEOUT_MS = 5 * 60 * 1000L

    /** Times come from SystemClock.elapsedRealtime(), so setting the wall clock back cannot extend the deadline. */
    fun expired(lastActive: Long, now: Long): Boolean = now - lastActive >= TIMEOUT_MS
}
