package app.piry

/** Idle auto-lock rule, pure so it can be unit tested on the JVM. */
object AutoLock {
    /** Times come from SystemClock.elapsedRealtime(), so setting the wall clock back cannot extend the deadline. */
    fun expired(lastActive: Long, now: Long, timeoutMs: Long): Boolean = now - lastActive >= timeoutMs
}
