package app.piry.ui

/** "4:57" from seconds. */
fun clock(secs: Long): String {
    val s = secs.coerceAtLeast(0)
    return "${s / 60}:${(s % 60).toString().padStart(2, '0')}"
}

/** "5 minutes", "1 hour" from seconds. */
fun duration(secs: Long): String =
    if (secs % 3600 == 0L) plural(secs / 3600, "hour") else plural(secs / 60, "minute")

/** "5m", "1h": the auto-lock choices on a segmented control. */
fun shortDuration(secs: Long): String = if (secs % 3600 == 0L) "${secs / 3600}h" else "${secs / 60}m"

fun plural(n: Long, word: String) = "$n $word${if (n == 1L) "" else "s"}"
