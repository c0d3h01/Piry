package app.piry.ui

/**
 * The user types one group of the recovery key back from their written copy, to show they
 * have it. `group` counts from 1. Desktop asks for the same (setup.js `recoveryKey`).
 */
class RecoveryConfirm(key: String, val group: Int) {
    private val want = key.split('-')[group - 1]

    enum class Status { Empty, Typing, Wrong, Match }

    fun check(input: String): Status {
        val typed = input.trim().uppercase()
        return when {
            typed.isEmpty() -> Status.Empty
            typed == want -> Status.Match
            typed.length < want.length -> Status.Typing
            else -> Status.Wrong
        }
    }

    companion object {
        /** A random group of `key`, so the user cannot learn which one is asked. */
        fun of(key: String, random: kotlin.random.Random = kotlin.random.Random): RecoveryConfirm =
            RecoveryConfirm(key, 1 + random.nextInt(key.split('-').size))
    }
}
