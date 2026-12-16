package app.piry

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoLockTest {
    private val unlockedAt = 1_000_000L
    private val fiveMinutes = 5 * 60 * 1000L
    private val choices = listOf(60L, 300L, 900L, 1800L, 3600L)

    @Test fun staysUnlockedWithinFiveMinutes() {
        assertFalse(AutoLock.expired(unlockedAt, unlockedAt, fiveMinutes))
        assertFalse(AutoLock.expired(unlockedAt, unlockedAt + fiveMinutes - 1, fiveMinutes))
    }

    @Test fun locksAtTheDeadline() {
        assertTrue(AutoLock.expired(unlockedAt, unlockedAt + fiveMinutes, fiveMinutes))
        assertTrue(AutoLock.expired(unlockedAt, unlockedAt + 24 * 60 * fiveMinutes, fiveMinutes))
    }

    @Test fun remainingCountsDownToZeroAndStaysThere() {
        assertEquals(fiveMinutes, AutoLock.remainingMs(unlockedAt, unlockedAt, fiveMinutes))
        assertEquals(1L, AutoLock.remainingMs(unlockedAt, unlockedAt + fiveMinutes - 1, fiveMinutes))
        assertEquals(0L, AutoLock.remainingMs(unlockedAt, unlockedAt + 2 * fiveMinutes, fiveMinutes))
    }

    @Test fun aStoredChoiceIsUsed() {
        for (c in choices) assertEquals(c, AutoLock.intervalSecs(c, choices, 300))
    }

    @Test fun anythingOffTheCoresListReadsAsTheDefault() {
        for (bad in listOf(null, 0L, -1L, 7L, 86_400L, Long.MAX_VALUE)) assertEquals(300L, AutoLock.intervalSecs(bad, choices, 300))
    }
}
