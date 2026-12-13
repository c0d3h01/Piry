package app.piry

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoLockTest {
    private val unlockedAt = 1_000_000L
    private val fiveMinutes = 5 * 60 * 1000L

    @Test fun staysUnlockedWithinFiveMinutes() {
        assertFalse(AutoLock.expired(unlockedAt, unlockedAt, fiveMinutes))
        assertFalse(AutoLock.expired(unlockedAt, unlockedAt + fiveMinutes - 1, fiveMinutes))
    }

    @Test fun locksAtTheDeadline() {
        assertTrue(AutoLock.expired(unlockedAt, unlockedAt + fiveMinutes, fiveMinutes))
        assertTrue(AutoLock.expired(unlockedAt, unlockedAt + 24 * 60 * fiveMinutes, fiveMinutes))
    }
}
