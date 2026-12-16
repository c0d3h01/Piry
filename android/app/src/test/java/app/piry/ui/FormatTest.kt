package app.piry.ui

import org.junit.Assert.assertEquals
import org.junit.Test

class FormatTest {
    @Test fun clockShowsMinutesAndSeconds() {
        assertEquals("4:57", clock(297))
        assertEquals("60:00", clock(3600))
        assertEquals("0:00", clock(-3))
    }

    @Test fun durationsReadAsWords() {
        assertEquals("1 minute", duration(60))
        assertEquals("5 minutes", duration(300))
        assertEquals("1 hour", duration(3600))
        assertEquals("2 hours", duration(7200))
        assertEquals(listOf("1m", "5m", "15m", "30m", "1h"), listOf(60L, 300, 900, 1800, 3600).map(::shortDuration))
    }
}
