package app.piry.ui

import app.piry.ui.RecoveryConfirm.Status
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class RecoveryConfirmTest {
    private val key = "ABCD-EFGH-IJKL"

    @Test fun onlyTheAskedGroupMatches() {
        val c = RecoveryConfirm(key, 2)
        assertEquals(Status.Empty, c.check(""))
        assertEquals(Status.Typing, c.check("ef"))
        assertEquals(Status.Match, c.check("efgh"))
        assertEquals(Status.Match, c.check(" EFGH "))
        assertEquals(Status.Wrong, c.check("EFGX"))
        assertEquals(Status.Wrong, c.check("ABCD"))
    }

    @Test fun anyGroupCanBeAsked() {
        val asked = (0 until 200).map { RecoveryConfirm.of(key, Random(it)).group }.toSet()
        assertEquals(setOf(1, 2, 3), asked)
        assertTrue(RecoveryConfirm.of(key).check("IJKL") != Status.Empty)
    }
}
