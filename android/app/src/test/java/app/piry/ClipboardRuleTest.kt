package app.piry

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipboardRuleTest {
    private val ours = "3f1c0d6e-tag"

    @Test fun clearsWhenTheClipboardStillHoldsPirysCopy() {
        assertTrue(ClipboardRule.shouldClear(ours, ClipSeen.Visible(ours)))
    }

    @Test fun keepsWhatTheUserCopiedSince() {
        assertFalse(ClipboardRule.shouldClear(ours, ClipSeen.Visible(null)))
        assertFalse(ClipboardRule.shouldClear(ours, ClipSeen.Visible("an-older-piry-copy")))
    }

    @Test fun clearsWhenAndroidHidesTheClipboard() {
        assertTrue(ClipboardRule.shouldClear(ours, ClipSeen.Hidden))
    }
}
