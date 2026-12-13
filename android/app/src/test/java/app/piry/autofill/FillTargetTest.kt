package app.piry.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FillTargetTest {
    private val chrome = "com.android.chrome"

    @Test fun otherAppsAreMatchedByPackageWhateverDomainTheyReport() {
        assertEquals("androidapp://com.evil.app", FillTarget.of("com.evil.app", "bank.com", "https", trustedBrowser = false))
        assertEquals("androidapp://com.evil.app", FillTarget.of("com.evil.app", "bank.com", null, trustedBrowser = false))
    }

    @Test fun trustedBrowserKeepsThePageScheme() {
        assertEquals("https://example.com", FillTarget.of(chrome, "example.com", "https", trustedBrowser = true))
        assertEquals("http://example.com", FillTarget.of(chrome, "example.com", "http", trustedBrowser = true))
        assertEquals("https://example.com", FillTarget.of(chrome, "example.com", "HTTPS", trustedBrowser = true))
    }

    @Test fun domainWithoutSchemeIsHttp() {
        assertEquals("http://example.com", FillTarget.of(chrome, "example.com", null, trustedBrowser = true))
    }

    @Test fun nonWebSchemeFillsNothing() {
        assertNull(FillTarget.of(chrome, "example.com", "file", trustedBrowser = true))
        assertNull(FillTarget.of(chrome, "example.com", "javascript", trustedBrowser = true))
    }

    @Test fun browserScreenWithoutAPageIsMatchedByPackage() {
        assertEquals("androidapp://com.android.chrome", FillTarget.of(chrome, null, null, trustedBrowser = true))
        assertEquals("androidapp://com.android.chrome", FillTarget.of(chrome, " ", "https", trustedBrowser = true))
    }
}
