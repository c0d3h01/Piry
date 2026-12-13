package app.piry.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TrustedBrowsersTest {
    // Release certificates from https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
    private val chromeCert = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
    private val firefoxCert = "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04"
    private val otherCert = List(32) { "AB" }.joinToString(":")

    private fun signedWith(cert: String): (ByteArray) -> Boolean = { it.contentEquals(TrustedBrowsers.digest(cert)) }

    @Test fun pinnedBrowserSignedWithItsCertificateIsTrusted() {
        assertTrue(TrustedBrowsers.isTrusted("com.android.chrome", signedWith(chromeCert)))
        assertTrue(TrustedBrowsers.isTrusted("org.mozilla.firefox", signedWith(firefoxCert)))
    }

    @Test fun lookAlikeSignedWithAnotherCertificateIsNot() {
        assertFalse(TrustedBrowsers.isTrusted("com.android.chrome", signedWith(otherCert)))
        assertFalse(TrustedBrowsers.isTrusted("com.android.chrome", signedWith(firefoxCert)))
    }

    @Test fun unpinnedAppIsNeverTrusted() {
        assertFalse(TrustedBrowsers.isTrusted("com.example.browser") { true })
    }

    @Test fun everyPinIsASha256Digest() {
        for ((pkg, cert) in TrustedBrowsers.pinned) assertEquals(pkg, 32, TrustedBrowsers.digest(cert).size)
    }

    /** Android 11+ hides packages the manifest does not declare, which would fail every check. */
    @Test fun manifestQueriesEveryPinnedBrowser() {
        val manifest = listOf("src/main/AndroidManifest.xml", "app/src/main/AndroidManifest.xml").map(::File).first { it.exists() }
        val queried = Regex("""<package android:name="([^"]+)"""").findAll(manifest.readText()).map { it.groupValues[1] }.toSet()
        assertEquals(TrustedBrowsers.pinned.keys, queried)
    }
}
