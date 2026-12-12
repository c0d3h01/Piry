package app.piry.autofill

import android.content.pm.PackageManager

/**
 * Browsers whose reported web domain autofill trusts (docs/decisions.md D28). Any app can put
 * any webDomain in its view tree, so trust needs both the package name and the SHA-256 of its
 * release signing certificate, as published in Google's list of privileged browsers
 * (https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json).
 */
object TrustedBrowsers {
    val pinned: Map<String, String> = mapOf(
        "com.android.chrome" to "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83",
        "org.mozilla.firefox" to "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04",
        "com.brave.browser" to "9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC",
        "com.microsoft.emmx" to "01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9",
        "com.sec.android.app.sbrowser" to "34:DF:0E:7A:9F:1C:F1:89:2E:45:C0:56:B4:97:3C:D8:1C:CF:14:8A:40:50:D1:1A:EA:4A:C5:A6:5F:90:0A:42",
        "com.duckduckgo.mobile.android" to "BB:7B:B3:1C:57:3C:46:A1:DA:7F:C5:C5:28:A6:AC:F4:32:10:84:56:FE:EC:50:81:0C:7F:33:69:4E:B3:D2:D4",
        "com.vivaldi.browser" to "E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E",
    )

    /** True when [packageName] is pinned and [signedBy] confirms its certificate digest. */
    fun isTrusted(packageName: String, signedBy: (sha256: ByteArray) -> Boolean): Boolean =
        pinned[packageName]?.let { signedBy(digest(it)) } ?: false

    /** Android also accepts a certificate the app rotated away from with a signed proof, so a key rotation keeps the browser trusted. */
    fun isTrusted(pm: PackageManager, packageName: String): Boolean =
        isTrusted(packageName) { pm.hasSigningCertificate(packageName, it, PackageManager.CERT_INPUT_SHA256) }

    fun digest(fingerprint: String): ByteArray = fingerprint.split(':').map { it.toInt(16).toByte() }.toByteArray()
}
