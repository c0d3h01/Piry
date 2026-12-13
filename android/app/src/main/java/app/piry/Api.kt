package app.piry

import uniffi.piry_ffi.HttpRequest
import java.net.HttpURLConnection
import java.net.URL

/** Minimal HTTPS client for the Piry API (docs/design.md §3). Never logs bodies. */
class Api(private val baseUrl: String, private val token: String? = null) {

    /** Returns the status and body for every status. */
    fun send(method: String, path: String, body: String? = null): Pair<Int, String> {
        val conn = URL(baseUrl.trimEnd('/') + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            token?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toByteArray()) }
            }
            val status = conn.responseCode
            val text = (if (status < 400) conn.inputStream else conn.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
            return status to text
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Runs a core flow (docs/design.md §4.1): sends each request it names and hands it the
     * answer, until it names none. A refused request throws `PiryException.Server`.
     */
    fun drive(next: (UShort?, String?) -> HttpRequest?) {
        var req = next(null, null)
        while (req != null) {
            val (status, body) = send(req.method, req.path, req.body)
            req = next(status.toUShort(), body)
        }
    }

    fun logout() = send("POST", "/v1/logout", "{}")
}
