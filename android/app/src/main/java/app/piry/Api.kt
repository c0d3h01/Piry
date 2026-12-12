package app.piry

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Minimal HTTPS client for the Piry API (docs/design.md §3). Never logs bodies. */
class Api(private val baseUrl: String, private val token: String? = null) {

    /** `body` is kept for 409 handling; it is not part of the message so it never reaches logs. */
    class HttpException(val status: Int, val code: String, val body: String) : Exception("HTTP $status $code")

    fun call(method: String, path: String, body: String? = null): String {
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
            if (status >= 400) {
                val code = runCatching { JSONObject(text).optString("error") }.getOrDefault("")
                throw HttpException(status, code, text)
            }
            return text
        } finally {
            conn.disconnect()
        }
    }

    fun prelogin(email: String) = call("POST", "/v1/prelogin", JSONObject().put("email", email).toString())
    fun register(registrationJson: String) = call("POST", "/v1/register", registrationJson)
    fun login(email: String, authKey: String) =
        JSONObject(call("POST", "/v1/login", JSONObject().put("email", email).put("auth_key", authKey).toString()))
    fun logout() = call("POST", "/v1/logout", "{}")
    fun sync(since: Long) = call("GET", "/v1/sync?since=$since")
}
