package app.piry

import java.net.URI
import java.net.URISyntaxException

/**
 * A sync server address that passed [parse]: https, a host, no credentials, query or
 * fragment, and no trailing slash. Plain http is accepted only for the machine running
 * the app or the emulator's host, and only in debug builds (docs/decisions.md D51).
 */
@JvmInline
value class ServerUrl private constructor(val value: String) {
    override fun toString() = value

    sealed interface Problem {
        data object Empty : Problem
        data object Malformed : Problem
        data object NotHttps : Problem
    }

    companion object {
        /** Also listed in src/debug/res/xml/network_security_config.xml, which lets debug builds reach them. */
        private val LOCAL_HOSTS = setOf("localhost", "127.0.0.1", "10.0.2.2")

        fun parse(input: String, debugBuild: Boolean): Result {
            val text = input.trim()
            if (text.isEmpty() || text == "https://") return Result.Invalid(Problem.Empty)
            val uri = try {
                URI(text)
            } catch (_: URISyntaxException) {
                return Result.Invalid(Problem.Malformed)
            }
            val scheme = uri.scheme?.lowercase() ?: return Result.Invalid(Problem.NotHttps)
            val host = uri.host?.lowercase()
            if (host.isNullOrEmpty() || uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) {
                return Result.Invalid(Problem.Malformed)
            }
            val cleartextOk = debugBuild && scheme == "http" && host in LOCAL_HOSTS
            if (scheme != "https" && !cleartextOk) return Result.Invalid(Problem.NotHttps)
            val port = if (uri.port == -1) "" else ":${uri.port}"
            val path = (uri.rawPath ?: "").trimEnd('/')
            return Result.Valid(ServerUrl("$scheme://$host$port$path"))
        }
    }

    sealed interface Result {
        data class Valid(val url: ServerUrl) : Result
        data class Invalid(val problem: Problem) : Result
    }
}
