package app.piry.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.dp

/**
 * The desktop's icon set (desktop/ui/index.html), drawn from the same 16-unit SVG paths so
 * both clients show the same marks. Icons are tinted where they are used.
 */
object PiryIcons {
    private fun icon(name: String, block: ImageVector.Builder.() -> Unit) =
        ImageVector.Builder(name, 16.dp, 16.dp, 16f, 16f).apply(block).build()

    private fun ImageVector.Builder.stroke(d: String, width: Float, round: Boolean = false) {
        addPath(addPathNodes(d), stroke = SolidColor(Color.Black), strokeLineWidth = width, strokeLineCap = if (round) StrokeCap.Round else StrokeCap.Butt)
    }

    private fun ImageVector.Builder.fill(d: String) {
        addPath(addPathNodes(d), fill = SolidColor(Color.Black))
    }

    private fun circle(cx: Float, cy: Float, r: Float) = "M${cx - r} ${cy}a$r $r 0 1 0 ${2 * r} 0a$r $r 0 1 0 ${-2 * r} 0z"

    val lock = icon("lock") { stroke("M4 7V5a4 4 0 0 1 8 0v2M3 7h10v7H3z", 1.5f) }
    val copy = icon("copy") { stroke("M5 5h8v9H5zM3 11V2h7", 1.5f) }
    val eye = icon("eye") {
        stroke("M1 8s2.5-5 7-5 7 5 7 5-2.5 5-7 5-7-5-7-5z", 1.5f)
        fill(circle(8f, 8f, 2f))
    }
    val eyeOff = icon("eye-off") { stroke("M1 8s2.5-5 7-5 7 5 7 5-2.5 5-7 5-7-5-7-5zM2 14 14 2", 1.5f) }
    val search = icon("search") {
        stroke(circle(7f, 7f, 4.5f), 1.5f)
        stroke("m10.5 10.5 4 4", 1.5f)
    }
    val gear = icon("gear") {
        stroke(circle(8f, 8f, 2.3f), 1.5f)
        stroke("M8 1v2.5M8 12.5V15M1 8h2.5M12.5 8H15M3 3l1.8 1.8M11.2 11.2 13 13M13 3l-1.8 1.8M4.8 11.2 3 13", 1.5f)
    }
    val plus = icon("plus") { stroke("M8 2v12M2 8h12", 1.6f) }
    val all = icon("all") { stroke("M2 2h5v5H2zM9 2h5v5H9zM2 9h5v5H2zM9 9h5v5H9z", 1.4f) }
    private const val STAR = "m8 1.8 1.9 4 4.3.5-3.2 2.9.9 4.3L8 11.3l-3.9 2.2.9-4.3-3.2-2.9 4.3-.5z"
    val star = icon("star") { stroke(STAR, 1.4f) }
    val starOn = icon("star-on") {
        fill(STAR)
        stroke(STAR, 1.4f)
    }
    val login = icon("login") {
        stroke(circle(5f, 8f, 3f), 1.4f)
        stroke("M8 8h7M12 8v3M14.5 8v2", 1.4f)
    }
    val password = icon("password") {
        stroke("M1.5 5h13v6h-13z", 1.4f)
        stroke("M4 8h.01M7 8h.01M10 8h.01", 2f, round = true)
    }
    val card = icon("card") { stroke("M1.5 3.5h13v9h-13zM1.5 6.5h13", 1.4f) }
    val identity = icon("identity") {
        stroke("M1.5 3h13v10h-13z", 1.4f)
        stroke(circle(5.5f, 7f, 1.6f), 1.3f)
        stroke("M3 11c.5-1.5 4.5-1.5 5 0M10 6.5h3M10 9h3", 1.3f)
    }
    val note = icon("note") { stroke("M3 1.5h7l3 3v10H3zM5.5 7h5M5.5 9.5h5M5.5 12h3", 1.4f) }
    val apiKey = icon("api_key") { stroke("M2 13.5 7.5 8M5 11l1.5 1.5M10.5 9.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z", 1.4f) }
    val sync = icon("sync") { stroke("M13 6a5.2 5.2 0 0 0-9.6-1.4M3 10a5.2 5.2 0 0 0 9.6 1.4M13 2v4H9M3 14v-4h4", 1.4f) }
    val close = icon("x") { stroke("m3.5 3.5 9 9m0-9-9 9", 1.6f) }
    val warn = icon("warn") {
        stroke("M8 1.8 15 14H1z", 1.4f)
        stroke("M8 6v4M8 11.6v.2", 1.6f, round = true)
    }
    val trash = icon("trash") { stroke("M2.5 4h11M6 4V2h4v2M4 4l.8 10h6.4L12 4M6.8 6.5v5M9.2 6.5v5", 1.4f) }
    val dice = icon("dice") {
        stroke("M2 2h12v12H2z", 1.4f)
        stroke("M5 5h.01M11 5h.01M8 8h.01M5 11h.01M11 11h.01", 2.2f, round = true)
    }
    val download = icon("download") { stroke("M8 1.5v9M4.5 7 8 10.5 11.5 7M2 14.5h12", 1.4f) }
    val upload = icon("upload") { stroke("M8 10.5v-9M4.5 5 8 1.5 11.5 5M2 14.5h12", 1.4f) }
    val folder = icon("folder") { stroke("M1.5 3h5l1.5 2h6.5v8.5h-13z", 1.4f) }
    val check = icon("check") { stroke("m3 8.5 3 3 7-7", 1.8f) }

    /** Not on desktop, which has no Back: the mobile top bar's arrow. */
    val back = icon("back") { stroke("M10 2.5 4.5 8l5.5 5.5", 1.6f) }

    /** Each item type's mark, as in the desktop's filter rail. */
    private val byKind = mapOf(
        "login" to login, "password" to password, "card" to card,
        "identity" to identity, "note" to note, "api_key" to apiKey,
    )

    fun kind(kind: String): ImageVector = byKind[kind] ?: all
}
