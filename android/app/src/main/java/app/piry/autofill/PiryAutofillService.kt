package app.piry.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import app.piry.Vault
import org.json.JSONObject
import uniffi.piry_ffi.PiryClient

/**
 * Offers matching logins. Matching is done by the core (same registrable domain,
 * no https→http downgrade; apps by exact package). A web page counts only in a
 * pinned browser ([TrustedBrowsers]). When locked, the response asks the user to
 * unlock first. Saving new logins from forms is not implemented yet.
 */
class PiryAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.last().structure
        val form = AutofillParser.parse(structure, packageManager)
        if (form == null || form.packageName == packageName || !Vault.isSetUp) return callback.onSuccess(null)
        // Any app can trigger a fill request, so it never counts as activity.
        Vault.checkAutoLock()
        val client = Vault.client
        if (client != null) return callback.onSuccess(buildResponse(this, client, form))
        val intent = Intent(this, AutofillUnlockActivity::class.java)
        val sender = PendingIntent.getActivity(this, 1, intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE).intentSender
        callback.onSuccess(FillResponse.Builder().setAuthentication(form.ids, sender, presentation(this, "Unlock Piry")).build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) = callback.onSuccess()

    companion object {
        fun presentation(ctx: Context, text: String) = RemoteViews(ctx.packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, text)
        }

        /** Null when nothing matches, so the system shows no Piry UI at all. */
        @Suppress("DEPRECATION") // Dataset.Builder(RemoteViews) is the only API below API 33.
        fun buildResponse(ctx: Context, client: PiryClient, form: ParsedForm): FillResponse? {
            val matches = client.matchingLogins(form.target)
            if (matches.isEmpty()) return null
            val b = FillResponse.Builder()
            for (m in matches.take(10)) {
                val login = JSONObject(client.getJson(m.id)).optJSONObject("login") ?: continue
                val ds = Dataset.Builder(presentation(ctx, "${m.name} · ${m.subtitle}"))
                form.username?.let { ds.setValue(it, AutofillValue.forText(login.optString("username"))) }
                form.password?.let { ds.setValue(it, AutofillValue.forText(login.optString("password"))) }
                b.addDataset(ds.build())
            }
            return b.build()
        }

    }
}
