@file:Suppress("DEPRECATION") // Dataset.Builder(RemoteViews)/setValue: still supported, and needed for Android 8-12.

package com.localpasswordvault.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.localpasswordvault.R
import com.localpasswordvault.Session
import com.localpasswordvault.core.Entry
import com.localpasswordvault.core.Totp
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/** Login details captured by a save request, kept in memory until the user confirms (never put in an Intent). */
class PendingSave(val username: String, val password: String, val parsed: ParsedStructure, val created: Long = System.currentTimeMillis())

object AutofillStore {
    private val pending = ConcurrentHashMap<String, PendingSave>()
    private val requestCodes = AtomicInteger(1)

    fun put(save: PendingSave): String {
        val now = System.currentTimeMillis()
        pending.entries.removeIf { now - it.value.created > 10 * 60_000 }
        return UUID.randomUUID().toString().also { pending[it] = save }
    }

    fun take(token: String?): PendingSave? = token?.let { pending.remove(it) }

    fun nextRequestCode() = requestCodes.getAndIncrement()
}

/** Builds the suggestions shown under a login field. */
object Responses {
    fun presentation(context: Context, title: String, subtitle: String = ""): RemoteViews =
        RemoteViews(context.packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle)
            setViewVisibility(R.id.autofill_subtitle, if (subtitle.isEmpty()) View.GONE else View.VISIBLE)
        }

    /**
     * Fill values for one item, or null if it has nothing for these fields. With [copyStep], a login whose item
     * has a 2FA key passes through [AutofillCopyActivity] (invisible) so its current code gets copied as it fills.
     */
    fun dataset(context: Context, entry: Entry, parsed: ParsedStructure, copyStep: Boolean = true): Dataset? {
        val code = if (parsed.otpIds.isNotEmpty()) runCatching { Totp.current(entry.totp).code }.getOrNull() else null
        val subtitle = if (parsed.isOtpOnly) listOf("2FA code", entry.loginName).filter { it.isNotEmpty() }.joinToString(" · ")
        else entry.loginName
        val p = presentation(context, entry.title.ifEmpty { "(untitled)" }, subtitle)
        val b = Dataset.Builder(p)
        var any = false
        if (entry.loginName.isNotEmpty()) for (id in parsed.usernameIds) { b.setValue(id, AutofillValue.forText(entry.loginName), p); any = true }
        if (entry.password.isNotEmpty()) for (id in parsed.passwordIds) { b.setValue(id, AutofillValue.forText(entry.password), p); any = true }
        if (code != null) for (id in parsed.otpIds) { b.setValue(id, AutofillValue.forText(code), p); any = true }
        if (!any) return null
        if (copyStep && Session.autoCopyTotp && parsed.otpIds.isEmpty() && parsed.passwordIds.isNotEmpty() &&
            Totp.isValid(entry.totp)) {
            val intent = Intent(context, AutofillCopyActivity::class.java).putExtra(AutofillCopyActivity.EXTRA_ENTRY, entry.id)
            b.setAuthentication(pendingSender(context, intent))
        }
        return b.build()
    }

    private fun intentSender(context: Context, mode: String, token: String? = null): IntentSender {
        val intent = Intent(context, AutofillActivity::class.java).putExtra(AutofillActivity.EXTRA_MODE, mode)
        token?.let { intent.putExtra(AutofillActivity.EXTRA_TOKEN, it) }
        return pendingSender(context, intent)
    }

    private fun pendingSender(context: Context, intent: Intent): IntentSender {
        // Mutable: Android adds the screen structure to the intent when it starts the activity.
        val flags = PendingIntent.FLAG_CANCEL_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
        return PendingIntent.getActivity(context, AutofillStore.nextRequestCode(), intent, flags).intentSender
    }

    /** "Search vault..." - pick any item by hand. */
    fun pickDataset(context: Context, parsed: ParsedStructure): Dataset {
        val p = presentation(context, "Search vault...",
                             (if (parsed.isOtpOnly) "Choose a 2FA code for " else "Choose an item for ") + Matcher.describe(parsed))
        val b = Dataset.Builder(p)
        for (id in parsed.allIds) b.setValue(id, null, p)
        b.setAuthentication(intentSender(context, AutofillActivity.MODE_PICK))
        return b.build()
    }

    fun saveInfo(parsed: ParsedStructure): SaveInfo? {
        if (parsed.passwordIds.isEmpty()) return null
        val type = SaveInfo.SAVE_DATA_TYPE_PASSWORD or
            (if (parsed.usernameIds.isNotEmpty()) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0)
        val b = SaveInfo.Builder(type, parsed.passwordIds.toTypedArray())
        if (parsed.usernameIds.isNotEmpty()) b.setOptionalIds(parsed.usernameIds.toTypedArray())
        b.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
        return b.build()
    }

    /** Suggestions for an unlocked vault: matching items, then "Search vault...". */
    fun unlockedResponse(context: Context, parsed: ParsedStructure): FillResponse? {
        val vault = Session.vault ?: return null
        val b = FillResponse.Builder()
        for (entry in Matcher.find(vault.entries, parsed).take(8)) dataset(context, entry, parsed)?.let(b::addDataset)
        b.addDataset(pickDataset(context, parsed))
        saveInfo(parsed)?.let { b.setSaveInfo(it) }
        return b.build()
    }

    fun lockedResponse(context: Context, parsed: ParsedStructure): FillResponse {
        val b = FillResponse.Builder()
        b.setAuthentication(parsed.allIds.toTypedArray(), intentSender(context, AutofillActivity.MODE_UNLOCK),
                            presentation(context, "Local Password Vault", "Tap to unlock and fill"))
        saveInfo(parsed)?.let { b.setSaveInfo(it) }
        return b.build()
    }

    fun saveSender(context: Context, token: String): IntentSender = intentSender(context, AutofillActivity.MODE_SAVE, token)
}

class VaultAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val parsed = structure?.let { runCatching { FieldParser.parse(it) }.getOrNull() }
        if (parsed == null || parsed.isEmpty || parsed.packageName == packageName || !Session.vaultExists()) {
            callback.onSuccess(null)
            return
        }
        val response = Responses.unlockedResponse(this, parsed) ?: Responses.lockedResponse(this, parsed)
        callback.onSuccess(response)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Multi-page logins: the username may be on an earlier screen than the password.
        val pages = request.fillContexts.mapNotNull { ctx -> runCatching { FieldParser.parse(ctx.structure) }.getOrNull() }
        val last = pages.lastOrNull()
        val password = pages.lastNotNullOfOrNull { it.passwordValue }
        if (last == null || password.isNullOrEmpty() || last.packageName == packageName) {
            callback.onSuccess()
            return
        }
        val username = pages.lastNotNullOfOrNull { it.usernameValue } ?: ""
        val save = PendingSave(username, password, last)
        if (Build.VERSION.SDK_INT >= 28) {
            callback.onSuccess(Responses.saveSender(this, AutofillStore.put(save)))
        } else if (Session.vault != null) {
            val error = saveLogin(save, update = null)
            if (error == null) callback.onSuccess() else callback.onFailure(error)
        } else {
            callback.onFailure("Unlock Local Password Vault first, then save the login again.")
        }
    }

    private fun <T, R : Any> List<T>.lastNotNullOfOrNull(transform: (T) -> R?): R? =
        asReversed().firstNotNullOfOrNull(transform)
}

/** Add the captured login as a new item, or change the password of [update]. Returns an error message. */
fun saveLogin(save: PendingSave, update: Entry?, title: String? = null): String? = Session.mutate { v ->
    if (update != null) {
        v.updateEntry(update.withPassword(save.password).let {
            val url = Matcher.urlFor(save.parsed)
            if (Matcher.matches(it, save.parsed)) it else it.copy(urls = it.urls + url)
        })
    } else {
        val isEmail = '@' in save.username && '.' in save.username.substringAfter('@')  // needs a dotted domain
        v.addEntry(Entry(
            title = title?.takeIf { it.isNotBlank() } ?: Matcher.suggestTitle(save.parsed),
            username = if (isEmail) "" else save.username,
            email = if (isEmail) save.username else "",
            password = save.password,
            urls = listOf(Matcher.urlFor(save.parsed)),
            source = "Saved by autofill",
        ))
    }
}
