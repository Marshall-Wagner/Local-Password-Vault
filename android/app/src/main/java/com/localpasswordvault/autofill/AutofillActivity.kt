package com.localpasswordvault.autofill

import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Parcelable
import android.view.MotionEvent
import android.view.autofill.AutofillManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.localpasswordvault.Session
import com.localpasswordvault.SystemBarIcons
import com.localpasswordvault.applyScreenshotBlocking
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.core.Entry
import com.localpasswordvault.core.Totp
import com.localpasswordvault.ui.CheckRow
import com.localpasswordvault.ui.FieldRow
import com.localpasswordvault.ui.Muted
import com.localpasswordvault.ui.ScreenScaffold
import com.localpasswordvault.ui.Section
import com.localpasswordvault.ui.StrengthMeter
import com.localpasswordvault.ui.Toned
import com.localpasswordvault.ui.UnlockForm
import com.localpasswordvault.ui.subtitle
import com.localpasswordvault.ui.theme.AppTheme
import com.localpasswordvault.ui.theme.Tones

/**
 * Opened from an autofill suggestion: unlock the vault, pick an item by hand, or confirm saving a login.
 * Runs on top of the app being filled and returns the result to Android's autofill framework.
 */
class AutofillActivity : ComponentActivity() {
    companion object {
        const val EXTRA_MODE = "mode"
        const val EXTRA_TOKEN = "token"
        const val MODE_UNLOCK = "unlock"
        const val MODE_PICK = "pick"
        const val MODE_SAVE = "save"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        val mode = intent.getStringExtra(EXTRA_MODE)
        val save = if (mode == MODE_SAVE) AutofillStore.take(intent.getStringExtra(EXTRA_TOKEN)) else null
        val parsed = save?.parsed ?: structure()?.let { runCatching { FieldParser.parse(it) }.getOrNull() }
        if (mode == null || parsed == null || (mode == MODE_SAVE && save == null)) {
            finish()
            return
        }
        setContent {
            val block = Session.blockScreenshots
            LaunchedEffect(block) { applyScreenshotBlocking(this@AutofillActivity, block) }
            AppTheme(Session.appearance) {
                SystemBarIcons(this)
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    AutofillContent(mode, parsed, save)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun structure(): AssistStructure? =
        if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        else intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)

    override fun dispatchTouchEvent(ev: MotionEvent?): Boolean {
        Session.touch()
        return super.dispatchTouchEvent(ev)
    }

    /** Hand the suggestions (FillResponse) or the chosen item (Dataset) back to Android. */
    fun finishWith(result: Parcelable?) {
        if (result != null) setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, result))
        finish()
    }

    @Composable
    private fun AutofillContent(mode: String, parsed: ParsedStructure, save: PendingSave?) {
        val vault = Session.vault
        val where = Matcher.describe(parsed)
        when {
            !Session.vaultExists() -> ScreenScaffold("Local Password Vault", onBack = { finish() }) {
                Muted("There is no vault on this phone yet. Open Local Password Vault and create one first.")
                Button(onClick = { finish() }) { Text("Close") }
            }
            vault == null -> ScreenScaffold("Local Password Vault", onBack = { finish() }) {
                Muted(if (mode == MODE_SAVE) "Unlock your vault to save the login for $where."
                      else "Unlock your vault to fill in $where.")
                UnlockForm("Unlock your vault") {
                    if (mode == MODE_UNLOCK) finishWith(Responses.unlockedResponse(this@AutofillActivity, parsed))
                }
            }
            mode == MODE_UNLOCK -> LaunchedEffect(Unit) { finishWith(Responses.unlockedResponse(this@AutofillActivity, parsed)) }
            mode == MODE_PICK -> PickItem(parsed)
            else -> SaveLogin(save!!)
        }
    }

    @Composable
    private fun PickItem(parsed: ParsedStructure) {
        val vault = Session.vault ?: return
        val revision = Session.revision
        var query by remember { mutableStateOf("") }
        var rememberHere by remember { mutableStateOf(true) }
        val where = Matcher.describe(parsed)
        val all = remember(revision) { vault.entries.filter { Matcher.usable(it, parsed) } }
        val suggested = remember(all) { Matcher.find(all, parsed) }
        val shown = remember(all, query) {
            all.filter { it.matches(query) && it !in suggested }.sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.title })
        }

        fun choose(entry: Entry) {
            var chosen = entry
            if (rememberHere && !Matcher.matches(entry, parsed)) {
                val updated = entry.copy(urls = entry.urls + Matcher.urlFor(parsed))
                if (Session.mutate { it.updateEntry(updated) } == null) chosen = updated
            }
            if (Session.autoCopyTotp && !parsed.isOtpOnly && parsed.otpIds.isEmpty()) {
                runCatching { Totp.current(chosen.totp) }.getOrNull()?.let { Session.copy(it.code, "2FA code") }
            }
            finishWith(Responses.dataset(this, chosen, parsed, copyStep = false))
        }

        @Composable
        fun Item(e: Entry) {
            Column(Modifier.fillMaxWidth().clickable { choose(e) }.padding(vertical = 10.dp)) {
                Text(e.title.ifEmpty { "(untitled)" }, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                val sub = e.subtitle()
                if (sub.isNotEmpty()) Muted(sub)
            }
            HorizontalDivider(color = Tones.border)
        }

        ScreenScaffold("Fill in $where", onBack = { finish() }) {
            CheckRow(if (parsed.trustedDomain != null) "Remember this site for the item I choose"
                     else "Remember this app for the item I choose", rememberHere) { rememberHere = it }
            if (parsed.trustedDomain == null) {
                Muted("App: ${parsed.packageName}. Only choose an item if you trust this app - it will receive " +
                      (if (parsed.isOtpOnly) "the 2FA code." else "the username and password."))
            }
            OutlinedTextField(query, { query = it }, singleLine = true, placeholder = { Text("Search") },
                              leadingIcon = { Icon(Icons.Filled.Search, null) }, modifier = Modifier.fillMaxWidth())
            if (suggested.isNotEmpty() && query.isEmpty()) {
                Text("Suggested for $where", color = Tones.muted, style = MaterialTheme.typography.labelLarge)
                Column { for (e in suggested) Item(e) }
                Text("All items", color = Tones.muted, style = MaterialTheme.typography.labelLarge)
            }
            Column { for (e in shown) Item(e) }
            if (all.isEmpty()) {
                Muted(if (parsed.isOtpOnly) "No items have a 2FA key yet. Add one in the item's \"Two-factor authentication\" section."
                      else "Your vault has no logins yet.")
            }
        }
    }

    @Composable
    private fun SaveLogin(save: PendingSave) {
        val vault = Session.vault ?: return
        val where = Matcher.describe(save.parsed)
        val candidates = remember { Matcher.find(vault.entries, save.parsed) }
        val sameLogin = candidates.firstOrNull { it.loginName.equals(save.username, ignoreCase = true) }
        var target by remember { mutableStateOf(sameLogin) } // null = new item
        var title by remember { mutableStateOf(Matcher.suggestTitle(save.parsed)) }
        var error by remember { mutableStateOf<String?>(null) }
        val report = remember { Entropy.analyze(save.password, Entropy.userInputsFor(title, save.username, urls = listOf(where))) }

        ScreenScaffold("Save login?", onBack = { finish() }) {
            Muted("Save the login you just used on $where in Local Password Vault?")
            Section {
                FieldRow("Username", save.username)
                FieldRow("Password", save.password, secret = true)
                StrengthMeter(report)
            }
            Section {
                Row(Modifier.fillMaxWidth().clickable { target = null }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(target == null, { target = null })
                    Text("Add as a new item")
                }
                if (target == null) {
                    OutlinedTextField(title, { title = it }, label = { Text("Title") }, singleLine = true,
                                      modifier = Modifier.fillMaxWidth())
                }
                for (c in candidates) {
                    Row(Modifier.fillMaxWidth().clickable { target = c }, verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(target?.id == c.id, { target = c })
                        Text("Update the password of \"${c.title}\"" + (if (c.loginName.isNotEmpty()) " (${c.loginName})" else ""))
                    }
                }
                if (target != null) Muted("The old password is kept in the item's password history.")
            }
            error?.let { Toned(it, "danger") }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    val problem = saveLogin(save, target, title)
                    if (problem != null) error = problem else {
                        Session.message = "Login saved."
                        finish()
                    }
                }) { Text("Save") }
                OutlinedButton(onClick = { finish() }) { Text("Not now") }
            }
        }
    }
}
