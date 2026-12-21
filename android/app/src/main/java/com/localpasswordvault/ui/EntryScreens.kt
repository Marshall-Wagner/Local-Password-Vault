package com.localpasswordvault.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.localpasswordvault.Nav
import com.localpasswordvault.Screen
import com.localpasswordvault.Session
import com.localpasswordvault.core.CustomField
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.core.Entry
import com.localpasswordvault.core.ITEM_TYPES
import com.localpasswordvault.core.ITEM_TYPE_LABELS
import com.localpasswordvault.core.Totp
import com.localpasswordvault.core.TotpException
import com.localpasswordvault.ui.theme.MonoFamily
import com.localpasswordvault.ui.theme.Tones
import java.text.DateFormat
import java.util.Date

fun formatTime(seconds: Double): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date((seconds * 1000).toLong()))

/** One labelled value with copy (and show/hide for secrets). */
@Composable
fun FieldRow(label: String, value: String, secret: Boolean = false, mono: Boolean = false,
             extra: @Composable () -> Unit = {}) {
    if (value.isEmpty()) return
    var shown by remember(value) { mutableStateOf(!secret) }
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(label, color = Tones.muted, style = MaterialTheme.typography.labelMedium)
            SelectionContainer {
                Text(if (shown) value else MASK, style = MaterialTheme.typography.bodyLarge,
                     fontFamily = if (mono || (secret && shown)) MonoFamily else null)
            }
        }
        extra()
        if (secret) {
            IconButton(onClick = { shown = !shown }) {
                Icon(if (shown) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, if (shown) "Hide $label" else "Show $label")
            }
        }
        IconButton(onClick = { Session.copy(value, label, secret) }) { Icon(Icons.Filled.ContentCopy, "Copy $label") }
    }
}

@Composable
fun DetailScreen(id: String) {
    val vault = Session.vault ?: return
    val revision = Session.revision
    val entry = remember(revision, id) { vault.getEntry(id) }
    if (entry == null) {
        LaunchedEffect(Unit) { Nav.back() }
        return
    }
    var confirmDelete by remember { mutableStateOf(false) }
    var showHistory by remember { mutableStateOf(false) }
    val uriHandler = LocalUriHandler.current
    val report = remember(entry.password, entry.title, entry.username, entry.email, entry.urls) {
        if (entry.password.isEmpty()) null else Entropy.analyze(entry.password, Entropy.entryUserInputs(entry))
    }

    ScreenScaffold(
        title = entry.title.ifEmpty { "(untitled)" },
        actions = {
            IconButton(onClick = { Nav.go(Screen.Edit(id)) }) { Icon(Icons.Filled.Edit, "Edit") }
            IconButton(onClick = { confirmDelete = true }) { Icon(Icons.Filled.Delete, "Delete") }
        },
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(typeIcon(entry.itemType), null, tint = Tones.muted)
            Spacer(Modifier.width(8.dp))
            Muted(listOf(ITEM_TYPE_LABELS[entry.itemType] ?: entry.itemType, entry.folder.let { if (it.isEmpty()) "" else "Folder: $it" })
                      .filter { it.isNotEmpty() }.joinToString("  ·  "))
        }
        if (entry.username.isNotEmpty() || entry.email.isNotEmpty() || entry.password.isNotEmpty() || entry.urls.isNotEmpty()) {
            Section {
                FieldRow("Username", entry.username)
                FieldRow("Email", entry.email)
                FieldRow("Password", entry.password, secret = true)
                if (report != null) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) { StrengthMeter(report) }
                        Spacer(Modifier.width(8.dp))
                        OutlinedButton(onClick = { Nav.go(Screen.CrackTimeFor(id)) }) { Text("Time to crack") }
                    }
                    for (w in report.warnings) Toned("• $w", if (report.score <= 1) "danger" else "warning")
                }
                for (url in entry.urls) {
                    FieldRow("Website", url) {
                        IconButton(onClick = {
                            val target = if ("://" in url) url else "https://$url"
                            runCatching { uriHandler.openUri(target) }
                                .onFailure { Session.message = "No app can open that address." }
                        }) { Icon(Icons.AutoMirrored.Filled.OpenInNew, "Open website") }
                    }
                }
            }
        }
        if (entry.totp.isNotEmpty()) TotpSection(entry.totp)
        if (entry.customFields.isNotEmpty()) {
            Section("More fields") {
                for (f in entry.customFields) FieldRow(f.name.ifEmpty { "Field" }, f.value, secret = f.hidden)
            }
        }
        if (entry.notes.isNotEmpty()) {
            Section("Notes") {
                SelectionContainer { Text(entry.notes, style = MaterialTheme.typography.bodyLarge) }
            }
        }
        if (entry.passwordHistory.isNotEmpty()) {
            Section {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Password history (${entry.passwordHistory.size})", Modifier.weight(1f),
                         style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    TextButton(onClick = { showHistory = !showHistory }) { Text(if (showHistory) "Hide" else "Show") }
                }
                if (showHistory) {
                    for (h in entry.passwordHistory) FieldRow("Used until ${formatTime(h.retired)}", h.password, secret = true)
                }
            }
        }
        Section {
            if (entry.source.isNotEmpty()) StatRow("Imported from", entry.source)
            StatRow("Created", formatTime(entry.created))
            StatRow("Last changed", formatTime(entry.modified))
        }
    }

    if (confirmDelete) {
        ConfirmDialog("Delete item?", "Delete \"${entry.title}\"? This can't be undone.", "Delete", danger = true,
                      onConfirm = {
                          confirmDelete = false
                          val error = Session.mutate { it.deleteEntry(id) }
                          if (error != null) Session.message = error else {
                              Session.message = "Deleted \"${entry.title}\"."
                              Nav.back()
                          }
                      }, onDismiss = { confirmDelete = false })
    }
}

/** Editable copy of a custom field. */
private class FieldDraft(name: String, value: String, hidden: Boolean) {
    var name by mutableStateOf(name)
    var value by mutableStateOf(value)
    var hidden by mutableStateOf(hidden)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EditScreen(id: String?, initialType: String) {
    val vault = Session.vault ?: return
    val original = remember(id) { id?.let { vault.getEntry(it) } }
    if (id != null && original == null) {
        LaunchedEffect(Unit) { Nav.back() }
        return
    }
    val e = remember(id) { original ?: Entry(title = "", itemType = initialType) }
    var itemType by remember { mutableStateOf(e.itemType) }
    var title by remember { mutableStateOf(e.title) }
    var username by remember { mutableStateOf(e.username) }
    var email by remember { mutableStateOf(e.email) }
    var password by remember { mutableStateOf(e.password) }
    var urls by remember { mutableStateOf(e.urls.joinToString("\n")) }
    var folder by remember { mutableStateOf(e.folder) }
    var totp by remember { mutableStateOf(e.totp) }
    var notes by remember { mutableStateOf(e.notes) }
    val fields = remember { mutableStateListOf<FieldDraft>().apply { e.customFields.forEach { add(FieldDraft(it.name, it.value, it.hidden)) } } }
    var error by remember { mutableStateOf<String?>(null) }
    var showGenerator by remember { mutableStateOf(false) }
    var confirmDiscard by remember { mutableStateOf(false) }
    var folderMenu by remember { mutableStateOf(false) }
    var qrProblem by remember { mutableStateOf<String?>(null) }
    val folders = remember { vault.folders() }
    val qr = rememberQrReader { result ->
        when (result) {
            is QrResult.Problem -> qrProblem = result.message
            is QrResult.Link -> {
                qrProblem = null
                totp = result.text
                // A new item gets its name and account from the QR code when those are still empty.
                val p = Totp.parse(result.text)
                if (title.isBlank() && p.issuer.isNotEmpty()) title = p.issuer
                if (username.isBlank() && email.isBlank() && p.account.isNotEmpty()) {
                    if ('@' in p.account) email = p.account else username = p.account
                }
                Session.message = "2FA QR code read."
            }
        }
    }

    fun urlList() = urls.lines().map { it.trim() }.filter { it.isNotEmpty() }
    fun customList() = fields.filter { it.name.isNotBlank() || it.value.isNotEmpty() }
        .map { CustomField(it.name.trim(), it.value, it.hidden) }

    fun build(): Entry {
        val t = title.trim().ifEmpty { urlList().firstOrNull()?.let { Entropy.hostname(it) } ?: "" }
        return e.copy(title = t, username = username.trim(), email = email.trim(), urls = urlList(),
                      folder = folder.trim(), totp = totp.trim(), notes = notes, itemType = itemType,
                      customFields = customList()).withPassword(password)
    }

    val changed = itemType != e.itemType || title != e.title || username != e.username || email != e.email ||
        password != e.password || urls != e.urls.joinToString("\n") || folder != e.folder || totp != e.totp ||
        notes != e.notes || customList() != e.customFields

    fun save() {
        val entry = build()
        if (entry.title.isEmpty()) {
            error = "Enter a title (or a website address)."
            return
        }
        if (entry.totp.isNotEmpty() && entry.totp != e.totp.trim()) { // an unchanged (e.g. imported) key is never blocked
            try {
                Totp.checkNew(entry.totp)
            } catch (ex: TotpException) {
                error = "2FA key: ${ex.message} Fix it or clear it before saving."
                return
            }
        }
        val problem = Session.mutate { v -> if (original == null) v.addEntry(entry) else v.updateEntry(entry) }
        if (problem != null) {
            error = problem
            return
        }
        Session.message = if (original == null) "Added \"${entry.title}\"." else "Saved \"${entry.title}\"."
        if (original == null) Nav.replace(Screen.Detail(entry.id)) else Nav.back()
    }

    BackHandler(enabled = changed) { confirmDiscard = true }

    ScreenScaffold(
        title = if (original == null) "New item" else "Edit item",
        onBack = { if (changed) confirmDiscard = true else Nav.back() },
        actions = { TextButton(onClick = ::save) { Text("Save") } },
    ) {
        Dropdown("Type", ITEM_TYPES.map { it to (ITEM_TYPE_LABELS[it] ?: it) }, itemType, { itemType = it })
        OutlinedTextField(title, { title = it; error = null }, label = { Text("Title") }, singleLine = true,
                          modifier = Modifier.fillMaxWidth())
        OutlinedTextField(username, { username = it }, label = { Text("Username") }, singleLine = true,
                          keyboardOptions = KeyboardOptions(autoCorrectEnabled = false), modifier = Modifier.fillMaxWidth())
        OutlinedTextField(email, { email = it }, label = { Text("Email") }, singleLine = true,
                          keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, autoCorrectEnabled = false),
                          modifier = Modifier.fillMaxWidth())
        PasswordField(password, { password = it }, "Password") {
            IconButton(onClick = { showGenerator = true }) { Icon(Icons.Filled.Casino, "Generate a password") }
        }
        val report = remember(password, title, username, email, urls) {
            if (password.isEmpty()) null else Entropy.analyze(password, Entropy.userInputsFor(title, username, email, urlList()))
        }
        if (report != null) {
            StrengthMeter(report)
            for (w in report.warnings) Toned("• $w", if (report.score <= 1) "danger" else "warning")
        }
        OutlinedTextField(urls, { urls = it }, label = { Text("Websites (one per line)") }, minLines = 1,
                          keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
                          modifier = Modifier.fillMaxWidth())
        OutlinedTextField(
            folder, { folder = it }, label = { Text("Folder") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            trailingIcon = {
                if (folders.isNotEmpty()) {
                    IconButton(onClick = { folderMenu = true }) { Icon(Icons.Filled.ArrowDropDown, "Choose a folder") }
                    DropdownMenu(expanded = folderMenu, onDismissRequest = { folderMenu = false }) {
                        for (f in folders) DropdownMenuItem(text = { Text(f) }, onClick = { folder = f; folderMenu = false })
                    }
                }
            },
        )
        Section("Two-factor authentication (2FA)") {
            PasswordField(totp, { totp = it; qrProblem = null }, "Setup key or otpauth:// link")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = qr.fromCamera) {
                    Icon(Icons.Filled.QrCodeScanner, null); Spacer(Modifier.width(6.dp)); Text("Scan QR code")
                }
                OutlinedButton(onClick = qr.fromImage) {
                    Icon(Icons.Filled.Image, null); Spacer(Modifier.width(6.dp)); Text("From screenshot")
                }
            }
            val now = rememberNowSeconds()
            val check = remember(totp) { if (totp.isBlank()) null else runCatching { Totp.checkNew(totp) } }
            when {
                qrProblem != null -> Toned(qrProblem!!, "warning")
                check == null -> Muted("Optional. To use this vault as your authenticator app, turn on two-factor " +
                                       "authentication on the website and choose 'authenticator app'. Then scan its QR " +
                                       "code, or paste the setup key it shows (often under 'Can't scan the QR code?').")
                check.isFailure -> Toned(check.exceptionOrNull()?.message ?: "Invalid 2FA key.", "warning")
                else -> {
                    val c = Totp.current(totp, now)
                    Toned("Works - current code ${Totp.format(c.code)} (changes in ${c.secondsLeft} s). Enter it on the " +
                          "website to finish turning on 2FA.", "success")
                }
            }
        }
        OutlinedTextField(notes, { notes = it }, label = { Text("Notes") }, minLines = 3, modifier = Modifier.fillMaxWidth())

        Section("More fields") {
            for ((index, f) in fields.withIndex()) {
                if (index > 0) HorizontalDivider(color = Tones.border)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(f.name, { f.name = it }, label = { Text("Name") }, singleLine = true,
                                      modifier = Modifier.weight(1f))
                    IconButton(onClick = { fields.removeAt(index) }) { Icon(Icons.Filled.Close, "Remove field") }
                }
                if (f.hidden) PasswordField(f.value, { f.value = it }, "Value")
                else OutlinedTextField(f.value, { f.value = it }, label = { Text("Value") }, modifier = Modifier.fillMaxWidth())
                CheckRow("Hidden (like a password)", f.hidden) { f.hidden = it }
            }
            TextButton(onClick = { fields.add(FieldDraft("", "", false)) }) {
                Icon(Icons.Filled.Add, null); Spacer(Modifier.width(6.dp)); Text("Add field")
            }
        }
        if (original != null && original.password.isNotEmpty() && password != original.password) {
            Muted("The old password will be kept in this item's password history.")
        }
        error?.let { Toned(it, "danger") }
        Button(onClick = ::save, modifier = Modifier.fillMaxWidth()) { Text("Save") }
    }

    if (showGenerator) {
        Dialog(onDismissRequest = { showGenerator = false }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp),
                       verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Generate a password", Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                        IconButton(onClick = { showGenerator = false }) { Icon(Icons.Filled.Close, "Close") }
                    }
                    GeneratorPanel(onUse = { password = it; showGenerator = false })
                }
            }
        }
    }
    if (confirmDiscard) {
        ConfirmDialog("Discard changes?", "Your changes to this item haven't been saved.", "Discard", danger = true,
                      onConfirm = { confirmDiscard = false; Nav.back() }, onDismiss = { confirmDiscard = false },
                      dismissLabel = "Keep editing")
    }
}
