package com.localpasswordvault.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.localpasswordvault.Session
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.core.PinLock
import com.localpasswordvault.core.WrongPasswordException
import com.localpasswordvault.core.long
import com.localpasswordvault.core.obj
import com.localpasswordvault.core.VaultCrypto
import com.localpasswordvault.ui.theme.ACCENT_PRESETS
import com.localpasswordvault.ui.theme.Appearance
import com.localpasswordvault.ui.theme.BACKGROUND_PRESETS
import com.localpasswordvault.ui.theme.LocalPalette
import com.localpasswordvault.ui.theme.PALETTES
import com.localpasswordvault.ui.theme.THEME_CHOICES
import com.localpasswordvault.ui.theme.Tones
import com.localpasswordvault.ui.theme.color
import com.localpasswordvault.ui.theme.readableOn
import com.localpasswordvault.ui.theme.validColor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonPrimitive
import kotlin.math.roundToInt

@Composable
fun SwitchRow(label: String, detail: String? = null, checked: Boolean, onChange: (Boolean) -> Unit) {
    // The whole row toggles, not just the small switch.
    Row(Modifier.fillMaxWidth().toggleable(value = checked, onValueChange = onChange, role = Role.Switch),
        verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.bodyLarge)
            detail?.let { Muted(it) }
        }
        Switch(checked, onCheckedChange = null)
    }
}

fun isAutofillOn(context: android.content.Context): Boolean =
    runCatching { context.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true }.getOrDefault(false)

@Composable
fun SettingsScreen() {
    val vault = Session.vault ?: return
    val context = LocalContext.current
    @Suppress("UNUSED_VARIABLE") val revision = Session.revision // recompose after a setting is saved
    var autofillOn by remember { mutableStateOf(isAutofillOn(context)) }
    var changePassword by remember { mutableStateOf(false) }
    var setPin by remember { mutableStateOf(false) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { autofillOn = isAutofillOn(context) }

    fun set(key: String, value: JsonPrimitive) {
        Session.setSetting(key, value)?.let { Session.message = it }
    }

    val scope = rememberCoroutineScope()
    val saveVaultFile = rememberCreateFile("application/octet-stream") { uri ->
        if (uri != null) {
            scope.launch {
                val outcome = withContext(Dispatchers.IO) { runCatching { Files.write(context, uri, vault.encryptedBytes()) } }
                Session.message = outcome.fold({ "Saved a copy of the vault file to ${Files.displayName(context, uri)}." },
                                               { "Could not save: ${it.message}" })
            }
        }
    }

    val lockMinutes = vault.settingInt("auto_lock_minutes", 5)
    val clipSeconds = vault.settingInt("clipboard_clear_seconds", 20)
    val lockOptions = (listOf(1, 2, 5, 10, 15, 30, 60, 0) + lockMinutes).distinct()
        .sortedBy { if (it == 0) Int.MAX_VALUE else it }
    val clipOptions = (listOf(10, 20, 30, 45, 60, 90, 120, 300) + clipSeconds).distinct().sorted()

    ScreenScaffold("Settings") {
        Section("Security") {
            Dropdown("Lock automatically after", lockOptions.map {
                it to if (it == 0) "Never" else "$it minute${if (it == 1) "" else "s"} without use"
            }, lockMinutes, { set("auto_lock_minutes", JsonPrimitive(it)) })
            Dropdown("Clear copied passwords after", clipOptions.map { it to "$it seconds" }, clipSeconds,
                     { set("clipboard_clear_seconds", JsonPrimitive(it)) })
            SwitchRow("Lock when you leave the app", "Locks as soon as you switch to another app or the screen turns off.",
                      vault.settingBool("lock_on_minimize", false)) { set("lock_on_minimize", JsonPrimitive(it)) }
            SwitchRow("Block screenshots", "Also hides the vault in the recent-apps view.", Session.blockScreenshots) {
                Session.updateBlockScreenshots(it)
            }
            Muted("Lock and clipboard settings are stored in the vault, so they are the same in the Windows app.")
        }
        Section("Autofill") {
            if (autofillOn) Toned("On - Local Password Vault fills in logins in other apps and browsers.", "success")
            else Muted("Fill in usernames and passwords in other apps and browsers. Your vault must be unlocked (you can " +
                       "unlock it from the fill-in suggestion).")
            OutlinedButton(onClick = {
                Session.expectingExternalActivity = true
                val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${context.packageName}"))
                runCatching { context.startActivity(intent) }.onFailure {
                    Session.expectingExternalActivity = false
                    runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
                }
            }) { Text(if (autofillOn) "Autofill settings..." else "Turn on autofill...") }
            SwitchRow("Copy the 2FA code after filling a login",
                      "For items with a 2FA key: paste the code when the site asks for it. (Code boxes that apps and " +
                      "Chrome offer to autofill are filled directly.)", Session.autoCopyTotp) {
                Session.updateAutoCopyTotp(it)
            }
            Muted("In Chrome, also choose Settings > Autofill services > \"Autofill using another service\".")
        }
        Section("Unlock with a PIN") {
            if (Session.pinEnabled) {
                Toned("On. When the vault locks (automatically, with the lock button or when you leave the app), your " +
                      "PIN unlocks it again. 5 wrong PINs need the master password.", "success")
            } else {
                Muted("Set a 4-6 digit PIN to unlock quickly after the vault locks. Your master password is still " +
                      "needed when the app starts, and it alone protects the vault file.")
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { setPin = true }) { Text(if (Session.pinEnabled) "Change PIN..." else "Set PIN...") }
                if (Session.pinEnabled) {
                    TextButton(onClick = { Session.disablePin(); Session.message = "PIN unlock turned off." }) { Text("Turn off") }
                }
            }
            if (Session.pinEnabled) {
                SwitchRow("Keep PIN unlock after the app restarts",
                          "Off (safer): after the app is closed or the phone restarts, the master password is needed " +
                          "first. On: the PIN keeps working, protected by this phone's hardware key store - convenient, " +
                          "but the vault on this phone is then only as strong as the PIN for someone who has the phone.",
                          Session.pinAfterRestart) { Session.updatePinAfterRestart(it) }
            }
        }
        Section("Master password") {
            Muted("Changing it re-encrypts the vault with a new key and salt.")
            OutlinedButton(onClick = { changePassword = true }) { Text("Change master password...") }
        }
        Section("Vault file") {
            val kdf = remember(revision) { runCatching { VaultCrypto.readHeader(vault.file.readBytes()).obj("kdf") }.getOrNull() }
            StatRow("Items", "${vault.entries.size}")
            StatRow("Stored", "Privately inside this app (${"%.1f".format(vault.file.length() / 1024.0)} KB).")
            if (kdf != null) {
                StatRow("Encryption", "AES-256-GCM, key from Argon2id (${(kdf.long("memory_cost") ?: 0) / 1024} MiB, " +
                                      "${kdf.long("iterations")} passes, ${kdf.long("lanes")} lanes)")
            }
            Muted("Save a copy of the vault file - still encrypted with your master password - to use this vault in the " +
                  "Windows app (\"Open another vault...\" on its unlock screen) or to keep as a backup. Settings are " +
                  "included.")
            OutlinedButton(onClick = { saveVaultFile("Password Vault ${java.time.LocalDate.now()}.lpv") }) {
                Text("Save a copy of the vault file (.lpv)...")
            }
        }
    }
    if (changePassword) ChangePasswordDialog { changePassword = false }
    if (setPin) SetPinDialog { setPin = false }
}

@Composable
private fun SetPinDialog(onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    var pin by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val focus = remember { FocusRequester() }

    fun submit() {
        PinLock.pinProblem(pin, confirm)?.let { error = it; return }
        val chosen = pin
        busy = true
        scope.launch {
            val failure = withContext(Dispatchers.Default) { Session.setPin(chosen) }
            busy = false
            if (failure != null) {
                error = failure // stay open so the user can see why and retry
            } else {
                Session.message = "PIN set. Use it to unlock after the vault locks."
                onClose()
            }
        }
    }

    @Composable
    fun PinBox(value: String, onChange: (String) -> Unit, label: String, modifier: Modifier = Modifier) =
        OutlinedTextField(
            value, { v -> if (v.length <= PinLock.MAX_DIGITS && v.all { it in '0'..'9' }) { onChange(v); error = null } },
            label = { Text(label) }, singleLine = true, visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = modifier.fillMaxWidth(),
        )

    if (busy) {
        BusyDialog("Setting the PIN...")
        return
    }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text("Set PIN") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Choose a PIN of ${PinLock.MIN_DIGITS} to ${PinLock.MAX_DIGITS} digits.")
                PinBox(pin, { pin = it }, "PIN", Modifier.focusRequester(focus))
                PinBox(confirm, { confirm = it }, "Confirm PIN")
                error?.let { Toned(it, "danger") }
            }
        },
        confirmButton = { TextButton(onClick = ::submit, enabled = pin.isNotEmpty() && confirm.isNotEmpty()) { Text("Set PIN") } },
        dismissButton = { TextButton(onClick = onClose) { Text("Cancel") } },
    )
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }
}

@Composable
private fun ChangePasswordDialog(onClose: () -> Unit) {
    val vault = Session.vault ?: return
    val scope = rememberCoroutineScope()
    var current by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val report = remember(new) { if (new.isEmpty()) null else Entropy.analyze(new) }

    fun submit() {
        masterPasswordProblem(new, confirm)?.let { error = it; return }
        if (new == current) {
            error = "The new password is the same as the current one."
            return
        }
        busy = true
        scope.launch {
            val outcome = withContext(Dispatchers.Default) { runCatching { Session.changeMasterPassword(current, new) } }
            busy = false
            outcome.onSuccess { warning ->
                Session.message = warning ?: "Master password changed. The vault was re-encrypted with a new key."
                onClose()
            }.onFailure {
                error = if (it is WrongPasswordException) "The current master password is incorrect."
                else "Could not change the password: ${it.message}"
            }
        }
    }

    if (busy) {
        BusyDialog("Re-encrypting the vault... (Argon2id takes a few seconds)")
        return
    }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text("Change master password") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                PasswordField(current, { current = it; error = null }, "Current master password", mono = false,
                              imeAction = ImeAction.Next)
                PasswordField(new, { new = it; error = null }, "New master password", mono = false, imeAction = ImeAction.Next)
                PasswordField(confirm, { confirm = it; error = null }, "Confirm new password", mono = false,
                              onImeAction = ::submit)
                StrengthMeter(report)
                error?.let { Toned(it, "danger") }
            }
        },
        confirmButton = { TextButton(onClick = ::submit, enabled = current.isNotEmpty() && new.isNotEmpty()) { Text("Change") } },
        dismissButton = { TextButton(onClick = onClose) { Text("Cancel") } },
    )
}

@Composable
private fun Swatch(hex: String?, label: String, selected: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.width(68.dp).clickable(onClick = onClick)) {
        Box(
            Modifier.size(40.dp).clip(CircleShape).background(color(hex ?: p.surface))
                .border(if (selected) 3.dp else 1.dp, if (selected) color(p.accent) else color(p.border), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            if (selected) Icon(Icons.Filled.Check, "Selected", tint = color(readableOn(hex ?: p.surface)))
        }
        Text(label, style = MaterialTheme.typography.labelSmall, maxLines = 2)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AppearanceScreen() {
    val a = Session.appearance
    fun update(new: Appearance) = Session.updateAppearance(new)
    var customBackground by remember { mutableStateOf(a.background.takeIf { bg -> BACKGROUND_PRESETS.none { it.second == bg } } ?: "") }

    ScreenScaffold("Appearance") {
        Section("Theme") {
            for ((key, label) in THEME_CHOICES) {
                Row(Modifier.fillMaxWidth().clickable { update(a.copy(theme = key)) }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(a.theme == key, { update(a.copy(theme = key)) })
                    Text(label)
                    if (key == "midnight") Muted("  (default)")
                }
            }
        }
        Section("Accent colour") {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val themeAccent = PALETTES[if (a.theme == "system") "dark" else a.theme]?.accent
                Swatch(themeAccent, "Theme default", a.accent.isEmpty()) { update(a.copy(accent = "")) }
                for ((name, hex) in ACCENT_PRESETS) Swatch(hex, name, a.accent == hex) { update(a.copy(accent = hex)) }
            }
        }
        Section("Background") {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val themeBg = PALETTES[if (a.theme == "system") "dark" else a.theme]?.bg
                Swatch(themeBg, "Theme default", a.background.isEmpty()) { customBackground = ""; update(a.copy(background = "")) }
                for ((name, hex) in BACKGROUND_PRESETS) {
                    Swatch(hex, name, a.background == hex) { customBackground = ""; update(a.copy(background = hex)) }
                }
            }
            OutlinedTextField(
                customBackground, { value ->
                    customBackground = value
                    val hex = if (value.startsWith("#")) value else "#$value"
                    if (validColor(hex)) update(a.copy(background = hex.lowercase()))
                },
                label = { Text("Custom colour (#RRGGBB)") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
            )
            Muted("Text and other colours are adjusted automatically so everything stays readable.")
        }
        Section("Text") {
            for ((key, label) in Appearance.FONTS) {
                Row(Modifier.fillMaxWidth().clickable { update(a.copy(font = key)) }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(a.font == key, { update(a.copy(font = key)) })
                    Text(label)
                }
            }
            Text("Text size: ${(a.textScale * 100).roundToInt()}%", fontWeight = FontWeight.SemiBold)
            Slider(a.textScale, { update(a.copy(textScale = (it * 10).roundToInt() / 10f)) }, valueRange = 0.8f..1.6f, steps = 7)
        }
        Section("Vault list") {
            SwitchRow("Highlight weak passwords", "Shows \"Weak\" or \"Very Weak\" next to items in the list.", a.highlightWeak) {
                update(a.copy(highlightWeak = it))
            }
        }
        Section("Preview") {
            Text("The quick brown fox jumps over the lazy dog.")
            Muted("Muted text, like hints and labels.")
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                for (r in Entropy.RATINGS) Text(r, color = Tones.rating(r), style = MaterialTheme.typography.labelMedium)
            }
            Button(onClick = {}) { Text("Button") }
        }
        TextButton(onClick = { customBackground = ""; update(Appearance()) }) { Text("Reset to defaults") }
    }
}
