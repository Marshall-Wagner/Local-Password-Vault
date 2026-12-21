package com.localpasswordvault.ui

import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.localpasswordvault.Nav
import com.localpasswordvault.Screen
import com.localpasswordvault.Session
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.sp
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.core.PinException
import com.localpasswordvault.core.PinLock
import com.localpasswordvault.core.PinLockedOutException
import com.localpasswordvault.core.Vault
import com.localpasswordvault.core.VaultCrypto
import com.localpasswordvault.core.VaultCryptoException
import com.localpasswordvault.core.WrongPasswordException
import com.localpasswordvault.ui.theme.MonoFamily
import com.localpasswordvault.ui.theme.Tones
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

const val MIN_MASTER_LENGTH = 12

/** Same rules as the Windows app's "create vault" and "change master password". */
fun masterPasswordProblem(password: String, confirm: String): String? {
    if (password.length < MIN_MASTER_LENGTH) return "The master password must be at least $MIN_MASTER_LENGTH characters long."
    if (password != confirm) return "The two passwords don't match."
    val report = Entropy.analyze(password)
    if (report.score < 2) {
        return "That master password is rated ${report.rating} (${"%.0f".format(report.effectiveBits)} bits). " +
            "Use a longer passphrase or more varied characters - it protects everything else."
    }
    return null
}

/** Turn crypto/IO failures into a sentence for the user. */
fun describeUnlockError(e: Throwable): String = when (e) {
    is WrongPasswordException -> "Wrong master password (or the vault file has been changed)."
    is VaultCryptoException -> e.message ?: "This is not a vault file."
    is OutOfMemoryError -> "Not enough memory to unlock. The vault uses 256 MiB for Argon2id key derivation - " +
        "close other apps and try again."
    else -> "Could not open the vault: ${e.message ?: e.javaClass.simpleName}"
}

/** Unlock (start screen and autofill): the PIN if PIN unlock is ready, otherwise the master password. */
@Composable
fun UnlockForm(title: String, onUnlocked: (Vault) -> Unit) {
    var useMaster by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) } // why we switched to the master password
    val pin = Session.pinLock
    if (pin != null && pin.isUsable && !useMaster) {
        PinUnlockForm(onUnlocked, onUseMaster = { message -> notice = message; useMaster = true })
    } else {
        MasterUnlockForm(title, onUnlocked, notice)
    }
}

@Composable
private fun PinUnlockForm(onUnlocked: (Vault) -> Unit, onUseMaster: (String?) -> Unit) {
    val scope = rememberCoroutineScope()
    var pin by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val focus = remember { FocusRequester() }

    fun unlock() {
        if (pin.length < PinLock.MIN_DIGITS || busy) return
        val entered = pin
        pin = ""
        busy = true
        error = null
        scope.launch {
            val result = withContext(Dispatchers.Default) {
                runCatching { Session.unlockWithPin(entered) }.onFailure {
                    // PIN unlock is gone: hand over to the master password (set here, so it survives this form closing).
                    when (it) {
                        is PinLockedOutException -> onUseMaster(it.message)
                        is WrongPasswordException -> onUseMaster("The vault file has changed since it was unlocked (for " +
                                                                 "example a new master password). Enter the master password.")
                    }
                }
            }
            busy = false
            result.onSuccess {
                Session.opened(it, armPin = false)
                onUnlocked(it)
            }.onFailure {
                error = if (it is PinException) it.message else describeUnlockError(it)
                runCatching { focus.requestFocus() }
            }
        }
    }

    Section("Unlock with PIN") {
        OutlinedTextField(
            value = pin,
            onValueChange = { v -> if (v.length <= PinLock.MAX_DIGITS && v.all { it in '0'..'9' }) { pin = v; error = null } },
            label = { Text("PIN") }, singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, imeAction = ImeAction.Go),
            keyboardActions = KeyboardActions(onGo = { unlock() }),
            textStyle = MaterialTheme.typography.headlineSmall.copy(fontFamily = MonoFamily, letterSpacing = 6.sp),
            modifier = Modifier.fillMaxWidth().focusRequester(focus),
        )
        error?.let { Toned(it, "danger") }
        Button(onClick = ::unlock, enabled = pin.length >= PinLock.MIN_DIGITS && !busy, modifier = Modifier.fillMaxWidth()) {
            Text("Unlock")
        }
        TextButton(onClick = { onUseMaster(null) }) { Text("Use master password instead") }
    }
    LaunchedEffect(Unit) { delay(150); runCatching { focus.requestFocus() } }
    if (busy) BusyDialog("Unlocking...")
}

@Composable
private fun MasterUnlockForm(title: String, onUnlocked: (Vault) -> Unit, notice: String? = null) {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf(notice) }
    val focus = remember { FocusRequester() }

    fun unlock() {
        if (password.isEmpty() || busy) return
        val pw = password
        busy = true
        error = null
        scope.launch {
            val result = withContext(Dispatchers.Default) {
                runCatching { Vault.unlock(Session.vaultFile, pw).also { Session.armPin(it) } }
            }
            busy = false
            result.onSuccess {
                password = ""
                Session.opened(it, armPin = false)
                onUnlocked(it)
            }.onFailure { error = describeUnlockError(it) }
        }
    }

    Section(title) {
        PasswordField(password, { password = it; error = null }, "Master password", focusRequester = focus,
                      imeAction = ImeAction.Go, onImeAction = ::unlock, mono = false)
        error?.let { Toned(it, "danger") }
        Button(onClick = ::unlock, enabled = password.isNotEmpty() && !busy, modifier = Modifier.fillMaxWidth()) {
            Text("Unlock")
        }
    }
    LaunchedEffect(Unit) { delay(150); runCatching { focus.requestFocus() } }
    if (busy) BusyDialog("Unlocking... (deriving the key with Argon2id takes a few seconds)")
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun StartScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var exists by remember { mutableStateOf(Session.vaultExists()) }
    var busy by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    // Opening a vault file from Windows (or a backup): bytes held until its password is entered.
    var pendingFile by remember { mutableStateOf<Pair<String, ByteArray>?>(null) }
    var confirmReplace by remember { mutableStateOf<Pair<String, ByteArray>?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }
    var info by remember { mutableStateOf<String?>(null) }

    fun finishOpen(v: Vault) {
        password = ""
        confirm = ""
        Session.opened(v)
        Nav.reset(Screen.Entries)
    }

    fun create() {
        masterPasswordProblem(password, confirm)?.let { error = it; return }
        val pw = password
        busy = "Creating your vault... (Argon2id, 256 MiB)"
        error = null
        scope.launch {
            val result = withContext(Dispatchers.Default) {
                runCatching { Vault.create(Session.vaultFile, pw).also { Session.disablePin() } }
            }
            busy = null
            result.onSuccess { finishOpen(it); Session.message = "Vault created. Tap + to add your first item." }
                .onFailure { error = describeUnlockError(it) }
        }
    }

    val openVaultFile = rememberOpenFile { uri: Uri? ->
        if (uri == null) return@rememberOpenFile
        try {
            val name = Files.displayName(context, uri)
            val bytes = Files.read(context, uri, 64L * 1024 * 1024)
            VaultCrypto.readHeader(bytes) // is it a vault file at all?
            if (Session.vaultExists()) confirmReplace = name to bytes else pendingFile = name to bytes
        } catch (e: Exception) {
            info = "That file can't be opened as a vault: ${e.message}"
        }
    }

    fun openPending(pw: String) {
        val (name, bytes) = pendingFile ?: return
        pendingFile = null
        busy = "Opening $name..."
        scope.launch {
            val result = withContext(Dispatchers.Default) {
                runCatching {
                    val v = Vault.unlockBytes(Session.vaultFile, bytes, pw) // checks the password first
                    Vault.atomicWrite(Session.vaultFile, bytes)
                    Session.disablePin() // the PIN belonged to the vault that was replaced
                    v
                }
            }
            busy = null
            result.onSuccess {
                exists = true
                finishOpen(it)
                Session.message = "Opened $name. It is now the vault on this phone."
            }.onFailure { error = describeUnlockError(it) }
        }
    }

    ScreenScaffold(title = "Local Password Vault", onBack = null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Lock, null, Modifier.size(36.dp), tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(12.dp))
            Column {
                Text("Your passwords, encrypted on this phone", style = MaterialTheme.typography.titleMedium,
                     fontWeight = FontWeight.SemiBold)
                Muted("Works offline - nothing is ever sent anywhere.")
            }
        }

        if (exists) {
            UnlockForm("Unlock your vault") { Nav.reset(Screen.Entries) }
        } else {
            Section("Create your vault") {
                Muted("Choose a master password (at least $MIN_MASTER_LENGTH characters - a few random words work well). " +
                      "It encrypts everything with AES-256-GCM and an Argon2id key. It can't be recovered if you forget it.")
                PasswordField(password, { password = it; error = null }, "Master password", imeAction = ImeAction.Next,
                              mono = false)
                PasswordField(confirm, { confirm = it; error = null }, "Confirm master password",
                              imeAction = ImeAction.Done, onImeAction = ::create, mono = false)
                val report = remember(password) { if (password.isEmpty()) null else Entropy.analyze(password) }
                StrengthMeter(report)
                error?.let { Toned(it, "danger") }
                Button(onClick = ::create, enabled = password.isNotEmpty() && busy == null,
                       modifier = Modifier.fillMaxWidth()) { Text("Create vault") }
            }
            Section("Already have a vault?") {
                Muted("Copy the vault file (.lpv) from the Windows app to this phone, then open it here. " +
                      "It is the same file format, so it works on both.")
                OutlinedButton(onClick = { openVaultFile(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) {
                    Text("Open a vault file (.lpv)...")
                }
            }
        }

        Section("Tools - no vault needed") {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { Nav.go(Screen.Checker) }) {
                    Icon(Icons.Filled.Speed, null); Spacer(Modifier.width(6.dp)); Text("Password checker")
                }
                OutlinedButton(onClick = { Nav.go(Screen.Generator) }) {
                    Icon(Icons.Filled.Password, null); Spacer(Modifier.width(6.dp)); Text("Generator")
                }
                OutlinedButton(onClick = { Nav.go(Screen.Appearance) }) {
                    Icon(Icons.Filled.Palette, null); Spacer(Modifier.width(6.dp)); Text("Appearance")
                }
            }
            Muted("Check how strong any password is and how long it would take to brute-force, without creating " +
                  "or unlocking a vault.")
        }

        if (exists) {
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(0.dp)) {
                TextButton(onClick = { openVaultFile(arrayOf("*/*")) }) { Text("Open a different vault file (.lpv)...") }
                TextButton(onClick = { confirmDelete = true }) {
                    Text("Delete the vault on this phone...", color = Tones.of("danger"))
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }

    busy?.let { BusyDialog(it) }
    info?.let { InfoDialog("Open vault file", it) { info = null } }
    confirmReplace?.let { file ->
        ConfirmDialog(
            title = "Replace the vault on this phone?",
            text = "\"${file.first}\" will replace the vault that is on this phone now. Anything only in the current " +
                "vault will be lost - make an encrypted export of it first (Export / backup) if you might need it.",
            confirmLabel = "Replace", danger = true,
            onConfirm = { confirmReplace = null; pendingFile = file },
            onDismiss = { confirmReplace = null },
        )
    }
    pendingFile?.let { file ->
        SecretDialog("Open ${file.first}", "Enter the master password of this vault file.", ::openPending,
                     { pendingFile = null }, confirmLabel = "Open")
    }
    if (confirmDelete) {
        var typed by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete the vault?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("This permanently deletes the vault file on this phone and every password in it. Only do " +
                         "this if you have a backup or forgot the master password and want to start over.")
                    OutlinedTextField(typed, { typed = it }, label = { Text("Type DELETE to confirm") }, singleLine = true)
                }
            },
            confirmButton = {
                TextButton(enabled = typed == "DELETE", onClick = {
                    val f = Session.vaultFile
                    for (path in listOf(f.path, f.path + ".bak", f.path + ".tmp")) File(path).delete()
                    Session.disablePin()
                    confirmDelete = false
                    exists = Session.vaultExists()
                    password = ""
                    error = null
                    Session.message = "The vault was deleted from this phone."
                }) { Text("Delete", color = Tones.of("danger")) }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}
