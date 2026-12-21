package com.localpasswordvault.ui

import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.localpasswordvault.Nav
import com.localpasswordvault.Screen
import com.localpasswordvault.Session
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.core.Exporters
import com.localpasswordvault.core.ITEM_TYPE_LABELS
import com.localpasswordvault.core.ImportCancelledException
import com.localpasswordvault.core.ImportResult
import com.localpasswordvault.core.Importers
import com.localpasswordvault.core.NeedSecretException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.LocalDate

private const val MAX_IMPORT_BYTES = 256L * 1024 * 1024

private class PickedFile(val uri: Uri, val name: String, val bytes: ByteArray)

private fun secretPrompt(e: NeedSecretException): Pair<String, String> = when (e.kind) {
    "pgp" -> "PGP-encrypted export (Proton Pass)" to
        "Enter the passphrase chosen when exporting (in Proton Pass or this app):\n${e.display}"
    "bitwarden" -> "Encrypted .json (Bitwarden)" to
        "Enter the password chosen when exporting (in Bitwarden or this app):\n${e.display}"
    else -> "Password-protected archive" to "Enter the password for:\n${e.display}"
}

@Composable
fun ImportScreen() {
    val vault = Session.vault ?: return
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf<String?>(null) }
    var file by remember { mutableStateOf<PickedFile?>(null) }
    val secrets = remember { HashMap<String, String>() }
    var askSecret by remember { mutableStateOf<NeedSecretException?>(null) }
    var result by remember { mutableStateOf<ImportResult?>(null) }
    var duplicates by remember { mutableIntStateOf(0) }
    var skipDuplicates by remember { mutableStateOf(true) }
    var folder by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var done by remember { mutableStateOf<String?>(null) }
    var plaintextFile by remember { mutableStateOf<PickedFile?>(null) }

    fun runImport() {
        val f = file ?: return
        busy = "Reading ${f.name}..."
        scope.launch {
            val outcome = withContext(Dispatchers.Default) {
                try {
                    Result.success(Importers.importBytes(f.name, f.bytes, secrets))
                } catch (e: Throwable) {
                    Result.failure(e)
                }
            }
            busy = null
            outcome.onSuccess { r ->
                if (r.entries.isEmpty()) {
                    file = null
                    secrets.clear()
                    error = "No items were found.\n\n" + r.warnings.take(10).joinToString("\n")
                } else {
                    result = r
                    duplicates = vault.countDuplicates(r.entries)
                }
            }.onFailure { e ->
                when (e) {
                    is NeedSecretException -> askSecret = e
                    is ImportCancelledException -> file = null
                    is OutOfMemoryError -> error = "The file is too big to import on this phone."
                    else -> error = e.message ?: e.javaClass.simpleName
                }
            }
        }
    }

    val pick = rememberOpenFile { uri: Uri? ->
        if (uri == null) return@rememberOpenFile
        secrets.clear()
        result = null
        done = null
        try {
            val name = Files.displayName(context, uri)
            file = PickedFile(uri, name, Files.read(context, uri, MAX_IMPORT_BYTES))
            runImport()
        } catch (e: Exception) {
            error = "Could not read the file: ${e.message}"
        }
    }

    fun doImport() {
        val r = result ?: return
        val f = file
        val target = folder.trim()
        val incoming = if (target.isEmpty()) r.entries else r.entries.map { it.copy(folder = target) }
        var counts = 0 to 0
        val problem = Session.mutate { counts = it.addEntries(incoming, skipDuplicates) }
        if (problem != null) {
            error = problem
            return
        }
        var message = "Imported ${counts.first} item(s)."
        if (counts.second > 0) message += " Skipped ${counts.second} duplicate(s)."
        done = message
        plaintextFile = if (r.plaintextOnDisk) f else null
        result = null
        file = null
        secrets.clear()
    }

    ScreenScaffold("Import passwords") {
        val r = result
        when {
            r != null -> {
                Section("Ready to import from ${file?.name ?: "the file"}") {
                    Text("${r.entries.size} item(s): " + r.countsByType().entries.joinToString(", ") {
                        "${it.value} ${ITEM_TYPE_LABELS[it.key] ?: it.key}"
                    })
                    if (r.sources.isNotEmpty()) Muted("Read: " + r.sources.joinToString(", "))
                    if (duplicates > 0) Toned("$duplicates of them are already in your vault.", "warning")
                    for (w in r.warnings.take(10)) Toned("• $w", "warning")
                    if (r.warnings.size > 10) Muted("...and ${r.warnings.size - 10} more notes.")
                }
                SwitchRow("Skip items already in the vault", checked = skipDuplicates) { skipDuplicates = it }
                OutlinedTextField(folder, { folder = it }, label = { Text("Put everything in folder (optional)") },
                                  singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = ::doImport) { Text("Import") }
                    OutlinedButton(onClick = { result = null; file = null; secrets.clear() }) { Text("Cancel") }
                }
            }
            done != null -> {
                Section("Import complete") {
                    Text(done!!, fontWeight = FontWeight.SemiBold)
                    val pf = plaintextFile
                    if (pf != null) {
                        Toned("The file you imported (${pf.name}) contains your passwords in plain, readable form. " +
                              "Delete it now, and remove any other copies (Downloads, cloud drives, the PC you exported on).",
                              "warning")
                        Button(onClick = {
                            if (Files.delete(context, pf.uri)) {
                                Session.message = "Deleted ${pf.name}."
                                plaintextFile = null
                            } else {
                                error = "This app wasn't allowed to delete ${pf.name}. Delete it in your Files app."
                            }
                        }) { Text("Delete ${pf.name}") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { Nav.replace(Screen.Report) }) { Text("Security report") }
                        OutlinedButton(onClick = { Nav.back() }) { Text("Done") }
                    }
                }
            }
            else -> {
                Text("Bring in passwords from another app", style = MaterialTheme.typography.titleMedium,
                     fontWeight = FontWeight.SemiBold)
                Section {
                    Text("Supported files:")
                    Muted("• PGP .zip (for Proton Pass): Proton Pass's encrypted export, or this app's\n" +
                          "• Encrypted .json (for Bitwarden): Bitwarden's password-protected export, or this app's\n" +
                          "• Proton Pass export: .zip, .json, .csv, .pgp\n" +
                          "• Bitwarden: .json and .csv\n" +
                          "• CSV from browsers and most password managers (Chrome, Firefox, Edge, 1Password, LastPass...)\n" +
                          "• This app's own CSV/JSON export (Android or Windows)\n" +
                          "• Archives with any of the above inside: .zip (also password-protected), .tar, .tar.gz/.tgz, " +
                          ".gz, .bz2, .xz")
                    Muted("Everything is read on this phone. You can review what was found before anything is added.")
                }
                Button(onClick = { pick(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) { Text("Choose file...") }
                Muted("To open a vault file (.lpv) from the Windows app, lock this vault and use \"Open a different " +
                      "vault file\" on the start screen.")
            }
        }
    }

    busy?.let { BusyDialog(it) }
    askSecret?.let { e ->
        val (title, prompt) = secretPrompt(e)
        SecretDialog(title, prompt, onSubmit = { value ->
            secrets[Importers.secretKey(e)] = value
            askSecret = null
            runImport()
        }, onCancel = { askSecret = null; file = null; secrets.clear() })
    }
    error?.let { text ->
        val canRetry = file != null && secrets.isNotEmpty()
        AlertDialog(
            onDismissRequest = { error = null },
            title = { Text(if (canRetry) "Couldn't import - wrong password?" else "Import") },
            text = { Text(text) },
            confirmButton = {
                if (canRetry) {
                    TextButton(onClick = { error = null; secrets.clear(); runImport() }) { Text("Try another password") }
                } else {
                    TextButton(onClick = { error = null }) { Text("OK") }
                }
            },
            dismissButton = if (canRetry) ({ TextButton(onClick = { error = null; file = null; secrets.clear() }) { Text("Cancel") } })
            else null,
        )
    }
}

@Composable
fun ExportScreen() {
    val vault = Session.vault ?: return
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf<String?>(null) }
    var askPassword by remember { mutableStateOf<String?>(null) } // "csv" or "json"
    var passwordError by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val today = LocalDate.now().toString()

    fun writeTo(uri: Uri?, what: String, busyText: String = "Saving...", produce: () -> ByteArray) {
        if (uri == null) return
        busy = busyText
        scope.launch {
            val outcome = withContext(Dispatchers.IO) {
                runCatching {
                    val data = produce()
                    try {
                        Files.write(context, uri, data)
                    } finally {
                        data.fill(0)
                    }
                }
            }
            busy = null
            outcome.onSuccess { Session.message = "Saved $what to ${Files.displayName(context, uri)}." }
                .onFailure { error = "Could not save: ${it.message}" }
        }
    }

    // The export passphrase, kept only until the file is saved (or the save is cancelled).
    var exportPassphrase by remember { mutableStateOf<String?>(null) }
    var askEncrypted by remember { mutableStateOf<String?>(null) } // "bitwarden" or "proton"
    val encrypting = "Encrypting and saving..."
    val saveBitwarden = rememberCreateFile("application/json") { uri ->
        val passphrase = exportPassphrase
        exportPassphrase = null
        if (passphrase != null) {
            writeTo(uri, "${vault.entries.size} items (encrypted .json, for Bitwarden)", encrypting) {
                Exporters.toBitwardenEncrypted(vault.entries, passphrase).toByteArray(Charsets.UTF_8)
            }
        }
    }
    val saveProton = rememberCreateFile("application/zip") { uri ->
        val passphrase = exportPassphrase
        exportPassphrase = null
        if (passphrase != null) {
            writeTo(uri, "${vault.entries.size} items (PGP .zip, for Proton Pass)", encrypting) {
                Exporters.toProtonPgpZip(vault.entries, passphrase)
            }
        }
    }
    val saveCsv = rememberCreateFile("text/csv") { uri ->
        writeTo(uri, "${vault.entries.size} items (unencrypted CSV)") { Exporters.toCsv(vault.entries).toByteArray(Charsets.UTF_8) }
    }
    val saveJson = rememberCreateFile("application/json") { uri ->
        writeTo(uri, "${vault.entries.size} items (unencrypted JSON)") { Exporters.toJson(vault.entries).toByteArray(Charsets.UTF_8) }
    }

    fun verify(format: String, password: String) {
        busy = "Checking your master password..."
        scope.launch {
            val ok = withContext(Dispatchers.Default) { runCatching { vault.verifyMasterPassword(password) }.getOrDefault(false) }
            busy = null
            if (!ok) {
                passwordError = "That isn't the master password."
                return@launch
            }
            askPassword = null
            passwordError = null
            if (format == "csv") saveCsv("Password Vault export $today.csv") else saveJson("Password Vault export $today.json")
        }
    }

    ScreenScaffold("Export / backup") {
        Section("Encrypted export") {
            Muted("Protected by a passphrase you choose. Both files can also be imported back into this app on Android " +
                  "or Windows - keep one somewhere safe as a backup.")
            Muted("Encrypted .json (for Bitwarden): Bitwarden's password-protected export. Keeps folders, notes, extra " +
                  "fields, 2FA keys and password history.\n" +
                  "PGP .zip (for Proton Pass): Proton Pass's encrypted export; any PGP app can open it too. No password " +
                  "history; cards and identities become notes with their details.")
            Button(onClick = { askEncrypted = "bitwarden" }, modifier = Modifier.fillMaxWidth()) {
                Text(ENCRYPTED_EXPORTS.getValue("bitwarden") + "...")
            }
            Button(onClick = { askEncrypted = "proton" }, modifier = Modifier.fillMaxWidth()) {
                Text(ENCRYPTED_EXPORTS.getValue("proton") + "...")
            }
        }
        Section("Unencrypted export") {
            Toned("These files contain every password in plain, readable text. Anyone who gets the file can read them. " +
                  "Use them only to move to another password manager, then delete them.", "warning")
            Muted("CSV: name, url, username, email, password, note, totp, folder, type - most password managers can import " +
                  "it. JSON: everything, including extra fields and password history. Both can be imported back into this " +
                  "app on Android or Windows.")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { askPassword = "csv" }) { Text("Export CSV...") }
                OutlinedButton(onClick = { askPassword = "json" }) { Text("Export JSON...") }
            }
        }
    }

    busy?.let { BusyDialog(it) }
    askPassword?.let { format ->
        var password by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { askPassword = null; passwordError = null },
            title = { Text("Export without encryption?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("The ${format.uppercase()} file will NOT be encrypted. Enter your master password to confirm.")
                    PasswordField(password, { password = it; passwordError = null }, "Master password", mono = false,
                                  isError = passwordError != null, supportingText = passwordError,
                                  onImeAction = { if (password.isNotEmpty()) verify(format, password) })
                }
            },
            confirmButton = {
                TextButton(onClick = { verify(format, password) }, enabled = password.isNotEmpty()) { Text("Continue") }
            },
            dismissButton = { TextButton(onClick = { askPassword = null; passwordError = null }) { Text("Cancel") } },
        )
    }
    askEncrypted?.let { kind ->
        EncryptedExportDialog(kind, onCancel = { askEncrypted = null }) { passphrase ->
            askEncrypted = null
            exportPassphrase = passphrase
            if (kind == "bitwarden") saveBitwarden("Password Vault export $today (for Bitwarden).json")
            else saveProton("Password Vault export $today (for Proton Pass).zip")
        }
    }
    error?.let { InfoDialog("Export", it) { error = null } }
}

val ENCRYPTED_EXPORTS = mapOf("bitwarden" to "Encrypted .json (for Bitwarden)", "proton" to "PGP .zip (for Proton Pass)")

/** Same rules as the Windows app: like a master password, and not the master password itself. */
fun exportPassphraseProblem(passphrase: String, confirm: String, master: String): String? {
    if (passphrase == master) return "Use a different passphrase from your master password."
    return masterPasswordProblem(passphrase, confirm)?.replace("master password", "passphrase")?.replace("passwords", "passphrases")
}

/** Master password (checked here) and a new passphrase for an encrypted export. */
@Composable
private fun EncryptedExportDialog(kind: String, onCancel: () -> Unit, onConfirmed: (String) -> Unit) {
    val vault = Session.vault ?: return
    val scope = rememberCoroutineScope()
    var master by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val report = remember(passphrase) { if (passphrase.isEmpty()) null else Entropy.analyze(passphrase) }
    val manager = if (kind == "bitwarden") "Bitwarden" else "Proton Pass"

    fun submit() {
        if (master.isEmpty()) {
            error = "Enter your master password."
            return
        }
        exportPassphraseProblem(passphrase, confirm, master)?.let { error = it; return }
        busy = true
        scope.launch {
            val ok = withContext(Dispatchers.Default) { runCatching { vault.verifyMasterPassword(master) }.getOrDefault(false) }
            busy = false
            if (ok) onConfirmed(passphrase) else error = "That isn't the master password."
        }
    }

    if (busy) {
        BusyDialog("Checking your master password...")
        return
    }
    AlertDialog(
        onDismissRequest = onCancel,
        title = { Text(ENCRYPTED_EXPORTS.getValue(kind)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Muted("Choose a passphrase for the file - you'll type it again when importing it (in $manager or in this " +
                      "app). Use a different one from your master password: an export can be guessed at much faster " +
                      "than your vault.")
                PasswordField(master, { master = it; error = null }, "Master password", mono = false, imeAction = ImeAction.Next)
                PasswordField(passphrase, { passphrase = it; error = null }, "Export passphrase", mono = false,
                              imeAction = ImeAction.Next)
                PasswordField(confirm, { confirm = it; error = null }, "Confirm passphrase", mono = false,
                              onImeAction = ::submit)
                StrengthMeter(report)
                error?.let { Toned(it, "danger") }
            }
        },
        confirmButton = { TextButton(onClick = ::submit, enabled = master.isNotEmpty() && passphrase.isNotEmpty()) { Text("Export...") } },
        dismissButton = { TextButton(onClick = onCancel) { Text("Cancel") } },
    )
}
