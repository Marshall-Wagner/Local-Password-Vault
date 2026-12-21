package com.localpasswordvault.ui

import android.net.Uri
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.localpasswordvault.Session
import com.localpasswordvault.core.CrackTime
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.ui.theme.MonoFamily
import com.localpasswordvault.ui.theme.Tones
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlin.math.log10

const val CRACK_FOOTNOTE = "Average = half of all combinations tried. Speeds are published hashcat benchmarks for each " +
    "card (hashcat 5.1 to 8.0; rigs divided per card) and vary with the exact hardware. Real attacks guess smartly " +
    "first, so the 'smart attacker' time matters most for passwords people made up."

fun combinationsText(r: Entropy.StrengthReport): String {
    val combinations = CrackTime.scientific(r.naiveBits * log10(2.0))
    val classes = r.charClasses.joinToString(", ").ifEmpty { "none" }
    return "${r.length} characters from a pool of ${r.poolSize} ($classes): ${r.poolSize}^${r.length} = about " +
        "$combinations possible passwords (${"%.1f".format(r.naiveBits)} bits)."
}

/**
 * Attacker hardware + password protection pickers and the brute-force times for ONLY that choice
 * (same as the Windows app - no comparison table).
 */
@Composable
fun CrackTimePanel(report: Entropy.StrengthReport?) {
    var hardwareList by remember { mutableStateOf(CrackTime.allHardware()) }
    var hardware by remember { mutableStateOf(CrackTime.DEFAULT_HARDWARE) }
    var scheme by remember { mutableStateOf(CrackTime.DEFAULT_SCHEME) }
    var confirmRemove by remember { mutableStateOf(false) }
    var addBenchmark by remember { mutableStateOf(false) }

    val has = report != null && report.length > 0
    val e = CrackTime.estimate(if (has) report!!.naiveBits else 0.0, if (has) report!!.effectiveBits else 0.0, hardware, scheme)
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Dropdown("Attacker's hardware", hardwareList.map { it.key to "${it.label} - ${it.detail}" }, hardware, { hardware = it })
        Dropdown("Password protected by", CrackTime.SCHEMES.map { it.key to "${it.label} - ${it.detail}" }, scheme, { scheme = it })
        Muted("About ${CrackTime.formatRate(e.rate)} guesses per second (${e.hardware.rateSource(scheme)})")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { addBenchmark = true }) { Text("Add my benchmark...") }
            if (e.hardware.custom) TextButton(onClick = { confirmRemove = true }) { Text("Remove") }
        }
        Section {
            Text("Average time to brute-force", color = Tones.muted, style = MaterialTheme.typography.labelMedium)
            if (!has) {
                Text("-", style = MaterialTheme.typography.headlineSmall, color = Tones.muted)
            } else {
                val average = e.average + if (CrackTime.olderThanUniverse(e.log10Average)) "  (longer than the age of the universe)" else ""
                Text(average, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold,
                     color = Tones.of(timeTone(e.log10Average)))
            }
            val same = has && report!!.noPatterns
            for ((label, text, log10Secs) in listOf(
                Triple("Trying every combination (worst case)", e.worstCase, e.log10Worst),
                Triple("Smart attacker (common passwords, words and patterns)",
                       if (same) "same as brute force (no guessable patterns)" else e.smartAverage, e.log10Smart),
                Triple("Online, through the website's login form (~10 guesses/s)", e.onlineAverage, e.log10Online),
            )) {
                StatRow(label, if (has) text else "-", if (has) Tones.of(timeTone(log10Secs)) else Tones.muted, bold = has)
            }
            if (has) {
                if (report!!.noPatterns) {
                    Toned("No common words, sequences or other patterns were found, so a smart attacker has no shortcut: " +
                          "they can only brute-force it, and the times are the same.", "success")
                } else if (report.effectiveBits < report.naiveBits - 1) {
                    Toned("This password contains guessable patterns, so a smart attacker would crack it much faster " +
                          "than pure brute force.", "warning")
                }
            }
        }
    }
    if (addBenchmark) {
        Dialog(onDismissRequest = { addBenchmark = false }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            BenchmarkScreen { hw ->
                addBenchmark = false
                if (hw != null) {
                    hardwareList = CrackTime.allHardware()
                    hardware = hw.key
                }
            }
        }
    }
    if (confirmRemove) {
        val h = CrackTime.getHardware(hardware)
        ConfirmDialog("Remove hardware", "Remove '${h.label}'?", "Remove", danger = true, onConfirm = {
            confirmRemove = false
            CrackTime.removeCustomHardware(hardware)
            Session.saveCustomHardware()
            hardwareList = CrackTime.allHardware()
            hardware = CrackTime.DEFAULT_HARDWARE
        }, onDismiss = { confirmRemove = false })
    }
}

/** "How long would it take to crack this password?" for one vault item. */
@Composable
fun CrackTimeForScreen(id: String) {
    val entry = Session.vault?.getEntry(id) ?: return
    val report = remember(entry) { Entropy.analyze(entry.password, Entropy.entryUserInputs(entry)) }
    ScreenScaffold("Time to crack - ${entry.title}") {
        Text("How long would it take to crack this password?", style = MaterialTheme.typography.titleMedium,
             fontWeight = FontWeight.SemiBold)
        Muted(combinationsText(report))
        CrackTimePanel(report)
        Muted(CRACK_FOOTNOTE)
    }
}

/** Check any password - no vault needed, nothing stored. */
@Composable
fun CheckerScreen() {
    var password by remember { mutableStateOf("") }
    var site by remember { mutableStateOf("") }
    var tab by remember { mutableIntStateOf(0) }
    var report by remember { mutableStateOf<Entropy.StrengthReport?>(null) }
    var inputs by remember { mutableStateOf<List<String>>(emptyList()) }
    var guessSeconds by remember { mutableStateOf(CrackTime.vaultGuessSeconds()) }

    LaunchedEffect(password, site) {
        delay(120) // wait for typing to pause
        val words = Entropy.userInputsFor(title = site)
        inputs = words
        report = if (password.isEmpty()) null else withContext(Dispatchers.Default) { Entropy.analyze(password, words) }
    }
    LaunchedEffect(Unit) {
        if (guessSeconds == null) {
            guessSeconds = withContext(Dispatchers.Default) { runCatching { CrackTime.measureVaultGuessSeconds() }.getOrNull() }
        }
    }

    ScreenScaffold("Password checker") {
        Text("Check any password", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
        Muted("See how strong a password is and how long it would take to brute-force. Nothing you type is saved, " +
              "logged or sent anywhere, and it is cleared when you leave this screen. You don't need a vault to use this.")
        PasswordField(password, { password = it }, "Password", imeAction = ImeAction.Next)
        OutlinedTextField(site, { site = it }, label = { Text("Site / username (optional)") }, singleLine = true,
                          keyboardOptions = KeyboardOptions(autoCorrectEnabled = false), modifier = Modifier.fillMaxWidth())
        SiteStatus(site, password, inputs)
        StrengthMeter(report)

        PrimaryTabRow(selectedTabIndex = tab, containerColor = MaterialTheme.colorScheme.background) {
            Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Strength and entropy") })
            Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("Brute-force time") })
        }
        if (tab == 0) {
            StrengthDetails(report)
            VaultEstimate(report, guessSeconds)
        } else {
            CrackTimePanel(report)
            Muted(CRACK_FOOTNOTE)
        }
    }
}

/** Always says what the site/username check found, so it never looks like nothing happened. */
@Composable
private fun SiteStatus(site: String, password: String, inputs: List<String>) {
    if (site.isBlank()) {
        Muted("Optional - enter the website (e.g. github.com) and/or your username for it, separated by spaces, to " +
              "check whether the password contains them.")
        return
    }
    val words = inputs.filter { w -> w.all { it.isLetterOrDigit() } }.distinct()
        .sortedWith(compareBy({ -it.length }, { it })).ifEmpty { inputs }
    val checked = words.take(6).joinToString(", ") { "\"$it\"" }
    when {
        words.isEmpty() -> Muted("Enter at least 3 letters or digits of the site name or username.")
        password.isEmpty() -> Muted("Now type a password above. It will be checked for $checked.")
        else -> {
            val hits = Entropy.personalWordsIn(password, words)
            if (hits.isNotEmpty()) {
                Toned("Warning: the password contains \"${hits[0]}\" from the site or username. Attackers targeting this " +
                      "account try those first, so it lowers the strength (see the rating below).", "danger")
            } else {
                Toned("Good: the password doesn't contain the site name or username (checked $checked).", "success")
            }
        }
    }
}

@Composable
private fun StrengthDetails(r: Entropy.StrengthReport?) {
    Section {
        if (r == null) {
            Muted("Type or paste a password above to analyse it.")
            return@Section
        }
        val combinations = if (r.naiveBits > 0) CrackTime.scientific(r.naiveBits * log10(2.0)) else "1"
        StatRow("Length", "${r.length} characters")
        StatRow("Character pool", "${r.poolSize} possible characters (${r.charClasses.joinToString(", ").ifEmpty { "none" }})")
        StatRow("Possible passwords", "${r.poolSize}^${r.length} = about $combinations")
        StatRow("Charset entropy", "${"%.1f".format(r.naiveBits)} bits  (length x log2 of the pool)")
        StatRow("Effective entropy",
                if (r.noPatterns) "${"%.1f".format(r.effectiveBits)} bits  (no guessable patterns - same as charset entropy)"
                else "${"%.1f".format(r.effectiveBits)} bits  (after spotting guessable patterns)",
                Tones.rating(r.rating), bold = true)
        StatRow("Rating", r.rating, Tones.rating(r.rating), bold = true)
        Spacer(Modifier.width(1.dp))
        if (r.patterns.isNotEmpty()) Text("Guessable parts: " + r.patterns.joinToString("; ") { it.describe() })
        else Toned("No common words, sequences or other guessable patterns found.", "success")
        for (w in r.warnings) Toned("• $w", "warning")
        for (s in r.suggestions) Text("Tip: $s")
        Muted("Estimated crack time: offline (10 billion guesses/s) ${r.crackTimeOffline}; online (10 guesses/s) " +
              "${r.crackTimeOnline}.")
    }
}

/** "If this were your vault's master password" - Argon2id, measured on this phone. */
@Composable
private fun VaultEstimate(r: Entropy.StrengthReport?, seconds: Double?) {
    Section("If this were your vault's master password") {
        if (seconds == null) {
            Muted("Measuring how long one guess against a vault takes on this phone...")
            return@Section
        }
        val gpu = CrackTime.guessesPerSecond(CrackTime.DEFAULT_HARDWARE, "argon2id")
        Muted("Anyone who copies your vault file must run Argon2id (${CrackTime.ARGON2_MIB} MiB of memory, " +
              "${CrackTime.ARGON2_PASSES} passes) for every guess. This phone's processor manages " +
              "${"%.1f".format(1 / seconds)} guesses per second (measured); an average graphics card about " +
              "${"%.0f".format(gpu)} (estimated from its memory bandwidth).")
        val values = r?.let { CrackTime.vaultEstimate(it.naiveBits, it.effectiveBits, seconds) }
        for ((key, label) in CrackTime.VAULT_ROWS) {
            Column {
                Text(label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                Row {
                    for ((model, name) in listOf("brute" to "Brute force", "smart" to "Smart attacker")) {
                        val v = values?.get(key to model)
                        val text = when {
                            v == null -> "-"
                            model == "smart" && r.noPatterns -> "same as brute force"
                            else -> CrackTime.formatDuration(v)
                        }
                        Column(Modifier.weight(1f)) {
                            Text(name, color = Tones.muted, style = MaterialTheme.typography.labelMedium)
                            Text(text, color = if (v == null) Tones.muted else Tones.of(timeTone(v)),
                                 fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }
    }
}

/** Paste or load `hashcat -b` output to add your own graphics card as an attacker (shown full screen). */
@Composable
fun BenchmarkScreen(onClose: (CrackTime.Hardware?) -> Unit) {
    val context = LocalContext.current
    var text by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("My PC") }
    var nameEdited by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val parsed = remember(text) { CrackTime.parseHashcatBenchmark(text) }
    LaunchedEffect(parsed.device) {
        if (parsed.device.isNotEmpty() && !nameEdited) name = "My PC (${parsed.device})"
    }
    val load = rememberOpenFile { uri: Uri? ->
        if (uri == null) return@rememberOpenFile
        try {
            text = decodeBenchmarkText(Files.read(context, uri, 2_000_000))
        } catch (e: Exception) {
            error = "Could not read the file: ${e.message}"
        }
    }

    ScreenScaffold("Add your own benchmark", onBack = { onClose(null) }) {
        Text("Measure how fast your graphics card can test passwords", style = MaterialTheme.typography.titleMedium,
             fontWeight = FontWeight.SemiBold)
        Text("hashcat runs on a Windows/Linux PC with a graphics card, not on the phone:\n" +
             "1.  On the PC, download hashcat from hashcat.net (official site) and extract it - it is a .7z archive, so " +
             "use 7-Zip.\n" +
             "2.  Open the extracted folder, then Shift + right-click inside it and choose 'Open PowerShell window here' " +
             "(or 'Open in Terminal').\n" +
             "3.  Run this command. It only measures speed (benchmark mode, nothing is cracked), runs the GPU at full " +
             "load for a few minutes, and writes the results to benchmark.txt:")
        Row(Modifier.horizontalScroll(rememberScrollState())) { CodeBox(CrackTime.BENCHMARK_COMMAND) }
        TextButton(onClick = { Session.copy(CrackTime.BENCHMARK_COMMAND, "Command", secret = false) }) { Text("Copy command") }
        Text("4.  Copy benchmark.txt to this phone and load it, or paste hashcat's output below:")
        OutlinedButton(onClick = { load(arrayOf("text/*", "application/octet-stream")) }) { Text("Load benchmark.txt...") }
        OutlinedTextField(text, { text = it; error = null }, label = { Text("hashcat output") },
                          textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = MonoFamily),
                          keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                          modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp, max = 320.dp))
        OutlinedTextField(name, { name = it; nameEdited = true }, label = { Text("Name") }, singleLine = true,
                          modifier = Modifier.fillMaxWidth())
        if (parsed.rates.isEmpty()) {
            if (text.isBlank()) Muted("Waiting for benchmark results...")
            else Toned("No speeds for MD5, SHA-256, PBKDF2-SHA256 or bcrypt found yet. Paste the whole output, including " +
                       "the 'Hash-Mode' and 'Speed.#' lines.", "warning")
        } else {
            val found = CrackTime.SCHEMES.filter { it.key in parsed.rates }
                .joinToString("  |  ") { "${it.label}: ${CrackTime.formatRate(parsed.rates.getValue(it.key))}/s" }
            Toned("Found " + (if (parsed.device.isNotEmpty()) parsed.device + " - " else "") + found, "success")
            if ("pbkdf2" in parsed.rates || "bcrypt" in parsed.rates) {
                Muted("PBKDF2 and bcrypt are converted from hashcat's light benchmark settings to the 600,000 rounds / " +
                      "cost 10 that websites use.")
            }
            for (n in parsed.notes) Muted(n)
        }
        error?.let { Toned(it, "danger") }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Button(onClick = {
                if (parsed.rates.isEmpty()) {
                    error = "Paste or load the output of the hashcat benchmark first."
                    return@Button
                }
                val hw = CrackTime.makeCustomHardware(name.trim().ifEmpty { "My PC" }, parsed.rates, device = parsed.device)
                CrackTime.addCustomHardware(hw)
                Session.saveCustomHardware()
                Session.message = "Added \"${hw.label}\"."
                onClose(hw)
            }) { Text("Add hardware") }
        }
    }
}

/** benchmark.txt may be UTF-8 or (from older PowerShell) UTF-16. */
fun decodeBenchmarkText(data: ByteArray): String = when {
    data.size >= 2 && data[0] == 0xFF.toByte() && data[1] == 0xFE.toByte() -> String(data, 2, data.size - 2, Charsets.UTF_16LE)
    data.size >= 2 && data[0] == 0xFE.toByte() && data[1] == 0xFF.toByte() -> String(data, 2, data.size - 2, Charsets.UTF_16BE)
    data.size >= 3 && data[0] == 0xEF.toByte() && data[1] == 0xBB.toByte() && data[2] == 0xBF.toByte() ->
        String(data, 3, data.size - 3, Charsets.UTF_8)
    else -> String(data, Charsets.UTF_8)
}
