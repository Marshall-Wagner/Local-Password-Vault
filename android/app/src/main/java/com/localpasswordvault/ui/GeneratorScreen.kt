package com.localpasswordvault.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.localpasswordvault.Session
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.core.Generator
import com.localpasswordvault.core.PyJson
import com.localpasswordvault.core.bool
import com.localpasswordvault.core.long
import com.localpasswordvault.core.str
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.math.roundToInt

/** Generator settings are remembered on this phone (they are not secret). */
private fun loadOptions(): Generator.Options {
    val o = Session.prefString("generator")?.let { runCatching { PyJson.json.parseToJsonElement(it) as JsonObject }.getOrNull() }
        ?: return Generator.Options()
    val d = Generator.Options()
    return Generator.Options(
        length = (o.long("length")?.toInt() ?: d.length).coerceIn(Generator.MIN_LENGTH, Generator.MAX_LENGTH),
        lowercase = o.bool("lowercase") ?: d.lowercase, uppercase = o.bool("uppercase") ?: d.uppercase,
        digits = o.bool("digits") ?: d.digits, symbols = o.bool("symbols") ?: d.symbols,
        symbolSet = o.str("symbol_set")?.takeIf { it.isNotEmpty() } ?: d.symbolSet,
        excludeAmbiguous = o.bool("exclude_ambiguous") ?: d.excludeAmbiguous,
    )
}

private fun saveOptions(o: Generator.Options) = Session.setPrefString("generator", buildJsonObject {
    put("length", o.length); put("lowercase", o.lowercase); put("uppercase", o.uppercase); put("digits", o.digits)
    put("symbols", o.symbols); put("symbol_set", o.symbolSet); put("exclude_ambiguous", o.excludeAmbiguous)
}.toString())

@Composable
fun GeneratorScreen() {
    ScreenScaffold("Password generator") { GeneratorPanel(onUse = null) }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun GeneratorPanel(onUse: ((String) -> Unit)?) {
    var options by remember { mutableStateOf(loadOptions()) }
    fun generateOrNull(o: Generator.Options) = runCatching { Generator.generate(o) }.getOrNull()
    var password by remember { mutableStateOf(generateOrNull(options)) }

    fun update(o: Generator.Options) {
        options = o
        saveOptions(o)
        password = generateOrNull(o)
    }

    val report = remember(password) { password?.let { Entropy.analyze(it) } }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        CodeBox(password ?: "Select at least one kind of character.")
        StrengthMeter(report)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { password = generateOrNull(options) }) {
                Icon(Icons.Filled.Refresh, null); Spacer(Modifier.width(6.dp)); Text("New password")
            }
            OutlinedButton(onClick = { password?.let { Session.copy(it, "Password") } }, enabled = password != null) {
                Icon(Icons.Filled.ContentCopy, null); Spacer(Modifier.width(6.dp)); Text("Copy")
            }
            if (onUse != null) {
                Button(onClick = { password?.let(onUse) }, enabled = password != null) { Text("Use this password") }
            }
        }
        Section {
            Text("Length: ${options.length} characters", fontWeight = FontWeight.SemiBold)
            Slider(
                value = options.length.toFloat(),
                onValueChange = { v -> v.roundToInt().let { if (it != options.length) update(options.copy(length = it)) } },
                valueRange = Generator.MIN_LENGTH.toFloat()..Generator.MAX_LENGTH.toFloat(),
            )
            CheckRow("Lowercase (a-z)", options.lowercase) { update(options.copy(lowercase = it)) }
            CheckRow("Uppercase (A-Z)", options.uppercase) { update(options.copy(uppercase = it)) }
            CheckRow("Digits (0-9)", options.digits) { update(options.copy(digits = it)) }
            CheckRow("Symbols", options.symbols) { update(options.copy(symbols = it)) }
            if (options.symbols) {
                OutlinedTextField(
                    options.symbolSet, { update(options.copy(symbolSet = it.ifEmpty { Generator.DEFAULT_SYMBOLS })) },
                    label = { Text("Symbols to use") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                )
            }
            CheckRow("Avoid look-alike characters (I l 1 | O 0 o)", options.excludeAmbiguous) {
                update(options.copy(excludeAmbiguous = it))
            }
            val size = Generator.alphabet(options).length
            Muted("About ${"%.0f".format(Generator.entropyBits(options))} bits of entropy: ${options.length} characters " +
                  "chosen at random from $size. Made with the phone's secure random generator; nothing is stored " +
                  "until you save it.")
        }
    }
}

@Composable
fun CheckRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().toggleable(value = checked, onValueChange = onChange, role = Role.Checkbox),
        verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked, onCheckedChange = null, modifier = Modifier.padding(12.dp))
        Text(label, style = MaterialTheme.typography.bodyLarge)
    }
}
