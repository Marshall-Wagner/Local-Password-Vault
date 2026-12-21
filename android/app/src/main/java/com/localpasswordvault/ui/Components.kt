@file:OptIn(ExperimentalMaterial3Api::class)

package com.localpasswordvault.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.localpasswordvault.Nav
import com.localpasswordvault.Session
import com.localpasswordvault.core.CrackTime
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.ui.theme.LocalPalette
import com.localpasswordvault.ui.theme.MonoFamily
import com.localpasswordvault.ui.theme.Tones
import com.localpasswordvault.ui.theme.color
import kotlin.math.log10

const val MASK = "••••••••••"

/** Standard screen: top bar with back arrow, scrolling column of content, and the message bar. */
@Composable
fun ScreenScaffold(
    title: String,
    onBack: (() -> Unit)? = { Nav.back() },
    actions: @Composable RowScope.() -> Unit = {},
    floatingActionButton: @Composable () -> Unit = {},
    scroll: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    val snackbar = remember { SnackbarHostState() }
    val message = Session.message
    LaunchedEffect(message) {
        if (message != null) {
            Session.message = null
            snackbar.showSnackbar(message)
        }
    }
    val p = LocalPalette.current
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                navigationIcon = {
                    if (onBack != null) {
                        IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                    }
                },
                actions = actions,
                colors = TopAppBarDefaults.topAppBarColors(containerColor = color(p.surface),
                                                           titleContentColor = color(p.text),
                                                           navigationIconContentColor = color(p.text),
                                                           actionIconContentColor = color(p.text)),
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
        floatingActionButton = floatingActionButton,
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        val base = Modifier.fillMaxSize().padding(padding).imePadding()
        Column(
            modifier = (if (scroll) base.verticalScroll(rememberScrollState()) else base)
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            content = content,
        )
    }
}

/** A titled card. */
@Composable
fun Section(title: String? = null, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Tones.surface, contentColor = Tones.text),
        shape = RoundedCornerShape(12.dp),
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (title != null) Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            content()
        }
    }
}

@Composable
fun Muted(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier = modifier, color = Tones.muted, style = MaterialTheme.typography.bodyMedium)

@Composable
fun Toned(text: String, tone: String, modifier: Modifier = Modifier, bold: Boolean = false) =
    Text(text, modifier = modifier, color = Tones.of(tone), style = MaterialTheme.typography.bodyMedium,
         fontWeight = if (bold) FontWeight.SemiBold else null)

/** Label above a value (used for read-only stats). */
@Composable
fun StatRow(label: String, value: String, valueColor: Color? = null, bold: Boolean = false) {
    Column(Modifier.fillMaxWidth()) {
        Text(label, color = Tones.muted, style = MaterialTheme.typography.labelMedium)
        Text(value, color = valueColor ?: Tones.text, style = MaterialTheme.typography.bodyLarge,
             fontWeight = if (bold) FontWeight.SemiBold else null)
    }
}

/** Password input with a show/hide eye. No autocorrect or keyboard learning. */
@Composable
fun PasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    imeAction: ImeAction = ImeAction.Done,
    onImeAction: () -> Unit = {},
    focusRequester: FocusRequester? = null,
    supportingText: String? = null,
    isError: Boolean = false,
    mono: Boolean = true,
    trailing: @Composable RowScope.() -> Unit = {},
) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        isError = isError,
        supportingText = supportingText?.let { { Text(it) } },
        textStyle = if (mono && visible) MaterialTheme.typography.bodyLarge.copy(fontFamily = MonoFamily)
        else MaterialTheme.typography.bodyLarge,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false,
                                          imeAction = imeAction),
        keyboardActions = KeyboardActions(onDone = { onImeAction() }, onNext = { onImeAction() },
                                          onGo = { onImeAction() }),
        trailingIcon = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                trailing()
                IconButton(onClick = { visible = !visible }) {
                    Icon(if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                         if (visible) "Hide password" else "Show password")
                }
            }
        },
        modifier = modifier.fillMaxWidth().let { if (focusRequester != null) it.focusRequester(focusRequester) else it },
    )
}

/** Five-segment bar + rating, coloured like the Windows strength meter. */
@Composable
fun StrengthMeter(report: Entropy.StrengthReport?, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    val tone = report?.let { Tones.rating(it.rating) } ?: Tones.muted
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(Modifier.fillMaxWidth().semantics { contentDescription = report?.rating ?: "No password" },
            horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            for (i in 0 until 5) {
                val on = report != null && report.length > 0 && i <= report.score
                Box(Modifier.weight(1f).height(6.dp).clip(RoundedCornerShape(3.dp))
                        .background(if (on) tone else color(p.trough)))
            }
        }
        Text(
            if (report == null || report.length == 0) "Strength: -"
            else "Strength: ${report.rating}  (${"%.0f".format(report.effectiveBits)} bits)",
            color = tone, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold,
        )
    }
}

/** Colour for a brute-force time: red under a day ... dark green beyond a million years (as on Windows). */
fun timeTone(log10Secs: Double): String {
    val years = log10Secs - log10(CrackTime.SECONDS_PER_YEAR)
    return when {
        log10Secs < log10(86400.0) -> "danger"
        years < 0 -> "warning"
        years < 3 -> "fair"
        years < 6 -> "success"
        else -> "strong"
    }
}

/** A read-only "button that looks like a field" opening a menu of choices. */
@Composable
fun <T> Dropdown(
    label: String,
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    var open by remember { mutableStateOf(false) }
    val p = LocalPalette.current
    Column(modifier.fillMaxWidth()) {
        Text(label, color = Tones.muted, style = MaterialTheme.typography.labelMedium)
        Spacer(Modifier.height(4.dp))
        Box {
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(color(p.field))
                    .border(1.dp, color(p.border), RoundedCornerShape(8.dp))
                    .clickable { open = true }.padding(horizontal = 12.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(options.firstOrNull { it.first == selected }?.second ?: "", Modifier.weight(1f),
                     style = MaterialTheme.typography.bodyLarge)
                Icon(Icons.Filled.ArrowDropDown, null)
            }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                for ((value, text) in options) {
                    DropdownMenuItem(text = { Text(text) }, onClick = { open = false; onSelect(value) })
                }
            }
        }
    }
}

@Composable
fun ConfirmDialog(
    title: String,
    text: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
    danger: Boolean = false,
    dismissLabel: String = "Cancel",
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(text) },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text(confirmLabel, color = if (danger) Tones.of("danger") else MaterialTheme.colorScheme.primary)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(dismissLabel) } },
    )
}

@Composable
fun InfoDialog(title: String, text: String, onDismiss: () -> Unit) {
    AlertDialog(onDismissRequest = onDismiss, title = { Text(title) }, text = { Text(text) },
                confirmButton = { TextButton(onClick = onDismiss) { Text("OK") } })
}

/** Ask for a password (archive, encrypted export...). */
@Composable
fun SecretDialog(title: String, prompt: String, onSubmit: (String) -> Unit, onCancel: () -> Unit,
                 confirmLabel: String = "OK") {
    var value by remember { mutableStateOf("") }
    val focus = remember { FocusRequester() }
    AlertDialog(
        onDismissRequest = onCancel,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(prompt)
                PasswordField(value, { value = it }, "Password", focusRequester = focus,
                              onImeAction = { if (value.isNotEmpty()) onSubmit(value) })
            }
        },
        confirmButton = { TextButton(onClick = { onSubmit(value) }, enabled = value.isNotEmpty()) { Text(confirmLabel) } },
        dismissButton = { TextButton(onClick = onCancel) { Text("Cancel") } },
    )
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }
}

/** Modal spinner for slow work (Argon2id key derivation takes a few seconds on a phone). */
@Composable
fun BusyDialog(text: String) {
    Dialog(onDismissRequest = {}, properties = DialogProperties(dismissOnBackPress = false, dismissOnClickOutside = false)) {
        Surface(shape = RoundedCornerShape(16.dp), color = Tones.surface, contentColor = Tones.text) {
            Row(Modifier.padding(24.dp).widthIn(max = 320.dp), verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(28.dp), strokeWidth = 3.dp)
                Spacer(Modifier.width(16.dp))
                Text(text)
            }
        }
    }
}

/** Monospace block for commands and passwords. */
@Composable
fun CodeBox(text: String, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    Text(
        text, modifier = modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(color(p.field))
            .border(1.dp, color(p.border), RoundedCornerShape(8.dp)).padding(10.dp),
        fontFamily = MonoFamily, style = MaterialTheme.typography.bodyMedium, color = Tones.text,
    )
}
