@file:OptIn(ExperimentalMaterial3Api::class)

package com.localpasswordvault.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AlternateEmail
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.Category
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.automirrored.filled.StickyNote2
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.localpasswordvault.Nav
import com.localpasswordvault.Screen
import com.localpasswordvault.Session
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.core.Entry
import com.localpasswordvault.core.ITEM_TYPE_LABELS
import com.localpasswordvault.ui.theme.LocalAppearance
import com.localpasswordvault.ui.theme.LocalPalette
import com.localpasswordvault.ui.theme.Tones
import com.localpasswordvault.ui.theme.color
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

fun typeIcon(itemType: String): ImageVector = when (itemType) {
    "login" -> Icons.Filled.Key
    "note" -> Icons.AutoMirrored.Filled.StickyNote2
    "card" -> Icons.Filled.CreditCard
    "identity" -> Icons.Filled.Badge
    "alias" -> Icons.Filled.AlternateEmail
    else -> Icons.Filled.Category
}

/** Second line in the list: who you log in as, else the site, else the kind of item. */
fun Entry.subtitle(): String =
    loginName.ifEmpty { urls.firstOrNull()?.let { Entropy.hostname(it).ifEmpty { it } } ?: "" }
        .ifEmpty { ITEM_TYPE_LABELS[itemType] ?: "" }

private const val NO_FOLDER = "\u0000none"

@Composable
fun EntriesScreen() {
    val vault = Session.vault ?: return
    val revision = Session.revision
    var query by remember { mutableStateOf("") }
    var folder by remember { mutableStateOf<String?>(null) }
    var menu by remember { mutableStateOf(false) }
    val highlight = LocalAppearance.current.highlightWeak
    val p = LocalPalette.current

    val entries = remember(revision) { vault.entries.toList() }
    val folders = remember(revision) { vault.folders() }
    val shown = remember(revision, query, folder) {
        entries.filter { e ->
            e.matches(query) && when (folder) {
                null -> true
                NO_FOLDER -> e.folder.isEmpty()
                else -> e.folder == folder
            }
        }.sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.title })
    }
    // Strength ratings are worked out in the background (the analysis is too slow for big vaults on the UI thread).
    val ratings by produceState(emptyMap<String, Entropy.StrengthReport>(), revision, highlight) {
        value = if (!highlight) emptyMap() else withContext(Dispatchers.Default) {
            entries.filter { it.password.isNotEmpty() }
                .associate { it.id to Entropy.analyze(it.password, Entropy.entryUserInputs(it)) }
        }
    }

    val snackbar = remember { SnackbarHostState() }
    val message = Session.message
    LaunchedEffect(message) {
        if (message != null) {
            Session.message = null
            snackbar.showSnackbar(message)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Vault (${entries.size})") },
                actions = {
                    IconButton(onClick = { Nav.go(Screen.Generator) }) { Icon(Icons.Filled.Password, "Password generator") }
                    IconButton(onClick = { Session.lock() }) { Icon(Icons.Filled.Lock, "Lock") }
                    Box {
                        IconButton(onClick = { menu = true }) { Icon(Icons.Filled.MoreVert, "More") }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            for ((label, screen) in listOf(
                                "Security report" to Screen.Report,
                                "Password checker" to Screen.Checker,
                                "Import passwords" to Screen.Import,
                                "Export / backup" to Screen.Export,
                                "Settings" to Screen.Settings,
                                "Appearance" to Screen.Appearance,
                            )) {
                                DropdownMenuItem(text = { Text(label) }, onClick = { menu = false; Nav.go(screen) })
                            }
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = color(p.surface),
                                                           titleContentColor = color(p.text),
                                                           actionIconContentColor = color(p.text)),
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = { Nav.go(Screen.Edit(null)) }) { Icon(Icons.Filled.Add, "Add item") }
        },
        snackbarHost = { SnackbarHost(snackbar) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).imePadding()) {
            OutlinedTextField(
                value = query, onValueChange = { query = it }, singleLine = true,
                placeholder = { Text("Search title, username, site, notes") },
                leadingIcon = { Icon(Icons.Filled.Search, null) },
                trailingIcon = {
                    if (query.isNotEmpty()) IconButton(onClick = { query = "" }) { Icon(Icons.Filled.Clear, "Clear search") }
                },
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            )
            if (folders.isNotEmpty()) {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = folder == null, onClick = { folder = null }, label = { Text("All") })
                    for (f in folders) {
                        FilterChip(selected = folder == f, onClick = { folder = if (folder == f) null else f },
                                   label = { Text(f) })
                    }
                    FilterChip(selected = folder == NO_FOLDER, onClick = { folder = if (folder == NO_FOLDER) null else NO_FOLDER },
                               label = { Text("No folder") })
                }
            }
            if (shown.isEmpty()) {
                Column(Modifier.fillMaxWidth().padding(24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (entries.isEmpty()) {
                        Text("Your vault is empty.", style = MaterialTheme.typography.titleMedium)
                        Muted("Tap + to add a password, or import them from Proton Pass, Bitwarden, a browser " +
                              "or another app (menu > Import passwords).")
                    } else {
                        Muted("Nothing matches your search.")
                    }
                }
            }
            LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 88.dp)) {
                items(shown, key = { it.id }) { e ->
                    val report = ratings[e.id]
                    ListItem(
                        headlineContent = { Text(e.title.ifEmpty { "(untitled)" }, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        supportingContent = {
                            val sub = listOf(e.subtitle(), e.folder).filter { it.isNotEmpty() }.joinToString("  ·  ")
                            if (sub.isNotEmpty()) Text(sub, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        },
                        leadingContent = { Icon(typeIcon(e.itemType), ITEM_TYPE_LABELS[e.itemType]) },
                        trailingContent = {
                            if (report != null && report.score <= 1) {
                                Text(report.rating, color = Tones.rating(report.rating), style = MaterialTheme.typography.labelMedium)
                            }
                        },
                        colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.background,
                                                         supportingColor = Tones.muted, leadingIconColor = Tones.muted),
                        modifier = Modifier.clickable { Nav.go(Screen.Detail(e.id)) },
                    )
                    HorizontalDivider(color = Tones.border.copy(alpha = 0.5f))
                }
            }
        }
    }
}
