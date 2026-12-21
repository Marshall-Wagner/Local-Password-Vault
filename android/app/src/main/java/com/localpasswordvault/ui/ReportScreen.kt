package com.localpasswordvault.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.localpasswordvault.Nav
import com.localpasswordvault.Screen
import com.localpasswordvault.Session
import com.localpasswordvault.core.Entropy
import com.localpasswordvault.ui.theme.Tones
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private val FILTERS = listOf("Needs attention", "Very weak or weak", "Reused", "Strong or very strong", "All")

private fun plural(n: Int, word: String) = "$n $word${if (n == 1) "" else "s"}"

/** Strength and reuse of every password in the vault (same analysis as the Windows security report). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ReportScreen() {
    val vault = Session.vault ?: return
    val revision = Session.revision
    val audit by produceState<Entropy.VaultAudit?>(null, revision) {
        val entries = vault.entries.toList()
        value = withContext(Dispatchers.Default) { Entropy.audit(entries) }
    }
    var filter by remember { mutableStateOf(FILTERS[0]) }
    var expanded by remember { mutableStateOf<String?>(null) }

    ScreenScaffold("Security report") {
        val a = audit
        if (a == null) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator()
                Spacer(Modifier.width(12.dp))
                Text("Analysing ${vault.entries.size} items...")
            }
            return@ScreenScaffold
        }
        Section {
            val tone = if (a.healthScore >= 80) "strong" else if (a.healthScore >= 50) "fair" else "danger"
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("${a.healthScore}%", style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold,
                     color = Tones.of(tone))
                Spacer(Modifier.width(14.dp))
                Muted("Vault health\n(strong and unique)")
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                for (rating in Entropy.RATINGS) {
                    Column {
                        Text("${a.ratingCounts[rating] ?: 0}", color = Tones.rating(rating), fontWeight = FontWeight.SemiBold,
                             style = MaterialTheme.typography.titleLarge)
                        Muted(rating)
                    }
                }
            }
            StatRow("Reused", if (a.reusedEntries > 0) "${plural(a.reusedEntries, "item")} share ${plural(a.reusedPasswords, "password")}"
                    else "None", if (a.reusedEntries > 0) Tones.of("warning") else null)
            StatRow("Average entropy", "${"%.0f".format(a.averageBits)} bits")
            StatRow("Analysed", "${plural(a.items.size, "password")} (${a.withoutPassword} without)")
        }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (f in FILTERS) FilterChip(selected = filter == f, onClick = { filter = f }, label = { Text(f) })
        }
        val items = a.items.filter {
            when (filter) {
                "Needs attention" -> it.needsAttention
                "Very weak or weak" -> it.report.score <= 1
                "Reused" -> it.reusedWith > 0
                "Strong or very strong" -> it.report.score >= 3
                else -> true
            }
        }.sortedWith(compareBy({ it.report.score }, { it.report.effectiveBits }, { it.title.lowercase() }))
        if (items.isEmpty()) {
            Muted(if (a.items.isEmpty()) "There are no passwords in the vault yet." else "Nothing to show for this filter.")
        } else Section {
            for ((i, item) in items.withIndex()) {
                if (i > 0) HorizontalDivider(color = Tones.border)
                val r = item.report
                Column(Modifier.fillMaxWidth().clickable { expanded = if (expanded == item.entryId) null else item.entryId }
                           .padding(vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(item.title.ifEmpty { "(untitled)" }, Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                        Text(r.rating, color = Tones.rating(r.rating), style = MaterialTheme.typography.labelLarge)
                    }
                    Muted(listOf(item.username, "${"%.1f".format(r.effectiveBits)} bits", r.crackTimeOffline)
                              .filter { it.isNotEmpty() }.joinToString("  ·  "))
                    if (item.issues.isNotEmpty()) Toned(item.issues.joinToString("; "), if (r.score <= 1) "danger" else "warning")
                    if (expanded == item.entryId) {
                        Spacer(Modifier.width(1.dp))
                        Text("Effective entropy ${"%.1f".format(r.effectiveBits)} bits; charset entropy " +
                             "${"%.1f".format(r.naiveBits)} bits (${r.length} chars from a pool of ${r.poolSize}: " +
                             "${r.charClasses.joinToString(", ").ifEmpty { "none" }}).")
                        Text("Estimated time to crack: offline (10 billion guesses/s) ${r.crackTimeOffline}; online " +
                             "(10 guesses/s) ${r.crackTimeOnline}.")
                        if (item.reusedWith > 0) {
                            Toned("This password is also used by ${item.reusedWith} other item(s). If one site leaks, all " +
                                  "of them are exposed.", "warning")
                        }
                        if (r.patterns.isNotEmpty()) Text("Guessable parts: " + r.patterns.joinToString("; ") { it.describe() })
                        for (w in r.warnings) Text("- $w")
                        for (s in r.suggestions) Text("Tip: $s")
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { Nav.go(Screen.Edit(item.entryId)) }) { Text("Edit") }
                            OutlinedButton(onClick = { Nav.go(Screen.CrackTimeFor(item.entryId)) }) {
                                Text("Time to crack")
                            }
                        }
                    }
                }
            }
        }
    }
}
