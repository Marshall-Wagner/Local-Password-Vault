package com.localpasswordvault.core

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class VaultCompatTest {
    @get:Rule val tmp = TemporaryFolder()
    private val fast = mapOf("memory_cost" to 1024, "iterations" to 1, "lanes" to 1)
    private val expected = Fixtures.json("python_fast_expected.json")
    private val master = expected.str("master")!!

    @Test fun canonicalJsonMatchesPython() {
        val header = buildJsonObject {
            put("magic", "LPV1"); put("cipher", "AES-256-GCM")
            put("kdf", buildJsonObject { put("name", "argon2id"); put("salt", "ab+/=="); put("memory_cost", 262144) })
            put("note", "café \"q\" ✓\n😀")
        }
        assertEquals("{\"cipher\":\"AES-256-GCM\",\"kdf\":{\"memory_cost\":262144,\"name\":\"argon2id\",\"salt\":\"ab+/==\"}," +
            "\"magic\":\"LPV1\",\"note\":\"caf\\u00e9 \\\"q\\\" \\u2713\\n\\ud83d\\ude00\"}", PyJson.canonical(header))
    }

    @Test fun opensVaultMadeOnWindows() {
        val vault = Vault.unlock(Fixtures.copyToTemp("python_fast.lpv", tmp.root), master)
        val want = expected.arr("entries")!!.map { it as JsonObject }
        assertEquals(want.size, vault.entries.size)
        for ((w, got) in want.zip(vault.entries)) {
            assertTrue("$w\n!=\n${got.toJson()}", sameJson(w, got.toJson()))
        }
        val gh = vault.entries.first { it.title == "GitHub" }
        assertEquals("newer-password", gh.password)
        assertEquals("S3cret-Pässwörd ✓", gh.passwordHistory.single().password)
        assertEquals(CustomField("PIN", "1234", true), gh.customFields.single())
        assertEquals("secret note 😀", vault.entries.first { it.itemType == "note" }.notes)
        assertEquals(expected.obj("settings")!!["generator"], vault.settings["generator"]) // Windows-only setting kept
    }

    /** Deep JSON equality where numbers compare by value (Python writes 1796415433.9, Kotlin 1.7964154339E9). */
    private fun sameJson(a: kotlinx.serialization.json.JsonElement, b: kotlinx.serialization.json.JsonElement): Boolean = when {
        a is JsonObject && b is JsonObject -> a.keys == b.keys && a.keys.all { sameJson(a.getValue(it), b.getValue(it)) }
        a is JsonArray && b is JsonArray -> a.size == b.size && a.indices.all { sameJson(a[it], b[it]) }
        a is JsonPrimitive && b is JsonPrimitive && !a.isString && !b.isString &&
            a.content.toDoubleOrNull() != null -> a.content.toDoubleOrNull() == b.content.toDoubleOrNull()
        else -> a == b
    }

    @Test fun opensWindowsVaultWithRealSettings() {
        // 256 MiB / 4 passes / 4 lanes, exactly as the Windows app creates by default.
        val vault = Vault.unlock(Fixtures.copyToTemp("python_default.lpv", tmp.root), master)
        assertEquals(setOf("GitHub", "Note only"), vault.entries.map { it.title }.toSet())
    }

    @Test fun wrongPasswordAndTampering() {
        val file = Fixtures.copyToTemp("python_fast.lpv", tmp.root)
        try {
            Vault.unlock(file, "not the password"); fail()
        } catch (e: WrongPasswordException) { /* expected */ }
        val doc = PyJson.json.parseToJsonElement(file.readText()) as JsonObject
        val kdf = doc.obj("kdf")!!
        val tampered = JsonObject(doc + ("kdf" to JsonObject(kdf + ("iterations" to JsonPrimitive(2)))))
        file.writeText(tampered.toString())
        try {
            Vault.unlock(file, master); fail()
        } catch (e: WrongPasswordException) { /* header is authenticated */ }
    }

    @Test fun createSaveReopenAndExportForPythonCheck() {
        val file = File(tmp.root, "v.lpv")
        val vault = Vault.create(file, "Café au lait, s'il vous plaît!", fast)
        vault.addEntry(Entry(title = "Android", username = "droid", password = "pässwörd 😀", urls = listOf("https://a.com"),
                             customFields = listOf(CustomField("PIN", "9", true))))
        vault.lock()
        assertTrue(vault.isLocked)
        val nfd = java.text.Normalizer.normalize("Café au lait, s'il vous plaît!", java.text.Normalizer.Form.NFD)
        val again = Vault.unlock(file, nfd) // NFC-normalised like Windows
        assertEquals("pässwörd 😀", again.entries.single().password)
        // Leave copies for the Python cross-check (app/build/interop/).
        val interop = File("build/interop").apply { mkdirs() }
        file.copyTo(File(interop, "kotlin_created.lpv"), overwrite = true)
        val resaved = Vault.unlock(Fixtures.copyToTemp("python_fast.lpv", tmp.root), master)
        resaved.addEntry(Entry(title = "Added on Android", password = "x"))
        resaved.file.copyTo(File(interop, "python_resaved_by_kotlin.lpv"), overwrite = true)
    }

    @Test fun eachSaveUsesNewNonceAndKeepsBackup() {
        val file = File(tmp.root, "v.lpv")
        val vault = Vault.create(file, "a long test master password", fast)
        val n1 = (PyJson.json.parseToJsonElement(file.readText()) as JsonObject).str("nonce")
        vault.save()
        val n2 = (PyJson.json.parseToJsonElement(file.readText()) as JsonObject).str("nonce")
        assertNotEquals(n1, n2)
        assertTrue(File(file.path + ".bak").exists())
    }

    @Test fun changeMasterPassword() {
        val file = File(tmp.root, "v.lpv")
        val vault = Vault.create(file, "first master password!", fast)
        vault.addEntry(Entry(title = "x", password = "y"))
        vault.changeMasterPassword("first master password!", "second master password!", fast)
        vault.lock()
        try { Vault.unlock(file, "first master password!"); fail() } catch (e: WrongPasswordException) { }
        assertEquals("y", Vault.unlock(file, "second master password!").entries.single().password)
        try { Vault.unlock(File(file.path + ".bak"), "first master password!"); fail() } catch (e: WrongPasswordException) { }
    }

    @Test fun duplicatesHistoryAndRollback() {
        val file = File(tmp.root, "v.lpv")
        val vault = Vault.create(file, "a long test master password", fast)
        vault.addEntry(Entry(title = "Site", username = "u", password = "p", urls = listOf("https://a.com")))
        val incoming = listOf(Entry(title = "site", username = "U", password = "p", urls = listOf("https://a.com/")),
                              Entry(title = "Other", username = "u", password = "p2"))
        assertEquals(1, vault.countDuplicates(incoming))
        assertEquals(1 to 1, vault.addEntries(incoming))
        val e = vault.entries.first().withPassword("new")
        vault.updateEntry(e)
        assertEquals("p", vault.entries.first().passwordHistory.single().password)
        file.delete(); file.mkdirs() // saving now fails (path is a directory)
        val before = vault.entries.size
        try { vault.addEntry(Entry(title = "fails")); fail() } catch (e: Exception) { }
        assertEquals(before, vault.entries.size)
        assertFalse(vault.entries.any { it.title == "fails" })
    }

    @Test fun entryJsonRoundTrip() {
        val e = Entry(title = "t", urls = listOf("u1", "u2"), customFields = listOf(CustomField("a", "b", true)),
                      passwordHistory = listOf(HistoryItem("old", 1.5)), itemType = "card")
        assertEquals(e, Entry.fromJson(e.toJson()))
        assertEquals("other", Entry.fromJson(buildJsonObject { put("title", "x"); put("urls", JsonArray(emptyList())) }).itemType)
    }
}
