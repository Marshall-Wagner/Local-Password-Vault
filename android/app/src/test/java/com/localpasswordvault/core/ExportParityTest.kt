package com.localpasswordvault.core

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.util.zip.ZipInputStream
import kotlin.math.floor
import kotlin.math.roundToLong

/** Exports are identical on Android and Windows (fixtures: tools/make_export_cases.py). */
class ExportParityTest {
    private val cases = Fixtures.json("export_cases.json")
    private val passphrase = cases["passphrase"]!!.jsonPrimitive.content
    private val rich = cases["rich_entries"]!!.jsonArray.map { Entry.fromJson(it as JsonObject) }

    @Test
    fun sameCsvAsTheWindowsApp() {
        val entries = cases["entries"]!!.jsonArray.map { Entry.fromJson(it as JsonObject) }
        assertEquals(cases["csv"]!!.jsonPrimitive.content, Exporters.toCsv(entries))
    }

    @Test
    fun sameBitwardenAndProtonDocumentsAsTheWindowsApp() {
        assertEquals(cases["bitwarden"], Exporters.toBitwarden(rich))
        assertEquals(cases["proton"], Exporters.toProton(rich))
    }

    /** Import with the passphrase (asked for the way the app's screens ask). */
    private fun import(name: String, data: ByteArray, secret: String = passphrase): ImportResult = try {
        Importers.importBytes(name, data)
    } catch (e: NeedSecretException) {
        Importers.importBytes(name, data, mapOf(Importers.secretKey(e) to secret))
    }

    @Test
    fun readsTheWindowsAppsEncryptedExportsLikeItDoes() {
        val expected = cases["imported"]!!.jsonObject
        for (name in listOf("export_bitwarden.json", "export_proton.zip")) {
            val result = import(name, Fixtures.bytes(name))
            assertFalse(result.plaintextOnDisk)
            val want = expected[name]!!.jsonArray.map { Entry.fromJson(it as JsonObject).copy(id = "") }
            assertEquals(name, want, result.entries.map { it.copy(id = "") })
        }
    }

    @Test
    fun wrongPassphrasesAreRefused() {
        for (name in listOf("export_bitwarden.json", "export_proton.zip")) {
            try {
                import(name, Fixtures.bytes(name), "wrong passphrase")
                fail("$name opened with a wrong passphrase")
            } catch (e: ImportFailedException) {
                assertTrue(e.message!!, e.message!!.contains("Incorrect pass"))
            }
        }
    }

    @Test
    fun bitwardenRoundTrip() {
        val data = Exporters.toBitwardenEncrypted(rich, passphrase)
        assertFalse(data.contains("Jane Doe"))
        saveForTheWindowsCheck("android_bitwarden.json", data.toByteArray())
        val got = import("bitwarden.json", data.toByteArray()).entries.associateBy { it.title }
        assertEquals(rich.map { it.title }.toSet(), got.keys)
        for (want in rich) {
            val e = got.getValue(want.title)
            assertEquals(want.title, listOf(want.notes, want.folder, want.password, want.urls, want.totp, want.passwordHistory),
                         listOf(e.notes, e.folder, e.password, e.urls, e.totp, e.passwordHistory))
            assertEquals(floor(want.created * 1000).toLong(), (e.created * 1000).roundToLong())
            if (Exporters.isLogin(want)) {
                assertEquals("login", e.itemType)
                assertEquals(want.customFields, e.customFields)
                assertEquals(want.loginName, e.loginName)
            } else {
                assertEquals(want.itemType, e.itemType)
                assertEquals(Exporters.loginDetailsAsFields(want).filter { it.name != "Email" } + want.customFields, e.customFields)
                assertEquals(listOf("", want.email), listOf(e.username, e.email))
            }
        }
    }

    @Test
    fun protonRoundTrip() {
        val data = Exporters.toProtonPgpZip(rich, passphrase)
        saveForTheWindowsCheck("android_proton.zip", data)
        ZipInputStream(ByteArrayInputStream(data)).use { zip ->
            val entry = zip.nextEntry!!
            assertEquals("Proton Pass/data.pgp", entry.name)
            assertTrue(String(zip.readBytes(), Charsets.US_ASCII).startsWith("-----BEGIN PGP MESSAGE-----"))
            assertEquals(null, zip.nextEntry)
        }
        val got = import("Proton Pass export.zip", data).entries.associateBy { it.title }
        assertEquals(rich.map { it.title }.toSet(), got.keys)
        for (want in rich) {
            val e = got.getValue(want.title)
            assertEquals(want.title, listOf(want.notes, want.folder), listOf(e.notes, e.folder))
            assertEquals(floor(want.created), e.created, 0.0)
            if (Exporters.isLogin(want)) {
                assertEquals(listOf("login", want.password, want.urls, want.username, want.email, want.customFields),
                             listOf(e.itemType, e.password, e.urls, e.username, e.email, e.customFields))
                if (want.totp.isNotEmpty()) {
                    assertEquals(Totp.current(want.totp, 1_700_000_000.0), Totp.current(e.totp, 1_700_000_000.0))
                }
            } else {
                assertEquals("note", e.itemType)
                assertEquals(Exporters.loginDetailsAsFields(want) + want.customFields, e.customFields)
            }
        }
    }

    @Test
    fun pgpMessagesCarryProtonsSettings() {
        val armored = String(Exporters.pgpEncrypt("x".toByteArray(), passphrase), Charsets.US_ASCII)
        assertFalse(armored.contains("Version:"))
        assertTrue(armored.lines().any { it.length == 5 && it.startsWith("=") }) // the armor checksum
        assertEquals("x", String(Importers.decryptPgp(armored.toByteArray(), passphrase)))
    }

    /** Android's own exports, for the Windows app (and GnuPG) to read: see the summary of this change. */
    private fun saveForTheWindowsCheck(name: String, data: ByteArray) {
        val dir = File("build/test-exports").apply { mkdirs() }
        File(dir, name).writeBytes(data)
    }

}
