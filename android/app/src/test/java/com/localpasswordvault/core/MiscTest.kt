package com.localpasswordvault.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class MiscTest {
    @Test fun generator() {
        for (length in listOf(15, 20, 64)) assertEquals(length, Generator.generate(Generator.Options(length = length)).length)
        for (bad in listOf(14, 65)) {
            try { Generator.generate(Generator.Options(length = bad)); fail() } catch (e: IllegalArgumentException) { }
        }
        repeat(200) {
            val pw = Generator.generate(Generator.Options(length = 15))
            assertTrue(pw.any { it.isLowerCase() } && pw.any { it.isUpperCase() } && pw.any { it.isDigit() } &&
                       pw.any { !it.isLetterOrDigit() })
        }
        val noAmbiguous = Generator.generate(Generator.Options(length = 64, uppercase = false, symbols = false, excludeAmbiguous = true))
        assertFalse(noAmbiguous.any { it in Generator.AMBIGUOUS })
        assertEquals(500, (1..500).map { Generator.generate() }.toSet().size)
        assertEquals(94.0, Generator.entropyBits(Generator.Options(length = 20, uppercase = false, digits = false, symbols = false)), 0.05)
    }

    @Test fun csvExportRoundTrip() {
        val entries = listOf(
            Entry(title = "Shop, Inc", username = "me", email = "me@x.com", password = " sp\"ace ", urls = listOf("https://a.com", "https://b.com"),
                  notes = "line1\nline2", totp = "otpauth://x", folder = "Personal"),
            Entry(title = "Note", itemType = "note", notes = "just a note"),
        )
        val (parsed, _, _) = Importers.parseCsv(Exporters.toCsv(entries))
        assertEquals(2, parsed.size)
        val a = parsed[0]
        assertEquals(listOf("Shop, Inc", "me", "me@x.com", " sp\"ace ", "line1\nline2", "otpauth://x", "Personal"),
                     listOf(a.title, a.username, a.email, a.password, a.notes, a.totp, a.folder))
        assertEquals(listOf("https://a.com", "https://b.com"), a.urls)
        assertEquals("note", parsed[1].itemType)
    }

    @Test fun jsonExportRoundTrip() {
        val entries = listOf(Entry(title = "Full", password = "p", customFields = listOf(CustomField("PIN", "1", true)),
                                   passwordHistory = listOf(HistoryItem("old", 1.0))))
        val result = Importers.importBytes("export.json", Exporters.toJson(entries).toByteArray())
        val e = result.entries.single()
        assertEquals("Full", e.title)
        assertEquals(entries[0].customFields, e.customFields)
        assertEquals(entries[0].passwordHistory, e.passwordHistory)
        assertTrue(e.id != entries[0].id) // fresh ids so re-imports never collide
        assertEquals(listOf("export.json - Local Password Vault JSON, 1 item(s)"), result.sources)
    }

    @Test fun zipBombLimit() {
        Importers.setMemberLimitForTests(1000)
        try {
            val bomb = java.io.ByteArrayOutputStream().also { out ->
                java.util.zip.GZIPOutputStream(out).use { it.write(("{" + " ".repeat(50_000) + "}").toByteArray()) }
            }.toByteArray()
            try { Importers.importBytes("bomb.json.gz", bomb); fail() } catch (e: ImportFailedException) { }
        } finally {
            Importers.setMemberLimitForTests(null)
        }
    }

    @Test fun pgpWrongPassphraseAndCancel() {
        val data = Fixtures.bytes("proton_pgp.zip")
        try {
            Importers.importBytes("proton_pgp.zip", data, mapOf("pgp:proton_pgp.zip > Proton Pass/data.pgp" to "wrong"))
            fail()
        } catch (e: ImportFailedException) {
            assertTrue(e.message!!.contains("passphrase"))
        }
        try {
            Importers.importBytes("proton_pgp.zip", data, mapOf("pgp:proton_pgp.zip > Proton Pass/data.pgp" to ""))
            fail()
        } catch (e: ImportCancelledException) { }
    }

    @Test fun auditAndRatings() {
        val audit = Entropy.audit(listOf(Entry(title = "A", password = "password1"), Entry(title = "B", password = "password1"),
                                         Entry(title = "C", password = Generator.generate()), Entry(title = "N", itemType = "note")))
        assertEquals(3, audit.items.size)
        assertEquals(1, audit.withoutPassword)
        assertEquals(2, audit.reusedEntries)
        assertEquals(33, audit.healthScore)
        assertEquals("Very Strong", Entropy.ratingForBits(128.0).second)
    }
}
