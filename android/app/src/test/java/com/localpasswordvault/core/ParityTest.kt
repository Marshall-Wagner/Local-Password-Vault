package com.localpasswordvault.core

import com.localpasswordvault.core.Fixtures.d
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs

/** The Android app must give exactly the numbers the Windows app gives. */
class ParityTest {
    private fun close(expected: Double, actual: Double, what: String) =
        assertTrue("$what: expected $expected, got $actual", abs(expected - actual) <= 1e-9 * maxOf(1.0, abs(expected)))

    @Test fun wordlists() {
        assertEquals(541, Wordlists.RANKED_WORDS.size)
        assertEquals(246, Wordlists.N_COMMON_PASSWORDS)
        assertEquals(1, Wordlists.RANKED_WORDS["123456"])
        assertTrue("pa\$\$word" in Wordlists.RANKED_WORDS)
    }

    @Test fun entropyMatchesWindows() {
        val data = Fixtures.json("entropy_cases.json")
        for (case in data.arr("cases")!!.map { it as JsonObject }) {
            val pw = case.str("password")!!
            val inputs = case.arr("inputs")!!.map { it.jsonPrimitive.content }
            val r = Entropy.analyze(pw, inputs)
            val what = "'$pw'"
            assertEquals(what, case.long("length")!!.toInt(), r.length)
            assertEquals(what, case.long("pool")!!.toInt(), r.poolSize)
            assertEquals(what, case.arr("classes")!!.map { it.jsonPrimitive.content }, r.charClasses)
            close(case.num("naive")!!, r.naiveBits, "$what naive")
            close(case.num("effective")!!, r.effectiveBits, "$what effective")
            assertEquals(what, case.str("rating"), r.rating)
            assertEquals(what, case.str("offline"), r.crackTimeOffline)
            assertEquals(what, case.str("online"), r.crackTimeOnline)
            val patterns = case.arr("patterns")!!.map { it.jsonArray }
            assertEquals("$what patterns", patterns.map { it[2].jsonPrimitive.content to it[3].jsonPrimitive.content },
                         r.patterns.map { it.kind to it.token })
            for ((p, got) in patterns.zip(r.patterns)) {
                assertEquals(what, p[0].jsonPrimitive.content.toInt(), got.start)
                close(p[4].d(), got.bits, "$what pattern bits")
                assertEquals(what, p[5].jsonPrimitive.content, got.detail)
            }
            assertEquals(what, case.arr("warnings")!!.map { it.jsonPrimitive.content }, r.warnings)
            assertEquals(what, case.arr("suggestions")!!.map { it.jsonPrimitive.content }, r.suggestions)
        }
        for (ui in data.arr("user_inputs")!!.map { it as JsonObject }) {
            val a = ui.arr("args")!!
            val got = Entropy.userInputsFor(a[0].jsonPrimitive.content, a[1].jsonPrimitive.content,
                                            a[2].jsonPrimitive.content, a[3].jsonArray.map { it.jsonPrimitive.content })
            assertEquals(ui.arr("result")!!.map { it.jsonPrimitive.content }, got)
        }
        for (pair in data.arr("human_duration")!!.map { it.jsonArray }) {
            assertEquals(pair[1].jsonPrimitive.content, Entropy.humanDuration(pair[0].d()))
        }
    }

    @Test fun personalWords() {
        val words = Entropy.userInputsFor(title = "https://www.github.com/login smith88")
        assertEquals(listOf("github"), Entropy.personalWordsIn("Github2024!", words))
        assertEquals(listOf("github"), Entropy.personalWordsIn("G1thub-rocks", words))
        assertEquals(listOf("github"), Entropy.personalWordsIn("buhtig99", words))
        assertEquals(listOf("smith"), Entropy.personalWordsIn("Smith1988!", words))
        assertEquals(emptyList<String>(), Entropy.personalWordsIn("correct-horse-battery", words))
    }

    @Test fun crackTimeMatchesWindows() {
        val data = Fixtures.json("cracktime_cases.json")
        for ((hw, schemes) in data.obj("rates")!!) {
            for ((scheme, rate) in schemes as JsonObject) close(rate.d(), CrackTime.guessesPerSecond(hw, scheme), "$hw/$scheme")
        }
        for ((hw, schemes) in data.obj("sources")!!) {
            for ((scheme, source) in schemes as JsonObject) {
                assertEquals(source.jsonPrimitive.content, CrackTime.getHardware(hw).rateSource(scheme))
            }
        }
        assertEquals(data.arr("labels")!!.map { it.jsonArray.map { v -> v.jsonPrimitive.content } },
                     CrackTime.HARDWARE.map { listOf(it.key, it.label, it.detail, it.group) })
        for (p in data.arr("durations")!!.map { it.jsonArray }) assertEquals(p[1].jsonPrimitive.content, CrackTime.formatDuration(p[0].d()))
        for (p in data.arr("scientific")!!.map { it.jsonArray }) assertEquals(p[1].jsonPrimitive.content, CrackTime.scientific(p[0].d()))
        for (p in data.arr("rates_text")!!.map { it.jsonArray }) assertEquals(p[1].jsonPrimitive.content, CrackTime.formatRate(p[0].d()))
        for (e in data.arr("estimates")!!.map { it as JsonObject }) {
            val r = Entropy.analyze(e.str("password")!!)
            val got = CrackTime.estimate(r.naiveBits, r.effectiveBits, e.str("hardware")!!, e.str("scheme")!!)
            assertEquals(e.toString(), listOf(e.str("average"), e.str("worst"), e.str("smart"), e.str("online")),
                         listOf(got.average, got.worstCase, got.smartAverage, got.onlineAverage))
        }
        for (b in data.arr("bandwidth")!!.map { it.jsonArray }) {
            val want = b[1].takeIf { it !is JsonNull }?.jsonArray?.let { it[0].jsonPrimitive.content to it[1].jsonPrimitive.content.toInt() }
            assertEquals(want, CrackTime.bandwidthForDevice(b[0].jsonPrimitive.content))
        }
        assertEquals(data.long("argon2_bytes"), CrackTime.ARGON2_BYTES_PER_GUESS)
    }

    @Test fun hashcatBenchmarkParsing() {
        val expected = Fixtures.json("hashcat_parsed.json")
        for (name in listOf("hashcat6", "hashcat5")) {
            val got = CrackTime.parseHashcatBenchmark(Fixtures.bytes("$name.txt").toString(Charsets.UTF_8))
            val want = expected.obj(name)!!
            assertEquals(want.str("device"), got.device)
            val wantRates = want.obj("rates")!!
            assertEquals(wantRates.keys, got.rates.keys)
            for ((k, v) in wantRates) close(v.d(), got.rates.getValue(k), "$name $k")
            assertEquals(want.arr("notes")!!.map { it.jsonPrimitive.content }, got.notes)
        }
    }

    @Test fun importsMatchWindows() {
        val expected = Fixtures.json("import_expected.json")
        val secrets = mapOf("protected.zip" to "zip secret", "proton_pgp.zip" to "export passphrase",
                            "bitwarden_protected_pbkdf2.json" to "bw export pass",
                            "bitwarden_protected_argon2.json" to "bw export pass")
        for ((name, wantElement) in expected) {
            val want = wantElement as JsonObject
            val got = try {
                importWithSecrets(name, secrets[name])
            } catch (e: ImportFailedException) {
                assertEquals(name, want.str("error"), e.message)
                continue
            }
            assertEquals(name, null, want.str("error"))
            assertEquals(name, want.arr("warnings")!!.map { it.jsonPrimitive.content }, got.warnings)
            assertEquals(name, want.arr("sources")!!.map { it.jsonPrimitive.content }, got.sources)
            assertEquals(name, want.bool("plaintext_on_disk"), got.plaintextOnDisk)
            val wantEntries = want.arr("entries")!!.map { it as JsonObject }
            assertEquals(name, wantEntries.size, got.entries.size)
            for ((w, e) in wantEntries.zip(got.entries)) {
                val j = e.toJson()
                for (key in listOf("title", "username", "email", "password", "urls", "notes", "totp", "folder",
                                   "item_type", "custom_fields", "password_history", "source")) {
                    assertEquals("$name ${e.title} $key", w[key], j[key])
                }
                val created = w["created"]
                if (created is JsonPrimitive && created.content != "null" && created.d() < 1.75e9) close(created.d(), e.created, "$name created")
            }
        }
    }

    private fun importWithSecrets(name: String, secret: String?): ImportResult {
        val secrets = HashMap<String, String>()
        while (true) {
            try {
                return Importers.importBytes(name, Fixtures.bytes(name), secrets)
            } catch (e: NeedSecretException) {
                secrets[Importers.secretKey(e)] = secret ?: throw ImportCancelledException()
            }
        }
    }
}
