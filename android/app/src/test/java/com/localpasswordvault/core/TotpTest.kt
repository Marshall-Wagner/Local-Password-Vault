package com.localpasswordvault.core

import com.localpasswordvault.core.Fixtures.d
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64

class TotpTest {
    private fun b32(raw: ByteArray): String {
        // Standard base32 without padding.
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (b in raw) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                sb.append(alphabet[(buffer shr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) sb.append(alphabet[(buffer shl (5 - bits)) and 31])
        return sb.toString()
    }

    @Test fun rfc6238Vectors() {
        val keys = mapOf("SHA1" to "12345678901234567890", "SHA256" to "12345678901234567890123456789012",
                         "SHA512" to "1234567890123456789012345678901234567890123456789012345678901234")
        val vectors = listOf(
            listOf(59.0, "94287082", "46119246", "90693936"), listOf(1111111109.0, "07081804", "68084774", "25091201"),
            listOf(1111111111.0, "14050471", "67062674", "99943326"), listOf(1234567890.0, "89005924", "91819424", "93441116"),
            listOf(2000000000.0, "69279037", "90698825", "38618901"), listOf(20000000000.0, "65353130", "77737706", "47863826"),
        )
        for (v in vectors) {
            for ((i, algorithm) in listOf("SHA1", "SHA256", "SHA512").withIndex()) {
                val uri = "otpauth://totp/Test?secret=${b32(keys.getValue(algorithm).toByteArray())}&algorithm=$algorithm&digits=8"
                assertEquals("$algorithm ${v[0]}", v[i + 1], Totp.codeAt(Totp.parse(uri), v[0] as Double))
            }
        }
    }

    @Test fun matchesWindows() {
        val data = Fixtures.json("totp_cases.json")
        for (case in data.arr("cases")!!.map { it as JsonObject }) {
            val text = case.str("text")!!
            val p = Totp.parse(text)
            assertEquals(text, case.str("issuer"), p.issuer)
            assertEquals(text, case.str("account"), p.account)
            assertEquals(text, case.long("digits")!!.toInt(), p.digits)
            assertEquals(text, case.long("period")!!.toInt(), p.period)
            for (c in case.arr("codes")!!.map { it.jsonArray }) {
                val t = c[0].d()
                assertEquals("$text @ $t", c[1].jsonPrimitive.content, Totp.codeAt(p, t))
                assertEquals("$text @ $t", c[2].jsonPrimitive.content.toInt(), Totp.current(text, t).secondsLeft)
            }
        }
        for ((text, message) in data.obj("errors")!!) {
            val got = runCatching { Totp.parse(text) }.exceptionOrNull()?.message
            assertEquals(text, if (message is JsonNull) null else message.jsonPrimitive.content, got)
        }
        for ((text, message) in data.obj("strict")!!) {
            val got = runCatching { Totp.checkNew(text) }.exceptionOrNull()?.message
            assertEquals(text, if (message is JsonNull) null else message.jsonPrimitive.content, got)
        }
    }

    @Test fun formatAndErrors() {
        assertEquals("123 456", Totp.format("123456"))
        assertEquals("1234 5678", Totp.format("12345678"))
        assertEquals("7BQ2K", Totp.format("7BQ2K"))
        assertThrows(TotpException::class.java) { Totp.parse("otpauth://hotp/x?secret=JBSWY3DP") }
        // "Hello!" + DE AD BE EF - the well-known example key.
        assertArrayEquals(Base64.getDecoder().decode("SGVsbG8h3q2+7w=="), Totp.decodeBase32("jbsw y3dp-ehpk 3pxp"))
    }
}
