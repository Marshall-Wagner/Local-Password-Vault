package com.localpasswordvault.core

import java.net.URLDecoder
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.floor

class TotpException(message: String) : IllegalArgumentException(message)

/**
 * Two-factor (2FA) one-time codes - TOTP, RFC 6238 - made on the phone from the stored secret.
 * Same rules and messages as the Windows app (pwvault/totp.py); accepts otpauth://totp/... links,
 * steam://SECRET and the plain base32 setup key.
 */
object Totp {
    private val ALGORITHMS = mapOf("SHA1" to "HmacSHA1", "SHA256" to "HmacSHA256", "SHA512" to "HmacSHA512")
    const val STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"
    const val DEFAULT_PERIOD = 30
    const val DEFAULT_DIGITS = 6
    const val MIN_SECRET_BYTES = 10 // 80 bits = 16 base32 characters
    private const val BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    class Params(
        val secret: ByteArray,
        val algorithm: String = "SHA1",
        val digits: Int = DEFAULT_DIGITS,
        val period: Int = DEFAULT_PERIOD,
        val issuer: String = "",
        val account: String = "",
        val steam: Boolean = false,
    )

    data class Code(val code: String, val secondsLeft: Int, val period: Int)

    /** Base32 as websites show it: any case, spaces/dashes allowed, padding optional. */
    fun decodeBase32(text: String): ByteArray {
        val clean = text.filter { it !in " -\t\r\n" }.uppercase(Locale.ROOT).trimEnd('=')
        if (clean.isEmpty()) throw TotpException("The 2FA key is empty.")
        if (clean.any { it !in BASE32 }) {
            throw TotpException("A 2FA key only contains the letters A-Z and the digits 2-7. Check what you pasted.")
        }
        if (clean.length % 8 in setOf(1, 3, 6)) throw TotpException("That 2FA key isn't valid (it may be cut off).")
        val out = java.io.ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (c in clean) {
            buffer = (buffer shl 5) or BASE32.indexOf(c)
            bits += 5
            if (bits >= 8) {
                out.write((buffer shr (bits - 8)) and 0xFF)
                bits -= 8
            }
            buffer = buffer and ((1 shl bits) - 1)
        }
        val data = out.toByteArray()
        if (data.isEmpty()) throw TotpException("That 2FA key is too short.")
        return data
    }

    private fun unquote(s: String, plusIsSpace: Boolean): String = try {
        URLDecoder.decode(if (plusIsSpace) s else s.replace("+", "%2B"), "UTF-8")
    } catch (e: IllegalArgumentException) {
        s
    }

    /** A stored 2FA value: otpauth://totp/... link, steam://SECRET, or the plain key. */
    fun parse(text: String?): Params {
        val value = (text ?: "").trim()
        if (value.isEmpty()) throw TotpException("No 2FA key is stored.")
        val lower = value.lowercase(Locale.ROOT)
        if (lower.startsWith("steam://")) return Params(decodeBase32(value.substring(8)), digits = 5, steam = true, issuer = "Steam")
        if (!lower.startsWith("otpauth://")) return Params(decodeBase32(value))

        // Split like Python's urlsplit: //netloc/path?query#fragment
        var rest = value.substring("otpauth://".length).substringBefore('#')
        val netlocEnd = rest.indexOfFirst { it == '/' || it == '?' }.let { if (it < 0) rest.length else it }
        val kind = rest.substring(0, netlocEnd).lowercase(Locale.ROOT)
        rest = rest.substring(netlocEnd)
        val path = rest.substringBefore('?')
        val queryText = if ('?' in rest) rest.substringAfter('?') else ""
        if (kind == "hotp") throw TotpException("This is a counter-based (HOTP) key. Only time-based (TOTP) codes are supported.")
        if (kind != "totp") throw TotpException("This otpauth:// link isn't a time-based (TOTP) code.")
        val query = LinkedHashMap<String, String>()
        for (piece in queryText.split('&')) {
            if (piece.isEmpty()) continue
            val name = unquote(piece.substringBefore('='), true).lowercase(Locale.ROOT)
            query[name] = if ('=' in piece) unquote(piece.substringAfter('='), true) else ""
        }
        val label = unquote(path.trimStart('/'), false)
        val issuerFromLabel = if (':' in label) label.substringBefore(':') else ""
        val account = if (':' in label) label.substringAfter(':') else label
        val issuer = (query["issuer"] ?: issuerFromLabel).trim()
        val algorithm = (query["algorithm"] ?: "SHA1").uppercase(Locale.ROOT).replace("-", "")
        if (algorithm !in ALGORITHMS) throw TotpException("Unsupported 2FA algorithm: $algorithm.")
        val digits = (query["digits"] ?: "$DEFAULT_DIGITS").trim().toIntOrNull()
        val period = (query["period"] ?: "$DEFAULT_PERIOD").trim().toIntOrNull()
        if (digits == null || period == null) {
            throw TotpException("The otpauth:// link has an invalid number of digits or period.")
        }
        if ((query["encoder"] ?: "").lowercase(Locale.ROOT) == "steam") {
            return Params(decodeBase32(query["secret"] ?: ""), digits = 5, steam = true, issuer = issuer.ifEmpty { "Steam" },
                          account = account.trim())
        }
        if (digits !in 6..10) throw TotpException("The otpauth:// link asks for an unusual code length (6-10 digits are supported).")
        if (period !in 1..3600) throw TotpException("The otpauth:// link has an invalid period.")
        val secret = query["secret"] ?: throw TotpException("The otpauth:// link has no secret in it.")
        return Params(decodeBase32(secret), algorithm, digits, period, issuer, account.trim())
    }

    /** Stricter check for a key being typed in ("HELLOWORLD" is valid base32 but not a real key). */
    fun checkNew(text: String): Params {
        val params = parse(text)
        if (params.secret.size < MIN_SECRET_BYTES) {
            throw TotpException("That 2FA key is too short - setup keys are usually 16 or 32 characters " +
                                "(letters A-Z and digits 2-7).")
        }
        return params
    }

    fun isValid(text: String?): Boolean = runCatching { parse(text) }.isSuccess

    /** The code for the time step containing [unixSeconds]. */
    fun codeAt(params: Params, unixSeconds: Double): String {
        val counter = floor(unixSeconds / params.period).toLong()
        val mac = Mac.getInstance(ALGORITHMS.getValue(params.algorithm))
        mac.init(SecretKeySpec(params.secret, "RAW"))
        val digest = mac.doFinal(ByteArray(8) { i -> (counter ushr (56 - 8 * i)).toByte() })
        val offset = digest.last().toInt() and 0x0F
        var number = ((digest[offset].toLong() and 0x7F) shl 24) or ((digest[offset + 1].toLong() and 0xFF) shl 16) or
            ((digest[offset + 2].toLong() and 0xFF) shl 8) or (digest[offset + 3].toLong() and 0xFF)
        if (params.steam) {
            val sb = StringBuilder()
            repeat(5) {
                sb.append(STEAM_ALPHABET[(number % STEAM_ALPHABET.length).toInt()])
                number /= STEAM_ALPHABET.length
            }
            return sb.toString()
        }
        var mod = 1L
        repeat(params.digits) { mod *= 10 }
        return (number % mod).toString().padStart(params.digits, '0')
    }

    fun current(text: String?, nowSeconds: Double = System.currentTimeMillis() / 1000.0): Code {
        val params = parse(text)
        val remaining = params.period - (floor(nowSeconds).toLong() % params.period).toInt()
        return Code(codeAt(params, nowSeconds), remaining, params.period)
    }

    /** "123456" -> "123 456"; other lengths unchanged. */
    fun format(code: String): String =
        if (code.all { it.isDigit() } && (code.length == 6 || code.length == 8)) {
            code.substring(0, code.length / 2) + " " + code.substring(code.length / 2)
        } else code
}
