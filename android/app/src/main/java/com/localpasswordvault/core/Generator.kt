package com.localpasswordvault.core

import java.security.SecureRandom
import kotlin.math.ln

/** Cryptographically secure random password generator (15-64 characters), same rules as Windows. */
object Generator {
    const val MIN_LENGTH = 15
    const val MAX_LENGTH = 64
    const val DEFAULT_LENGTH = 24
    const val LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
    const val UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    const val DIGITS = "0123456789"
    /** Quotes, backslash and backtick are left out by default (many sites mishandle them). */
    const val DEFAULT_SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~"
    val AMBIGUOUS = "Il1|O0o".toSet()

    private val random = SecureRandom()

    data class Options(
        val length: Int = DEFAULT_LENGTH,
        val lowercase: Boolean = true,
        val uppercase: Boolean = true,
        val digits: Boolean = true,
        val symbols: Boolean = true,
        val symbolSet: String = DEFAULT_SYMBOLS,
        val excludeAmbiguous: Boolean = false,
    )

    fun pools(opts: Options): List<String> {
        val pools = mutableListOf<String>()
        if (opts.lowercase) pools += LOWERCASE
        if (opts.uppercase) pools += UPPERCASE
        if (opts.digits) pools += DIGITS
        if (opts.symbols) {
            val symbols = opts.symbolSet.filter { !it.isWhitespace() && !it.isISOControl() }.toSet().joinToString("")
            if (symbols.isNotEmpty()) pools += symbols
        }
        return pools.map { pool -> if (opts.excludeAmbiguous) pool.filter { it !in AMBIGUOUS } else pool }
            .filter { it.isNotEmpty() }
    }

    fun alphabet(opts: Options): String = pools(opts).joinToString("").toSet().joinToString("")

    /** At least one character from every selected class, then shuffled (OS CSPRNG throughout). */
    fun generate(opts: Options = Options()): String {
        require(opts.length in MIN_LENGTH..MAX_LENGTH) {
            "Length must be between $MIN_LENGTH and $MAX_LENGTH characters"
        }
        val pools = pools(opts)
        require(pools.isNotEmpty()) { "Select at least one character type" }
        val chars = alphabet(opts)
        val out = pools.map { it[random.nextInt(it.length)] }.toMutableList()
        while (out.size < opts.length) out += chars[random.nextInt(chars.length)]
        for (i in out.size - 1 downTo 1) { // Fisher-Yates
            val j = random.nextInt(i + 1)
            val t = out[i]; out[i] = out[j]; out[j] = t
        }
        return out.joinToString("")
    }

    /** length x log2(alphabet size). */
    fun entropyBits(opts: Options): Double {
        val size = alphabet(opts).length
        return if (size > 1) opts.length * ln(size.toDouble()) / ln(2.0) else 0.0
    }
}
