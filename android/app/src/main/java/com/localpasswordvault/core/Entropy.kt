package com.localpasswordvault.core

import java.math.BigInteger
import java.util.Locale
import java.util.regex.Pattern
import kotlin.math.floor
import kotlin.math.ln
import kotlin.math.min

/**
 * Password entropy and strength analysis - a line-by-line port of the Windows app's entropy.py,
 * so both apps give identical numbers (verified by tests against fixtures from the Python code).
 *
 * Charset entropy = length x log2(pool). Effective entropy = cheapest split of the password into
 * guessable pieces (common passwords, dictionary words incl. leetspeak/reversed/capitalised, the
 * site name or username, sequences, keyboard walks, repeats, years) plus random leftovers.
 */
object Entropy {
    val RATINGS = listOf("Very Weak", "Weak", "Fair", "Strong", "Very Strong")
    private val THRESHOLDS = doubleArrayOf(28.0, 36.0, 60.0, 80.0)
    private val CLASS_POOLS = linkedMapOf("lowercase" to 26, "uppercase" to 26, "digits" to 10, "symbols" to 33, "unicode" to 100)
    const val OFFLINE_GUESSES_PER_SECOND = 1e10
    const val ONLINE_GUESSES_PER_SECOND = 10.0
    const val MIN_WORD_LENGTH = 3
    private const val MAX_PATTERN_SCAN = 128
    private const val TOKEN_BITS = 1.0

    private val LEET_TABLES = listOf(
        mapOf('@' to 'a', '4' to 'a', '8' to 'b', '(' to 'c', '{' to 'c', '3' to 'e', '6' to 'g', '9' to 'g',
              '1' to 'i', '!' to 'i', '|' to 'i', '0' to 'o', '$' to 's', '5' to 's', '7' to 't', '+' to 't'),
        mapOf('@' to 'a', '4' to 'a', '3' to 'e', '1' to 'l', '|' to 'l', '!' to 'l', '0' to 'o', '$' to 's',
              '5' to 's', '7' to 't'),
    )
    private val KEY_POSITIONS = HashMap<Char, Triple<Int, Int, Boolean>>().apply {
        val plain = listOf("`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./")
        val shifted = listOf("~!@#$%^&*()_+", "QWERTYUIOP{}|", "ASDFGHJKL:\"", "ZXCVBNM<>?")
        for (row in plain.indices) for (col in plain[row].indices) {
            put(plain[row][col], Triple(row, col, false))
            put(shifted[row][col], Triple(row, col, true))
        }
    }
    private const val KEYBOARD_KEYS = 47
    private val GREEDY_REPEAT = Pattern.compile("(.+)\\1+", Pattern.DOTALL)
    private val LAZY_REPEAT = Pattern.compile("(.+?)\\1+", Pattern.DOTALL)
    private val YEAR = Regex("(?:19|20)[0-9][0-9]")
    private val STOPWORDS = setOf("www", "com", "net", "org", "http", "https", "the", "and", "app", "login",
                                  "account", "mail", "web", "site")

    // ------------------------------------------------------------------------ data
    data class PatternMatch(val start: Int, val end: Int, val kind: String, val token: String, val bits: Double,
                            val detail: String = "") {
        fun describe(): String {
            val shown = if (token.length <= 24) token else token.take(21) + "..."
            val label = when (kind) {
                "common password" -> "Common password"
                "dictionary word" -> "Dictionary word"
                "personal info" -> "Contains the site name or username"
                "sequence" -> "Sequence"
                "keyboard" -> "Keyboard pattern"
                "repeat" -> "Repetition"
                "year" -> "Year"
                else -> kind
            }
            val extra = if (detail.isNotEmpty()) " ($detail)" else ""
            return "$label: \"$shown\"$extra"
        }
    }

    data class StrengthReport(
        val length: Int,
        val charClasses: List<String>,
        val poolSize: Int,
        val naiveBits: Double,
        val effectiveBits: Double,
        val score: Int,
        val rating: String,
        val crackTimeOffline: String,
        val crackTimeOnline: String,
        val patterns: List<PatternMatch>,
        val warnings: List<String>,
        val suggestions: List<String>,
    ) {
        val isWeak: Boolean get() = score <= 1
        /** No guessable patterns: a smart attacker can do no better than brute force. */
        val noPatterns: Boolean get() = effectiveBits >= naiveBits - 0.05
    }

    // ----------------------------------------------------------------- basic metrics
    /** Exact log2 for powers of two (like Python's math.log2), so tie-breaks match the Windows app. */
    fun log2(x: Double): Double {
        if (x > 0 && x == floor(x) && x < 9.0e15) {
            val n = x.toLong()
            if (n and (n - 1) == 0L) return java.lang.Long.numberOfTrailingZeros(n).toDouble()
        }
        return ln(x) / ln(2.0)
    }

    private fun isAsciiLower(c: Char) = c in 'a'..'z'
    private fun isAsciiUpper(c: Char) = c in 'A'..'Z'
    private fun isAsciiDigit(c: Char) = c in '0'..'9'

    fun characterClasses(password: String): List<String> {
        val classes = mutableListOf<String>()
        if (password.any(::isAsciiLower)) classes += "lowercase"
        if (password.any(::isAsciiUpper)) classes += "uppercase"
        if (password.any(::isAsciiDigit)) classes += "digits"
        if (password.any { it.code < 128 && !it.isLetterOrDigit() }) classes += "symbols"
        if (password.any { it.code >= 128 }) classes += "unicode"
        return classes
    }

    fun poolSize(password: String): Int = characterClasses(password).sumOf { CLASS_POOLS.getValue(it) }

    fun naiveEntropy(password: String): Double {
        val pool = poolSize(password)
        return if (password.isNotEmpty() && pool > 1) password.length * log2(pool.toDouble()) else 0.0
    }

    fun ratingForBits(bits: Double): Pair<Int, String> {
        val score = THRESHOLDS.count { bits >= it }
        return score to RATINGS[score]
    }

    /** Python round(): half to even. */
    private fun pyRound(x: Double): Long = Math.rint(x).toLong()

    fun humanDuration(seconds: Double): String {
        if (seconds < 1) return "less than a second"
        val minute = 60.0; val hour = 3600.0; val day = 86400.0; val month = 2_629_746.0; val year = 31_556_952.0
        val (value, unit) = when {
            seconds < minute -> seconds to "second"
            seconds < hour -> seconds / minute to "minute"
            seconds < day -> seconds / hour to "hour"
            seconds < month -> seconds / day to "day"
            seconds < year -> seconds / month to "month"
            else -> {
                val years = seconds / year
                when {
                    years < 100 -> years to "year"
                    years < 1e3 -> return "centuries"
                    years < 1e6 -> return "thousands of years"
                    years < 1e9 -> return "millions of years"
                    years < 1e12 -> return "billions of years"
                    else -> return "longer than the age of the universe"
                }
            }
        }
        val rounded = pyRound(value)
        return "$rounded $unit${if (rounded == 1L) "" else "s"}"
    }

    /** Average time to guess (half the search space) at the given rate. */
    fun crackTime(bits: Double, guessesPerSecond: Double): String {
        val guesses = if (bits > 1) Math.pow(2.0, min(bits, 1000.0) - 1) else 1.0
        return humanDuration(guesses / guessesPerSecond)
    }

    // --------------------------------------------------------------- pattern finders
    private fun comb(n: Int, k: Int): BigInteger {
        var r = BigInteger.ONE
        for (i in 0 until k) r = r.multiply(BigInteger.valueOf((n - i).toLong())).divide(BigInteger.valueOf((i + 1).toLong()))
        return r
    }

    private fun uppercaseBits(token: String): Double {
        val letters = token.filter { it.isLetter() }
        val upper = letters.count { it.isUpperCase() }
        if (upper == 0) return 0.0
        val lower = letters.length - upper
        if (lower == 0 || (upper == 1 && (letters.first().isUpperCase() || letters.last().isUpperCase()))) return 1.0
        var variations = BigInteger.ZERO
        for (k in 1..min(upper, lower)) variations = variations.add(comb(letters.length, k))
        return log2(variations.toDouble())
    }

    private fun lookup(word: String, personal: Map<String, Int>): Pair<Int, String>? {
        personal[word]?.let { return it to "personal info" }
        val rank = Wordlists.RANKED_WORDS[word] ?: return null
        return rank to if (rank <= Wordlists.N_COMMON_PASSWORDS) "common password" else "dictionary word"
    }

    private fun translate(s: String, table: Map<Char, Char>): String = buildString(s.length) {
        for (c in s) append(table[c] ?: c)
    }

    private fun dictionaryMatches(password: String, personal: Map<String, Int>): List<PatternMatch> {
        var lower = password.lowercase(Locale.ROOT)
        if (lower.length != password.length) lower = password
        val variants = mutableListOf(lower)
        for (table in LEET_TABLES) {
            val translated = translate(lower, table)
            if (translated != lower && translated !in variants) variants += translated
        }
        val maxLen = maxOf(Wordlists.MAX_WORD_LENGTH, personal.keys.maxOfOrNull { it.length } ?: 0)
        val best = LinkedHashMap<Long, PatternMatch>()
        val n = password.length
        for ((isLeet, variant) in variants.withIndex()) {
            for (i in 0 until n) {
                for (j in (i + MIN_WORD_LENGTH)..min(n, i + maxLen)) {
                    val word = variant.substring(i, j)
                    var hit = lookup(word, personal)
                    var reversed = false
                    if (hit == null && j - i >= 4) {
                        hit = lookup(word.reversed(), personal)
                        reversed = hit != null
                    }
                    if (hit == null) continue
                    val subs = if (isLeet > 0) (i until j).count { lower[it] != word[it - i] } else 0
                    if (isLeet > 0 && subs == 0) continue
                    val (rank, kind) = hit
                    val token = password.substring(i, j)
                    val bits = log2(rank + 1.0) + uppercaseBits(token) + subs + (if (reversed) 1.0 else 0.0)
                    val details = listOfNotNull(if (subs > 0) "leetspeak" else null, if (reversed) "reversed" else null)
                    val match = PatternMatch(i, j, kind, token, bits, details.joinToString(", "))
                    val key = i.toLong() * 1_000_000 + j
                    val existing = best[key]
                    if (existing == null || bits < existing.bits) best[key] = match
                }
            }
        }
        return best.values.toList()
    }

    private fun charKind(c: Char): Char? = when {
        isAsciiLower(c) -> 'l'
        isAsciiUpper(c) -> 'u'
        isAsciiDigit(c) -> 'd'
        else -> null
    }

    private fun sequenceMatches(password: String): List<PatternMatch> {
        val out = mutableListOf<PatternMatch>()
        val n = password.length
        var i = 0
        while (i < n - 1) {
            val kind = charKind(password[i])
            val delta = password[i + 1].code - password[i].code
            if (kind != null && charKind(password[i + 1]) == kind && Math.abs(delta) in 1..2) {
                var j = i + 1
                while (j + 1 < n && charKind(password[j + 1]) == kind && password[j + 1].code - password[j].code == delta) j++
                val length = j - i + 1
                if (length >= 3) {
                    val token = password.substring(i, j + 1)
                    val base = if (token[0] in "aAzZ019") 2.0 else log2(if (kind == 'd') 10.0 else 26.0)
                    val bits = base + log2(length.toDouble()) + (if (delta < 0) 1.0 else 0.0) + (if (Math.abs(delta) == 2) 1.0 else 0.0)
                    out += PatternMatch(i, j + 1, "sequence", token, bits)
                }
                i = j
            } else i++
        }
        return out
    }

    private fun keyboardMatches(password: String): List<PatternMatch> {
        val out = mutableListOf<PatternMatch>()
        val n = password.length
        var i = 0
        while (i < n - 1) {
            val a = KEY_POSITIONS[password[i]]
            val b = KEY_POSITIONS[password[i + 1]]
            if (a != null && b != null && a.first == b.first && Math.abs(b.second - a.second) == 1) {
                val direction = b.second - a.second
                var j = i + 1
                while (j + 1 < n) {
                    val p = KEY_POSITIONS[password[j]]
                    val q = KEY_POSITIONS[password[j + 1]]
                    if (p != null && q != null && p.first == q.first && q.second - p.second == direction) j++ else break
                }
                val length = j - i + 1
                if (length >= 4) {
                    val token = password.substring(i, j + 1)
                    val shiftedCount = token.count { KEY_POSITIONS.getValue(it).third }
                    val shiftBits = when (shiftedCount) {
                        0 -> 0.0
                        length -> 1.0
                        else -> 1.0 + min(shiftedCount, length - shiftedCount)
                    }
                    val bits = log2(KEYBOARD_KEYS.toDouble()) + log2(length.toDouble()) + (if (direction < 0) 1.0 else 0.0) + shiftBits
                    out += PatternMatch(i, j + 1, "keyboard", token, bits)
                }
                i = j
            } else i++
        }
        return out
    }

    private fun yearMatches(password: String): List<PatternMatch> {
        val out = mutableListOf<PatternMatch>()
        for (i in 0 until password.length - 3) {
            val token = password.substring(i, i + 4)
            if (YEAR.matches(token)) out += PatternMatch(i, i + 4, "year", token, log2(120.0))
        }
        return out
    }

    private fun repeatMatches(password: String, personal: Map<String, Int>, depth: Int): List<PatternMatch> {
        val out = mutableListOf<PatternMatch>()
        val seen = HashSet<Triple<Int, Int, String>>()
        for (i in password.indices) {
            for (pattern in listOf(GREEDY_REPEAT, LAZY_REPEAT)) {
                val m = pattern.matcher(password)
                m.region(i, password.length)
                if (!m.lookingAt()) continue
                val whole = m.group(0)
                val unit = m.group(1)
                val key = Triple(i, whole.length, unit)
                if (whole.length < 3 || key in seen) continue
                seen += key
                val count = whole.length / unit.length
                val unitBits = estimate(unit, personal, depth + 1).first
                out += PatternMatch(i, i + whole.length, "repeat", whole, unitBits + log2(count.toDouble()),
                                    "\"$unit\" x$count")
            }
        }
        return out
    }

    /** Cheapest decomposition of the password into patterns + random characters (in bits). */
    private fun estimate(password: String, personal: Map<String, Int>, depth: Int = 0): Pair<Double, List<PatternMatch>> {
        val n = password.length
        if (n == 0) return 0.0 to emptyList()
        val perChar = log2(maxOf(poolSize(password), 2).toDouble())
        val scan = password.take(MAX_PATTERN_SCAN)
        val matches = dictionaryMatches(scan, personal) + sequenceMatches(scan) + keyboardMatches(scan) + yearMatches(scan) +
            (if (depth < 1) repeatMatches(scan, personal, depth) else emptyList())
        val byEnd = LinkedHashMap<Int, MutableList<PatternMatch>>()
        for (m in matches) byEnd.getOrPut(m.end) { mutableListOf() } += m
        val best = DoubleArray(n + 1) { if (it == 0) 0.0 else Double.POSITIVE_INFINITY }
        val back = arrayOfNulls<PatternMatch>(n + 1)
        for (k in 1..n) {
            best[k] = best[k - 1] + perChar
            for (m in byEnd[k].orEmpty()) {
                val cost = best[m.start] + m.bits + TOKEN_BITS
                if (cost < best[k]) {
                    best[k] = cost
                    back[k] = m
                }
            }
        }
        val used = mutableListOf<PatternMatch>()
        var k = n
        while (k > 0) {
            val m = back[k]
            if (m == null) k-- else {
                used += m
                k = m.start
            }
        }
        used.reverse()
        return min(best[n], naiveEntropy(password)) to used
    }

    /**
     * Characters outside the Basic Multilingual Plane (emoji...) count as ONE character, as in Python:
     * each is mapped to a private-use stand-in before analysis.
     */
    private fun toCodePointString(password: String, restore: MutableMap<Char, String>): String {
        if (password.none { it.isSurrogate() }) return password
        return buildString {
            password.codePoints().forEach { cp ->
                if (cp > 0xFFFF) {
                    val standIn = (0xE000 + (cp - 0x10000) % 6400).toChar()
                    restore.putIfAbsent(standIn, String(Character.toChars(cp)))
                    append(standIn)
                } else append(cp.toChar())
            }
        }
    }

    /** Put the original emoji back into pattern tokens/details shown to the user. */
    private fun restored(text: String, restore: Map<Char, String>): String =
        if (restore.isEmpty()) text else buildString { for (c in text) append(restore[c] ?: c.toString()) }

    // -------------------------------------------------------------------- public
    /** Words an attacker targeting this account would try (site name, username...). */
    fun userInputsFor(title: String = "", username: String = "", email: String = "", urls: List<String> = emptyList()): List<String> {
        val words = HashSet<String>()
        val localPart = if (email.isNotEmpty()) email.substringBefore("@") else ""
        for (text in listOf(title, username, localPart)) {
            if (text.isEmpty()) continue
            if (text.length >= MIN_WORD_LENGTH) words += text.lowercase(Locale.ROOT)
            for (part in text.split(Regex("[^0-9A-Za-z]+"))) {
                // "smith88" is checked as "smith88" and as "smith".
                val pieces = listOf(part) + Regex("[A-Za-z]+|[0-9]+").findAll(part).map { it.value }
                for (piece in pieces) if (piece.length >= MIN_WORD_LENGTH) words += piece.lowercase(Locale.ROOT)
            }
        }
        for (url in urls) {
            for (label in hostname(url).split(".")) {
                if (label.length >= MIN_WORD_LENGTH) words += label.lowercase(Locale.ROOT)
            }
        }
        return words.filter { it !in STOPWORDS }.sorted()
    }

    /** Host part of a URL (like Python's urlparse(...).hostname), "" if none. */
    fun hostname(url: String): String {
        val withScheme = if ("://" in url) url else "https://$url"
        var rest = withScheme.substringAfter("://")
        rest = rest.takeWhile { it != '/' && it != '?' && it != '#' }
        rest = rest.substringAfterLast("@")
        if (rest.startsWith("[")) return rest.substringAfter("[").substringBefore("]").lowercase(Locale.ROOT)
        return rest.substringBefore(":").lowercase(Locale.ROOT)
    }

    fun entryUserInputs(entry: Entry): List<String> = userInputsFor(entry.title, entry.username, entry.email, entry.urls)

    /** Which of [userInputs] appear in the password (ignoring case, leetspeak and reversal). */
    fun personalWordsIn(password: String, userInputs: Collection<String>): List<String> {
        val lower = password.lowercase(Locale.ROOT)
        val variants = mutableSetOf(lower).apply { LEET_TABLES.forEach { add(translate(lower, it)) } }
        variants.addAll(variants.map { it.reversed() })
        val found = userInputs.filter { w -> w.length >= MIN_WORD_LENGTH && variants.any { w.lowercase(Locale.ROOT) in it } }
        return found.map { it.lowercase(Locale.ROOT) }.toSet().sortedByDescending { it.length }
    }

    fun analyze(password: String, userInputs: Collection<String> = emptyList()): StrengthReport {
        val inputs = userInputs.filter { it.length >= MIN_WORD_LENGTH }.map { it.lowercase(Locale.ROOT) }.toSortedSet().toList()
        val personal = inputs.withIndex().associate { (i, w) -> w to i + 1 }
        val restore = HashMap<Char, String>()
        val pw = toCodePointString(password, restore)
        val classes = characterClasses(pw)
        val naive = naiveEntropy(pw)
        val (effective, rawPatterns) = estimate(pw, personal)
        val patterns = rawPatterns.map { it.copy(token = restored(it.token, restore), detail = restored(it.detail, restore)) }
        val (score, rating) = ratingForBits(effective)
        val warnings = mutableListOf<String>()
        val suggestions = mutableListOf<String>()
        val kinds = patterns.map { it.kind }.toSet()
        if (pw.isEmpty()) {
            warnings += "No password set."
        } else {
            if (pw.length < 12) warnings += "Short: only ${pw.length} characters."
            if (classes.size == 1) warnings += "Uses only ${classes[0]}."
            if ("common password" in kinds) warnings += "Contains a commonly used password."
            if ("personal info" in kinds) warnings += "Contains the site name, title or username."
            if ("dictionary word" in kinds) warnings += "Built from common words."
            if ("sequence" in kinds || "keyboard" in kinds) warnings += "Contains a predictable sequence or keyboard pattern."
            if ("repeat" in kinds) warnings += "Contains repeated characters or patterns."
            if ("year" in kinds) warnings += "Contains a year, which is easy to guess."
            if (patterns.any { "leetspeak" in it.detail }) {
                suggestions += "Swapping letters for look-alike symbols (@ for a, 0 for o) adds very little strength."
            }
        }
        if (score < 3) {
            if (pw.length < 15) suggestions += "Use at least 15 characters."
            if (classes.size < 3) suggestions += "Mix upper- and lowercase letters, digits and symbols."
            suggestions += "Replace it with a random 15-64 character password from the generator."
        }
        return StrengthReport(
            length = pw.length, charClasses = classes, poolSize = poolSize(pw), naiveBits = naive,
            effectiveBits = effective, score = score, rating = rating,
            crackTimeOffline = crackTime(effective, OFFLINE_GUESSES_PER_SECOND),
            crackTimeOnline = crackTime(effective, ONLINE_GUESSES_PER_SECOND),
            patterns = patterns, warnings = warnings, suggestions = suggestions,
        )
    }

    // -------------------------------------------------------------- vault audit
    data class EntryAudit(val entryId: String, val title: String, val username: String, val report: StrengthReport,
                          val reusedWith: Int, val issues: List<String>) {
        val needsAttention: Boolean get() = report.score <= 2 || reusedWith > 0
    }

    data class VaultAudit(val items: List<EntryAudit>, val totalEntries: Int, val withoutPassword: Int,
                          val ratingCounts: Map<String, Int>, val reusedPasswords: Int, val reusedEntries: Int,
                          val averageBits: Double, val healthScore: Int)

    fun audit(entries: List<Entry>): VaultAudit {
        val withPw = entries.filter { it.password.isNotEmpty() }
        val counts = withPw.groupingBy { it.password }.eachCount()
        val items = withPw.map { e ->
            val report = analyze(e.password, entryUserInputs(e))
            val reused = counts.getValue(e.password) - 1
            val kinds = report.patterns.map { it.kind }.toSet()
            val issues = buildList {
                if (reused > 0) add("Reused in $reused other item${if (reused > 1) "s" else ""}")
                if ("common password" in kinds) add("Common password")
                if ("personal info" in kinds) add("Contains site/username")
                if (report.length < 12) add("Short (${report.length} chars)")
                if (report.charClasses.size == 1) add("One character type")
                if (kinds.any { it in setOf("sequence", "keyboard", "repeat") }) add("Predictable pattern")
                if ("dictionary word" in kinds && "common password" !in kinds) add("Dictionary words")
            }
            EntryAudit(e.id, e.title, e.loginName, report, reused, issues)
        }
        val ratingCounts = RATINGS.associateWith { r -> items.count { it.report.rating == r } }
        val good = items.count { it.report.score >= 3 && it.reusedWith == 0 }
        return VaultAudit(
            items = items, totalEntries = entries.size, withoutPassword = entries.size - withPw.size,
            ratingCounts = ratingCounts, reusedPasswords = counts.values.count { it > 1 },
            reusedEntries = items.count { it.reusedWith > 0 },
            averageBits = if (items.isNotEmpty()) items.sumOf { it.report.effectiveBits } / items.size else 0.0,
            healthScore = if (items.isNotEmpty()) pyRound(100.0 * good / items.size).toInt() else 100,
        )
    }
}
