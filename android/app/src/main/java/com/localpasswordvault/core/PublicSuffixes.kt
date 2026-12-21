package com.localpasswordvault.core

import java.net.IDN
import java.text.Normalizer
import java.util.Locale

/**
 * Registrable domains ("sites") from the Public Suffix List (publicsuffix.org), exactly like the Windows
 * app (pwvault/sitematch.py) and the browser extension: login.example.co.uk and www.example.co.uk are one
 * site (example.co.uk), but alice.github.io and bob.github.io are two.
 *
 * The rules come from the Java resource public_suffixes.txt (written by packaging/update_public_suffixes.py).
 */
object PublicSuffixes {
    private class Rules(val normal: Set<String>, val wildcard: Set<String>, val exception: Set<String>)

    private val IPV4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    private val rules: Rules by lazy {
        val text = PublicSuffixes::class.java.getResourceAsStream("/public_suffixes.txt")
            ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
            ?: error("public_suffixes.txt is missing from the app")
        val normal = HashSet<String>(16384)
        val wildcard = HashSet<String>()
        val exception = HashSet<String>()
        for (line in text.lineSequence()) {
            val rule = line.trim()
            when {
                rule.isEmpty() || rule.startsWith("//") -> Unit
                rule.startsWith("!") -> exception.add(rule.substring(1))
                rule.startsWith("*.") -> wildcard.add(rule.substring(2))
                else -> normal.add(rule)
            }
        }
        Rules(normal, wildcard, exception)
    }

    // International names are written in ASCII the way browsers do it (UTS #46, non-transitional): the older
    // IDNA2003 mapping (java.net.IDN), except that these four characters are kept, so "straße.de" is
    // xn--strae-oqa.de (IDNA2003 would make it strasse.de, which no browser visits). Same as sitematch.py.
    private const val KEPT = "\u00df\u03c2\u200c\u200d" // sharp s, final sigma, zero-width non-joiner and joiner
    private val DOTS = Regex("[\u3002\uff0e\uff61]") // ideographic and full-width full stops separate labels too

    /** Lower case without context rules: a capital sigma is always "σ" (browsers never make it "ς"). */
    fun lower(text: String): String = text.replace('\u03a3', '\u03c3').lowercase(Locale.ROOT)

    private fun isAscii(text: String) = text.all { it.code < 128 }

    /** IDNA2003's mapping (nameprep) of a piece of a label; unchanged if IDNA2003 refuses it. */
    private fun mapPart(part: String): String {
        if (isAscii(part) || (part.length == 1 && part[0] in KEPT)) return part
        return try {
            IDN.toUnicode(IDN.toASCII(part, IDN.ALLOW_UNASSIGNED), IDN.ALLOW_UNASSIGNED)
        } catch (e: IllegalArgumentException) {
            // Java refuses a piece that maps to nothing ("Empty label", e.g. a lone soft hyphen); Python and
            // browsers just drop it.
            if (mapsToNothing(part)) "" else part
        }
    }

    private fun mapsToNothing(part: String): Boolean = try {
        IDN.toASCII("a$part", IDN.ALLOW_UNASSIGNED) == "a"
    } catch (e: IllegalArgumentException) {
        false
    }

    /** ASCII form of one lower-case label ("bücher" -> "xn--bcher-kva"). */
    private fun asciiLabel(label: String): String {
        if (isAscii(label)) return label
        val normal = Normalizer.normalize(label, Normalizer.Form.NFC)
        val mapped = StringBuilder()
        var start = 0
        for (i in normal.indices) {
            if (normal[i] in KEPT) {
                mapped.append(mapPart(normal.substring(start, i))).append(normal[i])
                start = i + 1
            }
        }
        mapped.append(mapPart(normal.substring(start)))
        val text = mapped.toString()
        return if (isAscii(text)) text else "xn--" + punycode(text)
    }

    /** A host name as browsers write it: lower case, international labels in punycode. */
    fun asciiHost(host: String): String {
        val h = lower(host).replace(DOTS, ".")
        return if (isAscii(h)) h else h.split('.').joinToString(".") { asciiLabel(it) }
    }

    /** RFC 3492 Punycode, the part after "xn--" (like Python's "punycode" codec). */
    internal fun punycode(text: String): String {
        val points = text.codePoints().toArray()
        val out = StringBuilder()
        for (c in points) if (c < 0x80) out.append(c.toChar())
        val basic = out.length
        if (basic > 0) out.append('-')
        var n = 0x80
        var delta = 0L
        var bias = 72
        var handled = basic
        while (handled < points.size) {
            var next = Int.MAX_VALUE
            for (c in points) if (c in n until next) next = c
            delta += (next - n).toLong() * (handled + 1)
            n = next
            for (c in points) {
                if (c < n) delta++
                if (c == n) {
                    var q = delta
                    var k = 36
                    while (true) {
                        val t = (k - bias).coerceIn(1, 26)
                        if (q < t) break
                        out.append(punycodeDigit((t + (q - t) % (36 - t)).toInt()))
                        q = (q - t) / (36 - t)
                        k += 36
                    }
                    out.append(punycodeDigit(q.toInt()))
                    bias = punycodeBias(delta, handled + 1, handled == basic)
                    delta = 0
                    handled++
                }
            }
            delta++
            n++
        }
        return out.toString()
    }

    private fun punycodeDigit(d: Int): Char = if (d < 26) 'a' + d else '0' + (d - 26)

    private fun punycodeBias(delta: Long, points: Int, first: Boolean): Int {
        var d = if (first) delta / 700 else delta / 2
        d += d / points
        var k = 0
        while (d > 455) {
            d /= 35
            k += 36
        }
        return k + (36 * d / (d + 38)).toInt()
    }

    /** "co.uk" for "www.example.co.uk". [host] must be lower-case ASCII. */
    fun publicSuffix(host: String): String {
        val r = rules
        val labels = host.split('.')
        for (i in labels.indices) {
            val candidate = labels.subList(i, labels.size).joinToString(".")
            if (candidate in r.exception) return labels.subList(i + 1, labels.size).joinToString(".")
            if (candidate in r.normal ||
                (i + 1 < labels.size && labels.subList(i + 1, labels.size).joinToString(".") in r.wildcard)) {
                return candidate
            }
        }
        return labels.last() // the default rule: any top-level domain
    }

    /** The registrable domain of a host; IP addresses, single names and public suffixes stand for themselves. */
    fun registrableDomain(host: String): String {
        var h = lower(host.trim()).replace(DOTS, ".").trimEnd('.')
        if (h.isEmpty() || ':' in h || h.startsWith("[") || IPV4.matches(h) || '.' !in h) return h
        h = asciiHost(h)
        val labels = h.split('.')
        if (labels.any { it.isEmpty() }) return h
        val suffix = publicSuffix(h)
        if (suffix == h) return h
        return labels.takeLast(suffix.count { it == '.' } + 2).joinToString(".")
    }
}
