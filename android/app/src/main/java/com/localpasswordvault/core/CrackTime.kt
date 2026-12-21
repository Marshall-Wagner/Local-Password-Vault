package com.localpasswordvault.core

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.math.BigDecimal
import java.math.MathContext
import java.math.RoundingMode
import java.util.Locale
import kotlin.math.floor
import kotlin.math.log10
import kotlin.math.pow

/**
 * Average time to brute-force a password on typical hardware - port of the Windows app's
 * cracktime.py (same benchmark data, same Argon2id memory-bandwidth model, same wording).
 */
object CrackTime {
    const val SECONDS_PER_YEAR = 31_556_952.0
    private const val AGE_OF_UNIVERSE_YEARS = 1.38e10
    const val ONLINE_GUESSES_PER_SECOND = 10.0
    private val LOG2 = log10(2.0)

    data class HashScheme(val key: String, val label: String, val detail: String, val rtx4090Rate: Double, val short: String)

    // Argon2id (this vault's protection) is memory-hard: ~3 x memory x passes bytes move through the
    // GPU's memory per guess, so memory bandwidth sets the pace (best case for the attacker).
    val ARGON2_MIB = VaultCrypto.DEFAULT_KDF.getValue("memory_cost") / 1024
    val ARGON2_PASSES = VaultCrypto.DEFAULT_KDF.getValue("iterations")
    val ARGON2_BYTES_PER_GUESS: Long = VaultCrypto.DEFAULT_KDF.getValue("memory_cost").toLong() * 1024 * ARGON2_PASSES * 3

    /** Memory bandwidth in GB/s (manufacturer specs). */
    private val GPU_MEMORY_BANDWIDTH = mapOf(
        "gtx1080ti" to 484, "v100" to 900, "rtx2080ti" to 616, "radeon7" to 1024, "rtx3090" to 936,
        "rtx4090" to 1008, "rtx4060" to 272, "rtx5060ti" to 448, "rtx5090" to 1792,
    )

    /** Recognise your own card from its benchmark (longest name match wins). */
    private val KNOWN_BANDWIDTH = linkedMapOf(
        "gtx 1070" to 256, "gtx 1080" to 320, "gtx 1080 ti" to 484, "rtx 2060" to 336, "rtx 2070" to 448,
        "rtx 2080" to 448, "rtx 2080 ti" to 616, "rtx 3060" to 360, "rtx 3060 ti" to 448, "rtx 3070" to 448,
        "rtx 3070 ti" to 608, "rtx 3080" to 760, "rtx 3080 ti" to 912, "rtx 3090" to 936, "rtx 4060" to 272,
        "rtx 4060 ti" to 288, "rtx 4070" to 504, "rtx 4070 ti" to 504, "rtx 4080" to 717, "rtx 4080 super" to 736,
        "rtx 4090" to 1008, "rtx 5060 ti" to 448, "rtx 5070" to 672, "rtx 5070 ti" to 896, "rtx 5080" to 960,
        "rtx 5090" to 1792, "tesla v100" to 900, "v100" to 900, "radeon vii" to 1024, "rx 6900 xt" to 512,
        "rx 7900 xtx" to 960,
    )

    fun bandwidthForDevice(name: String?): Pair<String, Int>? {
        val lower = (name ?: "").lowercase(Locale.ROOT)
        var best: Pair<String, Int>? = null
        for ((model, gbs) in KNOWN_BANDWIDTH) {
            val re = Regex("(?<!\\w)" + Regex.escape(model) + "(?!\\w)")
            if (re.containsMatchIn(lower) && (best == null || model.length > best.first.length)) best = model to gbs
        }
        return best
    }

    val SCHEMES = listOf(
        HashScheme("md5", "Fast hash (MD5)", "worst case - old or badly built websites", 164.1e9, "MD5"),
        HashScheme("sha256", "SHA-256", "a fast hash, slightly slower to guess than MD5", 21.8e9, "SHA-256"),
        HashScheme("pbkdf2", "PBKDF2-SHA256 (600,000 rounds)", "slow hash recommended by OWASP",
                   8_865_700.0 * 999 / 600_000, "PBKDF2"),
        HashScheme("bcrypt", "bcrypt (cost 10)", "slow hash, common on modern websites", 184_000.0 / 32, "bcrypt"),
        HashScheme("argon2id", "Argon2id (this vault)",
                   "protects your vault's master password: $ARGON2_MIB MiB, $ARGON2_PASSES passes",
                   1008e9 / ARGON2_BYTES_PER_GUESS, "Argon2id (vault)"),
    )
    private val SCHEME_MAP = SCHEMES.associateBy { it.key }
    private val PROXIES = mapOf(
        "pbkdf2" to listOf("sha256", "md5", "bcrypt"),
        "sha256" to listOf("md5", "pbkdf2", "bcrypt"),
        "md5" to listOf("sha256", "pbkdf2", "bcrypt"),
        "bcrypt" to listOf("md5", "sha256", "pbkdf2"),
        "argon2id" to listOf("bcrypt", "pbkdf2", "md5"),
    )

    private fun factorFromRates(rates: Map<String, Double>): Double {
        val ratios = rates.filter { (s, r) -> s in SCHEME_MAP && r > 0 }.map { (s, r) -> r / SCHEME_MAP.getValue(s).rtx4090Rate }
        return if (ratios.isNotEmpty()) ratios.sum() / ratios.size else 1.0
    }

    data class Hardware(
        val key: String,
        val label: String,
        val detail: String,
        val rates: Map<String, Double>,
        val group: String = "card", // "setup", "card" or "custom"
        val year: Int? = null,
        val source: String = "",
        val bandwidth: Double = 0.0, // total memory bandwidth, bytes/second
    ) {
        val custom: Boolean get() = group == "custom"
        val factor: Double get() = factorFromRates(rates)
        fun measured(scheme: String): Boolean = (rates[scheme] ?: 0.0) > 0
        fun rateSource(scheme: String): String = when {
            measured(scheme) -> if (custom) "your benchmark" else "published benchmark"
            scheme == "argon2id" && bandwidth > 0 -> "estimated from memory bandwidth"
            else -> "estimated from this hardware's other speeds"
        }

        fun rate(scheme: String): Double {
            rates[scheme]?.takeIf { it > 0 }?.let { return it }
            if (scheme == "argon2id" && bandwidth > 0) return bandwidth / ARGON2_BYTES_PER_GUESS
            for (proxy in PROXIES.getValue(scheme)) {
                val r = rates[proxy] ?: continue
                if (r > 0) return SCHEME_MAP.getValue(scheme).rtx4090Rate * r / SCHEME_MAP.getValue(proxy).rtx4090Rate
            }
            return SCHEME_MAP.getValue(scheme).rtx4090Rate * factor
        }
    }

    private class Benchmark(val name: String, val year: Int, val md5: Double?, val sha256: Double?,
                            val pbkdf2At999: Double?, val bcryptCost5: Double?, val source: String)

    /** Per-card `hashcat -b` speeds (guesses/second); rigs divided per card. Same data as Windows. */
    private val GPU_BENCHMARKS = linkedMapOf(
        "gtx1080ti" to Benchmark("GTX 1080 Ti", 2017, 35.43e9, 4.3906e9, null, 33_100.0, "hashcat 6.2.3, 10-card rig / 10 (onlinehashcrack.com)"),
        "v100" to Benchmark("Tesla V100", 2017, 55.45e9, 7.6907e9, 2_907_250.0, 79_725.0, "hashcat 6.2.3, 4 cards / 4 (onlinehashcrack.com)"),
        "rtx2080ti" to Benchmark("RTX 2080 Ti", 2018, 52.15e9, 7.0318e9, 2_703_300.0, 53_783.0, "hashcat 6.2.3, 6 cards / 6 (onlinehashcrack.com)"),
        "radeon7" to Benchmark("Radeon VII", 2019, 32.95e9, 4.9248e9, null, 24_139.0, "hashcat 5.1.0, 4 cards / 4 (gist.github.com/rarecoil)"),
        "rtx3090" to Benchmark("RTX 3090", 2020, 71.29e9, 9.5429e9, null, 109_864.0, "hashcat 6.2.5, 14 cards / 14 (onlinehashcrack.com)"),
        "rtx4090" to Benchmark("RTX 4090", 2022, 164.1e9, 21.8e9, 8_865_700.0, 184_000.0, "hashcat 6.2.6 and 8.0.0 (Chick3nman's gist, onlinehashcrack.com)"),
        "rtx4060" to Benchmark("RTX 4060", 2023, 29.6464e9, null, null, 38_666.0, "hashcat 6.2.5/6.2.6 (GitHub gist, hashcat forum)"),
        "rtx5060ti" to Benchmark("RTX 5060 Ti", 2025, 44.2173e9, 5.7e9, null, 53_777.0, "hashcat 6.2.6 (GitHub gist, Medium)"),
        "rtx5090" to Benchmark("RTX 5090", 2025, 218.0e9, 28.4597e9, null, 299_100.0, "hashcat 8.0.0 (onlinehashcrack.com)"),
    )

    private fun benchmarkRates(card: String, cards: Int = 1): Map<String, Double> {
        val b = GPU_BENCHMARKS.getValue(card)
        return buildMap {
            b.md5?.let { put("md5", it * cards) }
            b.sha256?.let { put("sha256", it * cards) }
            b.pbkdf2At999?.let { put("pbkdf2", it * 999 / 600_000 * cards) } // 999 -> 600,000 rounds
            b.bcryptCost5?.let { put("bcrypt", it * 32 / 1024 * cards) } // cost 5 -> cost 10
        }
    }

    private fun setup(key: String, label: String, detail: String, card: String, cards: Int = 1): Hardware {
        val b = GPU_BENCHMARKS.getValue(card)
        return Hardware(key, label, detail, benchmarkRates(card, cards), "setup", b.year, b.source,
                        GPU_MEMORY_BANDWIDTH.getValue(card) * 1e9 * cards)
    }

    private fun card(card: String): Hardware {
        val b = GPU_BENCHMARKS.getValue(card)
        return Hardware(card, "${b.name} (${b.year})", "one card", benchmarkRates(card), "card", b.year, b.source,
                        GPU_MEMORY_BANDWIDTH.getValue(card) * 1e9)
    }

    val HARDWARE: List<Hardware> = listOf(
        setup("home", "Average home PC", "one mid-range graphics card (RTX 4060, 2023)", "rtx4060"),
        setup("gaming", "High-end gaming PC", "one top graphics card (RTX 5090, 2025)", "rtx5090"),
        setup("rig", "Password-cracking rig", "8 x RTX 5090", "rtx5090", 8),
        setup("cluster", "Large cluster / rented cloud", "100 x RTX 5090", "rtx5090", 100),
    ) + GPU_BENCHMARKS.keys.filter { it != "rtx4060" && it != "rtx5090" }
        .sortedWith(compareBy({ GPU_BENCHMARKS.getValue(it).year }, { GPU_BENCHMARKS.getValue(it).name }))
        .map { card(it) }

    const val DEFAULT_HARDWARE = "home"
    const val DEFAULT_SCHEME = "md5"
    private const val MAX_CUSTOM_HARDWARE = 10
    private val customHardware = mutableListOf<Hardware>()

    fun allHardware(): List<Hardware> = HARDWARE + customHardware
    fun getHardware(key: String): Hardware = allHardware().first { it.key == key }
    fun guessesPerSecond(hardware: String, scheme: String): Double = getHardware(hardware).rate(scheme)

    // ------------------------------------------------------------------- formatting
    /** log10 of the time to search 2**bits combinations at [rate] guesses/second (average = half). */
    fun log10Seconds(bits: Double, rate: Double, average: Boolean = true): Double =
        bits * LOG2 - (if (average && bits > 0) LOG2 else 0.0) - log10(rate)

    private val SUPERSCRIPT = mapOf('0' to '⁰', '1' to '¹', '2' to '²', '3' to '³', '4' to '⁴', '5' to '⁵',
                                    '6' to '⁶', '7' to '⁷', '8' to '⁸', '9' to '⁹', '-' to '⁻')

    /** Python's "%.Nf" (exact binary value, round half to even). */
    private fun fixed(x: Double, digits: Int): String = BigDecimal(x).setScale(digits, RoundingMode.HALF_EVEN).toPlainString()

    /** 10**log10Value written like "8.0 × 10⁴⁶". */
    fun scientific(log10Value: Double, digits: Int = 1): String {
        var exponent = floor(log10Value).toLong()
        var mantissa = 10.0.pow(log10Value - exponent)
        if (BigDecimal(mantissa).setScale(digits, RoundingMode.HALF_EVEN).toDouble() >= 10) {
            mantissa /= 10
            exponent += 1
        }
        return "${fixed(mantissa, digits)} × 10${exponent.toString().map { SUPERSCRIPT[it] ?: it }.joinToString("")}"
    }

    /** Python: rounded = float(f"{value:.2g}"); f"{rounded:,.0f}" if rounded >= 10 else f"{rounded:g}". */
    private fun twoSig(value: Double): String {
        val rounded = BigDecimal(value).round(MathContext(2, RoundingMode.HALF_EVEN)).toDouble()
        return if (rounded >= 10) {
            String.format(Locale.US, "%,d", BigDecimal(rounded).setScale(0, RoundingMode.HALF_EVEN).toLong())
        } else {
            BigDecimal(rounded).round(MathContext(6, RoundingMode.HALF_EVEN)).stripTrailingZeros().toPlainString()
        }
    }

    private fun plural(value: String, unit: String) = "$value $unit" + if (value == "1") "" else "s"

    /** Readable duration from log10(seconds), e.g. "3.4 million years". */
    fun formatDuration(log10Secs: Double): String {
        if (log10Secs < 0) return "less than a second"
        if (log10Secs < 7.5) {
            val seconds = 10.0.pow(log10Secs)
            for ((limit, size, unit) in listOf(Triple(60.0, 1.0, "second"), Triple(3600.0, 60.0, "minute"),
                                               Triple(86400.0, 3600.0, "hour"), Triple(SECONDS_PER_YEAR, 86400.0, "day"))) {
                if (seconds < limit && twoSig(seconds / size).replace(",", "").toDouble() < limit / size) {
                    return plural(twoSig(maxOf(seconds / size, 1.0)), unit)
                }
            }
        }
        val log10Years = log10Secs - log10(SECONDS_PER_YEAR)
        if (log10Years < 6) return plural(twoSig(10.0.pow(log10Years)), "year")
        for ((exponent, word) in listOf(9 to "million", 12 to "billion", 15 to "trillion")) {
            if (log10Years < exponent) return "${twoSig(10.0.pow(log10Years - (exponent - 3)))} $word years"
        }
        return "${scientific(log10Years)} years"
    }

    fun olderThanUniverse(log10Secs: Double): Boolean = log10Secs - log10(SECONDS_PER_YEAR) > log10(AGE_OF_UNIVERSE_YEARS)

    /** Python's "%.3g". */
    private fun g3(x: Double): String {
        if (x == 0.0) return "0"
        val bd = BigDecimal(x).round(MathContext(3, RoundingMode.HALF_EVEN))
        val exponent = bd.precision() - bd.scale() - 1
        return if (exponent < -4 || exponent >= 3) {
            val mantissa = bd.movePointLeft(exponent).stripTrailingZeros().toPlainString()
            "${mantissa}e${if (exponent < 0) "-" else "+"}${String.format("%02d", Math.abs(exponent))}"
        } else bd.stripTrailingZeros().toPlainString()
    }

    /** Guesses per second in words, e.g. "29.5 billion". */
    fun formatRate(rate: Double): String {
        for ((size, word) in listOf(1e12 to "trillion", 1e9 to "billion", 1e6 to "million", 1e3 to "thousand")) {
            if (rate >= size) return "${g3(rate / size)} $word"
        }
        return g3(rate)
    }

    data class Estimate(val hardware: Hardware, val scheme: HashScheme, val rate: Double, val average: String,
                        val worstCase: String, val smartAverage: String, val onlineAverage: String,
                        val log10Average: Double, val log10Worst: Double, val log10Smart: Double, val log10Online: Double)

    fun estimate(charsetBits: Double, effectiveBits: Double, hardware: String = DEFAULT_HARDWARE,
                 scheme: String = DEFAULT_SCHEME): Estimate {
        val rate = guessesPerSecond(hardware, scheme)
        val average = log10Seconds(charsetBits, rate)
        val worst = log10Seconds(charsetBits, rate, average = false)
        val smart = log10Seconds(effectiveBits, rate)
        val online = log10Seconds(minOf(charsetBits, effectiveBits), ONLINE_GUESSES_PER_SECOND)
        return Estimate(getHardware(hardware), SCHEME_MAP.getValue(scheme), rate, formatDuration(average),
                        formatDuration(worst), formatDuration(smart), formatDuration(online), average, worst, smart, online)
    }

    // ---------------------------------------------------------- this vault's protection
    val VAULT_ROWS = listOf(
        "pc" to "This phone's processor, one guess at a time (measured)",
        "home" to "Average home PC graphics card (RTX 4060), estimated",
        "rig" to "Password-cracking rig (8 x RTX 5090), estimated",
    )
    @Volatile private var vaultSecondsPerGuess: Double? = null

    /** Time one Argon2id derivation with this app's settings - the cost of every guess against a vault file. */
    fun measureVaultGuessSeconds(): Double {
        vaultSecondsPerGuess?.let { return it }
        val kdf = VaultCrypto.newKdfParams()
        val start = System.nanoTime()
        val key = VaultCrypto.deriveKey("timing run - not a real password", kdf)
        val elapsed = (System.nanoTime() - start) / 1e9
        VaultCrypto.wipe(key)
        return maxOf(elapsed, 1e-4).also { vaultSecondsPerGuess = it }
    }

    fun vaultGuessSeconds(): Double? = vaultSecondsPerGuess

    /** (row, "brute"|"smart") -> log10(seconds) for the rows in [VAULT_ROWS]. */
    fun vaultEstimate(charsetBits: Double, effectiveBits: Double, secondsPerGuess: Double): Map<Pair<String, String>, Double> {
        val speeds = mapOf("pc" to 1.0 / secondsPerGuess, "home" to guessesPerSecond("home", "argon2id"),
                           "rig" to guessesPerSecond("rig", "argon2id"))
        return buildMap {
            for ((row, _) in VAULT_ROWS) {
                put(row to "brute", log10Seconds(charsetBits, speeds.getValue(row)))
                put(row to "smart", log10Seconds(effectiveBits, speeds.getValue(row)))
            }
        }
    }

    // ------------------------------------------------------ your own hashcat benchmark
    /** hashcat mode -> (scheme, iterations benchmarked by default, iterations we estimate for). */
    private val HASHCAT_MODES = mapOf(
        0 to Triple("md5", 1, 1), 1400 to Triple("sha256", 1, 1),
        10900 to Triple("pbkdf2", 999, 600_000), 3200 to Triple("bcrypt", 32, 1024),
    )
    const val BENCHMARK_COMMAND = "foreach (\$m in 0,1400,10900,3200) { .\\hashcat.exe -b -m \$m | " +
        "Out-File -Append -Encoding utf8 benchmark.txt }"
    private val UNITS = mapOf("" to 1.0, "k" to 1e3, "M" to 1e6, "G" to 1e9, "T" to 1e12, "P" to 1e15)
    private val MODE_RE = Regex("Hash-?mode:?\\s*(\\d+)", RegexOption.IGNORE_CASE)
    private val ITERATIONS_RE = Regex("[\\[(]Iterations:\\s*(\\d+)[\\])]", RegexOption.IGNORE_CASE)
    private val SPEED_RE = Regex("Speed\\.#(\\*|\\d+)\\.*:\\s*([\\d.]+)\\s*([kMGTP]?)H/s")
    private val DEVICE_RE = Regex("^\\s*\\*?\\s*Device\\s*#\\d+:\\s*(.+)$", RegexOption.MULTILINE)

    data class BenchmarkResult(val device: String, val rates: Map<String, Double>, val measured: Map<Int, Double>,
                               val notes: List<String>)

    fun parseHashcatBenchmark(text: String): BenchmarkResult {
        var device = ""
        for (m in DEVICE_RE.findAll(text)) {
            val name = m.groupValues[1].substringBefore(",")
            val rest = m.groupValues[1].substringAfter(",", "")
            if ("skipped" !in rest.lowercase() && "skipped" !in name.lowercase()) {
                device = name.trim()
                break
            }
        }
        class Block(val iterations: Int?) {
            val devices = LinkedHashMap<String, Double>()
            var total: Double? = null
        }
        val blocks = LinkedHashMap<Int, Block>()
        var current: Int? = null
        for (line in text.lines()) {
            val modeMatch = MODE_RE.find(line)
            if (modeMatch != null && "Speed." !in line) {
                current = modeMatch.groupValues[1].toInt()
                blocks[current] = Block(ITERATIONS_RE.find(line)?.groupValues?.get(1)?.toInt())
                continue
            }
            val speed = SPEED_RE.find(line)
            if (speed != null && current != null) {
                val value = speed.groupValues[2].toDouble() * UNITS.getValue(speed.groupValues[3])
                if (speed.groupValues[1] == "*") blocks.getValue(current).total = value
                else blocks.getValue(current).devices[speed.groupValues[1]] = value
            }
        }
        val rates = LinkedHashMap<String, Double>()
        val measured = LinkedHashMap<Int, Double>()
        val notes = mutableListOf<String>()
        for ((mode, block) in blocks) {
            val speed = block.total ?: block.devices.values.sum()
            val spec = HASHCAT_MODES[mode] ?: continue
            if (speed <= 0) continue
            val (scheme, defaultIterations, targetIterations) = spec
            measured[mode] = speed
            rates[scheme] = speed * (block.iterations ?: defaultIterations) / targetIterations
            if (block.devices.size > 1 && block.total == null) notes += "Mode $mode: added up ${block.devices.size} devices."
        }
        val missing = SCHEMES.filter { it.key !in rates && it.key != "argon2id" }.map { it.label }
        if (rates.isNotEmpty() && missing.isNotEmpty()) {
            notes += "Not in the benchmark, so estimated from your other speeds: ${missing.joinToString(", ")}."
        }
        if (rates.isNotEmpty()) {
            val card = bandwidthForDevice(device)
            notes += if (card != null) "Argon2id (this vault) is estimated from your card's memory bandwidth (${card.second} GB/s)."
            else "Argon2id (this vault) is estimated from your other speeds (card not recognised)."
        }
        return BenchmarkResult(device, rates, measured, notes)
    }

    fun makeCustomHardware(name: String, rates: Map<String, Double>, key: String? = null, device: String = ""): Hardware {
        val clean = rates.filter { (s, r) -> s in SCHEME_MAP && r > 0 }
        require(clean.isNotEmpty()) { "No usable speeds" }
        val label = name.trim().ifEmpty { "My PC" }.take(60)
        val measuredList = SCHEMES.filter { it.key in clean }.joinToString(", ") { it.short }
        val card = bandwidthForDevice(device.ifEmpty { label })
        return Hardware(key ?: "custom:${label.lowercase()}", label, "your benchmark ($measuredList)", clean, "custom",
                        source = device, bandwidth = if (card != null) card.second * 1e9 else 0.0)
    }

    fun setCustomHardware(items: JsonArray?) {
        customHardware.clear()
        for (item in items.orEmpty().take(MAX_CUSTOM_HARDWARE)) {
            val obj = item as? JsonObject ?: continue
            val rates = obj.obj("rates")?.mapNotNull { (k, v) -> (v as? JsonPrimitive)?.content?.toDoubleOrNull()?.let { k to it } }
                ?.toMap() ?: continue
            val hardware = runCatching { makeCustomHardware(obj.strOr("name"), rates, device = obj.strOr("device")) }.getOrNull() ?: continue
            if (allHardware().none { it.key == hardware.key }) customHardware += hardware
        }
    }

    fun customHardwareJson(): JsonArray = JsonArray(customHardware.map { h ->
        buildJsonObject {
            put("name", h.label)
            put("rates", JsonObject(h.rates.mapValues { JsonPrimitive(it.value) }))
            put("device", h.source)
        }
    })

    fun addCustomHardware(hardware: Hardware) {
        customHardware.removeAll { it.key == hardware.key }
        customHardware += hardware
        while (customHardware.size > MAX_CUSTOM_HARDWARE) customHardware.removeAt(0)
    }

    fun removeCustomHardware(key: String) {
        customHardware.removeAll { it.key == key }
    }
}
