package com.localpasswordvault.core

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import net.lingala.zip4j.io.inputstream.ZipInputStream
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream
import org.bouncycastle.openpgp.PGPCompressedData
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPPBEEncryptedData
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPBEDataDecryptorFactory
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneId
import java.util.Locale
import java.util.zip.GZIPInputStream

open class ImportFailedException(message: String) : Exception(message)
class ImportCancelledException : ImportFailedException("Import cancelled.")

/** A ZIP password ("zip") or PGP passphrase ("pgp") is needed: ask the user, then call import again with it. */
class NeedSecretException(val kind: String, val display: String) : ImportFailedException("A password is needed for $display")

data class ImportResult(
    val entries: MutableList<Entry> = mutableListOf(),
    val warnings: MutableList<String> = mutableListOf(),
    val sources: MutableList<String> = mutableListOf(),
    /** True when the file contains readable (unencrypted) passwords. */
    var plaintextOnDisk: Boolean = true,
) {
    fun countsByType(): Map<String, Int> = entries.groupingBy { it.itemType }.eachCount()
}

/**
 * Import items from password-manager exports and archives - port of the Windows importers.py.
 * Proton Pass (ZIP / PGP / JSON / CSV), Bitwarden JSON, generic CSV, this app's own JSON export,
 * and archives (.zip incl. password-protected, .tar, .gz, .bz2, .xz). Everything is read in memory.
 */
object Importers {
    private const val MAX_FILE_BYTES = 512 * 1024 * 1024
    private var maxMemberBytes = 128 * 1024 * 1024
    private const val MAX_TOTAL_BYTES = 512L * 1024 * 1024
    private const val MAX_MEMBERS = 20_000
    private const val MAX_DEPTH = 4
    private val MEMBER_SUFFIXES = listOf(".json", ".csv", ".tsv", ".pgp", ".gpg", ".zip", ".tar", ".gz", ".tgz",
                                         ".bz2", ".tbz2", ".xz", ".txz")
    private val HIDDEN_HINTS = listOf("password", "pin", "number", "cvv", "cvc", "verification", "secret", "ssn",
                                      "social", "passport", "license", "licence", "private", "token", "iban", "totp")

    /** For tests only. */
    fun setMemberLimitForTests(bytes: Int?) {
        maxMemberBytes = bytes ?: 128 * 1024 * 1024
    }

    private class Context(val secrets: Map<String, String>, val result: ImportResult) {
        var totalBytes = 0L
        var usedEncryption = false
        fun account(size: Int) {
            totalBytes += size
            if (totalBytes > MAX_TOTAL_BYTES) {
                throw ImportFailedException("The archive expands to more than 512 MB - refusing to continue " +
                    "(this looks like a decompression bomb).")
            }
        }
        fun secret(kind: String, display: String): String {
            val value = secrets["$kind:$display"] ?: throw NeedSecretException(kind, display)
            if (value.isEmpty()) throw ImportCancelledException()
            usedEncryption = true
            return value
        }
    }

    /** Key to pass back in [secrets] after a [NeedSecretException]. */
    fun secretKey(e: NeedSecretException) = "${e.kind}:${e.display}"

    fun importBytes(name: String, data: ByteArray, secrets: Map<String, String> = emptyMap()): ImportResult {
        if (data.size > MAX_FILE_BYTES) throw ImportFailedException("The file is larger than 512 MB.")
        val result = ImportResult()
        val ctx = Context(secrets, result)
        importBlob(name, name, data, ctx, 0)
        result.plaintextOnDisk = !ctx.usedEncryption
        if (result.entries.isEmpty() && result.warnings.isEmpty()) result.warnings += "No password data was found in this file."
        return result
    }

    // ------------------------------------------------------------------ detection
    private fun startsWith(data: ByteArray, vararg prefix: Int) = data.size >= prefix.size &&
        prefix.indices.all { (data[it].toInt() and 0xff) == prefix[it] }

    private fun detect(name: String, data: ByteArray, depth: Int): String {
        val lower = name.lowercase(Locale.ROOT)
        val head = data.copyOfRange(0, minOf(1024, data.size))
        return when {
            startsWith(data, 0x50, 0x4b, 0x03, 0x04) || startsWith(data, 0x50, 0x4b, 0x05, 0x06) -> "zip"
            startsWith(data, 0x1f, 0x8b) -> "gzip"
            startsWith(data, 'B'.code, 'Z'.code, 'h'.code) -> "bz2"
            startsWith(data, 0xfd, '7'.code, 'z'.code, 'X'.code, 'Z'.code, 0x00) -> "xz"
            startsWith(data, '7'.code, 'z'.code, 0xbc, 0xaf, 0x27, 0x1c) -> "7z"
            startsWith(data, 'R'.code, 'a'.code, 'r'.code, '!'.code, 0x1a, 0x07) -> "rar"
            data.size > 262 && String(data, 257, 5, Charsets.ISO_8859_1) == "ustar" -> "tar"
            "-----BEGIN PGP MESSAGE-----" in String(head, Charsets.ISO_8859_1) || lower.endsWith(".pgp") || lower.endsWith(".gpg") -> "pgp"
            lower.endsWith(".tar") -> "tar"
            lower.endsWith(".json") || stripLeading(head).firstOrNull()?.let { it == '{'.code.toByte() || it == '['.code.toByte() } == true -> "json"
            lower.endsWith(".csv") || lower.endsWith(".tsv") || (depth == 0 && lower.endsWith(".txt")) -> "csv"
            else -> "unknown"
        }
    }

    private fun stripLeading(head: ByteArray): ByteArray {
        var i = 0
        val skip = setOf(0xef, 0xbb, 0xbf, ' '.code, '\t'.code, '\r'.code, '\n'.code)
        while (i < head.size && (head[i].toInt() and 0xff) in skip) i++
        return head.copyOfRange(i, head.size)
    }

    private fun importBlob(display: String, name: String, data: ByteArray, ctx: Context, depth: Int) {
        if (depth > MAX_DEPTH) {
            ctx.result.warnings += "$display: archives nested too deeply - skipped."
            return
        }
        when (val kind = detect(name, data, depth)) {
            "zip" -> importZip(display, data, ctx, depth)
            "tar" -> importTar(display, data, ctx, depth)
            "gzip", "bz2", "xz" -> {
                val inner = decompress(kind, data, display)
                ctx.account(inner.size)
                importBlob(display, stripCompressionSuffix(name), inner, ctx, depth + 1)
            }
            "pgp" -> {
                val plain = decryptPgp(data, ctx.secret("pgp", display))
                ctx.account(plain.size)
                var innerName = name.replace(Regex("\\.(pgp|gpg)$", RegexOption.IGNORE_CASE), "")
                if (innerName == name || '.' !in innerName.substringAfterLast('/')) innerName += ".json"
                importBlob("$display (decrypted)", innerName, plain, ctx, depth + 1)
            }
            "json" -> importJson(display, data, ctx)
            "csv" -> importCsv(display, data, ctx)
            "7z", "rar" -> ctx.result.warnings += "$display: ${kind.uppercase()} archives are not supported. Extract it " +
                "(e.g. with 7-Zip) and import the extracted export file, or re-compress it as .zip."
            else -> ctx.result.warnings += "$display: unrecognised file type - skipped."
        }
    }

    // ------------------------------------------------------------------- archives
    private fun stripCompressionSuffix(name: String): String {
        val lower = name.lowercase(Locale.ROOT)
        for ((suffix, replacement) in listOf(".tgz" to ".tar", ".tbz2" to ".tar", ".txz" to ".tar", ".gz" to "", ".bz2" to "", ".xz" to "")) {
            if (lower.endsWith(suffix)) return name.dropLast(suffix.length) + replacement
        }
        return name
    }

    private fun readLimited(input: InputStream, limit: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (out.size() < limit) {
            val n = input.read(buffer, 0, minOf(buffer.size, limit - out.size()))
            if (n < 0) break
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }

    private fun decompress(kind: String, data: ByteArray, display: String): ByteArray {
        val out = try {
            val stream: InputStream = when (kind) {
                "gzip" -> GZIPInputStream(ByteArrayInputStream(data))
                "bz2" -> BZip2CompressorInputStream(ByteArrayInputStream(data))
                else -> XZCompressorInputStream(ByteArrayInputStream(data))
            }
            stream.use { readLimited(it, maxMemberBytes + 1) }
        } catch (e: Exception) {
            throw ImportFailedException("$display: could not decompress (${e.message}).")
        }
        if (out.size > maxMemberBytes) throw ImportFailedException("$display: decompressed data is larger than 128 MB.")
        return out
    }

    private fun parent(path: String): String = path.replace('\\', '/').substringBeforeLast('/', ".")

    private fun memberWanted(member: String, protonRoots: Set<String>): Boolean {
        val path = member.replace('\\', '/')
        val parts = path.split('/')
        val fileName = parts.last()
        if ("__MACOSX" in parts || fileName.startsWith("._")) return false
        // Proton Pass puts item attachments in "<root>/files/" next to data.json.
        if (protonRoots.any { root -> path.startsWith(if (root == ".") "files/" else "$root/files/") }) return false
        return MEMBER_SUFFIXES.any { fileName.lowercase(Locale.ROOT).endsWith(it) }
    }

    private fun protonRoots(names: List<String>): Set<String> = names
        .filter { it.replace('\\', '/').substringAfterLast('/').lowercase(Locale.ROOT) in setOf("data.json", "data.pgp") }
        .map { parent(it) }.toSet()

    private class ZipListing(val name: String, val encrypted: Boolean, val size: Long, val isDirectory: Boolean)

    /** Read the ZIP central directory (names, sizes, encryption flags) without decompressing anything. */
    private fun listZip(data: ByteArray, display: String): List<ZipListing> {
        val bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        var eocd = -1
        var i = data.size - 22
        while (i >= maxOf(0, data.size - 22 - 65535)) {
            if (bb.getInt(i) == 0x06054b50) { eocd = i; break }
            i--
        }
        if (eocd < 0) throw ImportFailedException("$display is not a valid ZIP archive.")
        val count = bb.getShort(eocd + 10).toInt() and 0xffff
        var p = (bb.getInt(eocd + 16).toLong() and 0xffffffffL).toInt()
        val out = mutableListOf<ZipListing>()
        try {
            repeat(count) {
                if (bb.getInt(p) != 0x02014b50) throw ImportFailedException("$display is not a valid ZIP archive.")
                val flags = bb.getShort(p + 8).toInt() and 0xffff
                val size = bb.getInt(p + 24).toLong() and 0xffffffffL
                val nameLength = bb.getShort(p + 28).toInt() and 0xffff
                val extraLength = bb.getShort(p + 30).toInt() and 0xffff
                val commentLength = bb.getShort(p + 32).toInt() and 0xffff
                val charset = if (flags and 0x800 != 0) Charsets.UTF_8 else runCatching { charset("IBM437") }.getOrDefault(Charsets.ISO_8859_1)
                val name = String(data, p + 46, nameLength, charset)
                out += ZipListing(name, flags and 0x1 != 0, size, name.endsWith("/"))
                p += 46 + nameLength + extraLength + commentLength
            }
        } catch (e: IndexOutOfBoundsException) {
            throw ImportFailedException("$display is not a valid ZIP archive.")
        }
        return out
    }

    private fun importZip(display: String, data: ByteArray, ctx: Context, depth: Int) {
        val listing = listZip(data, display).filter { !it.isDirectory }
        if (listing.size > MAX_MEMBERS) throw ImportFailedException("$display contains too many files.")
        val roots = protonRoots(listing.map { it.name })
        val wanted = listing.filter { memberWanted(it.name, roots) }
        if (wanted.isEmpty()) {
            ctx.result.warnings += "$display: no export files (.json, .csv, .pgp or nested archives) inside."
            return
        }
        val needsPassword = listing.any { it.encrypted }
        val password = if (needsPassword) ctx.secret("zip", display) else null
        val wantedNames = wanted.associateBy { it.name }
        try {
            ZipInputStream(ByteArrayInputStream(data), password?.toCharArray()).use { zin ->
                while (true) {
                    val header = zin.nextEntry ?: break
                    val info = wantedNames[header.fileName] ?: continue
                    val memberDisplay = "$display > ${info.name}"
                    if (info.size > maxMemberBytes) {
                        ctx.result.warnings += "$memberDisplay: larger than 128 MB - skipped."
                        continue
                    }
                    val content = readLimited(zin, maxMemberBytes + 1)
                    if (content.size > maxMemberBytes) {
                        ctx.result.warnings += "$memberDisplay: larger than 128 MB - skipped."
                        continue
                    }
                    ctx.account(content.size)
                    importBlob(memberDisplay, info.name, content, ctx, depth + 1)
                }
            }
        } catch (e: net.lingala.zip4j.exception.ZipException) {
            if (needsPassword) throw ImportFailedException("Incorrect password for $display.")
            throw ImportFailedException("$display is corrupted (${e.message}).")
        } catch (e: java.io.IOException) {
            if (needsPassword) throw ImportFailedException("Incorrect password for $display.")
            throw ImportFailedException("$display is corrupted (${e.message}).")
        }
    }

    private fun importTar(display: String, data: ByteArray, ctx: Context, depth: Int) {
        val members = mutableListOf<Pair<String, ByteArray?>>()
        try {
            TarArchiveInputStream(ByteArrayInputStream(data)).use { tin ->
                var count = 0
                while (true) {
                    val entry = tin.nextEntry ?: break
                    if (++count > MAX_MEMBERS) throw ImportFailedException("$display contains too many files.")
                    if (!entry.isFile) continue // skip links, devices, directories
                    if (entry.size > maxMemberBytes) {
                        members += entry.name to null
                        continue
                    }
                    members += entry.name to readLimited(tin, maxMemberBytes + 1)
                }
            }
        } catch (e: ImportFailedException) {
            throw e
        } catch (e: Exception) {
            throw ImportFailedException("$display is not a valid TAR archive (${e.message}).")
        }
        val roots = protonRoots(members.map { it.first })
        val wanted = members.filter { memberWanted(it.first, roots) }
        if (wanted.isEmpty()) {
            ctx.result.warnings += "$display: no export files (.json, .csv, .pgp or nested archives) inside."
            return
        }
        for ((name, content) in wanted) {
            val memberDisplay = "$display > $name"
            if (content == null || content.size > maxMemberBytes) {
                ctx.result.warnings += "$memberDisplay: larger than 128 MB - skipped."
                continue
            }
            ctx.account(content.size)
            importBlob(memberDisplay, name, content, ctx, depth + 1)
        }
    }

    // ------------------------------------------------------------------------- PGP
    /** Decrypt a passphrase-protected OpenPGP message (Proton Pass `data.pgp`) in memory. */
    fun decryptPgp(data: ByteArray, passphrase: String): ByteArray {
        try {
            val factory = BcPGPObjectFactory(PGPUtil.getDecoderStream(ByteArrayInputStream(data)))
            var obj: Any? = factory.nextObject()
            while (obj != null && obj !is PGPEncryptedDataList) obj = factory.nextObject()
            val list = obj as? PGPEncryptedDataList ?: throw ImportFailedException("The PGP file isn't an encrypted message.")
            val pbe = list.encryptedDataObjects.asSequence().filterIsInstance<PGPPBEEncryptedData>().firstOrNull()
                ?: throw ImportFailedException("This PGP file is encrypted to a key, not a passphrase. Export from " +
                    "Proton Pass again with a passphrase.")
            val clear = pbe.getDataStream(BcPBEDataDecryptorFactory(passphrase.toCharArray(), BcPGPDigestCalculatorProvider()))
            var message: Any? = BcPGPObjectFactory(clear).nextObject()
            if (message is PGPCompressedData) message = BcPGPObjectFactory(message.dataStream).nextObject()
            val literal = message as? PGPLiteralData ?: throw ImportFailedException("Unexpected content in the PGP file.")
            val bytes = readLimited(literal.inputStream, maxMemberBytes + 1)
            if (pbe.isIntegrityProtected && !pbe.verify()) {
                throw ImportFailedException("The PGP file failed its integrity check - it may be corrupted.")
            }
            return bytes
        } catch (e: PGPException) {
            throw ImportFailedException("Incorrect passphrase for the PGP-encrypted export.")
        } catch (e: ImportFailedException) {
            throw e
        } catch (e: Exception) {
            throw ImportFailedException("Could not decrypt the PGP file (${e.message}).")
        }
    }

    // --------------------------------------------------------------------- helpers
    fun decodeText(data: ByteArray): String {
        if (startsWith(data, 0xff, 0xfe) || startsWith(data, 0xfe, 0xff)) return String(data, Charsets.UTF_16)
        val body = if (startsWith(data, 0xef, 0xbb, 0xbf)) data.copyOfRange(3, data.size) else data
        return try {
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(body)).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            String(data, charset("windows-1252"))
        }
    }

    private fun pretty(key: String): String {
        val words = key.replace(Regex("(?<=[a-z0-9])(?=[A-Z])"), " ").replace("_", " ").trim()
        return if (words.isEmpty()) "Field" else words.take(1).uppercase(Locale.ROOT) + words.drop(1).lowercase(Locale.ROOT)
    }

    private fun isHidden(name: String): Boolean {
        val lower = name.lowercase(Locale.ROOT).replace(" ", "")
        return HIDDEN_HINTS.any { it in lower }
    }

    private fun timestamp(value: JsonElement?): Double? {
        val p = value as? JsonPrimitive ?: return null
        if (!p.isString) {
            if (p.booleanOrNull != null) return null
            val number = p.content.toDoubleOrNull() ?: return null
            return if (number > 0) (if (number > 1e11) number / 1000 else number) else null
        }
        val text = p.content.trim()
        if (text.isEmpty()) return null
        if (text.all { it.isDigit() }) return timestamp(JsonPrimitive(text.toBigDecimal()))
        val iso = text.replace("Z", "+00:00")
        return runCatching { OffsetDateTime.parse(iso).toEpochSecond().toDouble() + OffsetDateTime.parse(iso).nano / 1e9 }.getOrNull()
            ?: runCatching { LocalDateTime.parse(iso).atZone(ZoneId.systemDefault()).toEpochSecond().toDouble() }.getOrNull()
            ?: runCatching { LocalDate.parse(iso).atStartOfDay(ZoneId.systemDefault()).toEpochSecond().toDouble() }.getOrNull()
    }

    private fun host(url: String): String = Entropy.hostname(url).removePrefix("www.")

    private fun ensureTitle(entry: Entry): Entry =
        if (entry.title.isNotBlank()) entry
        else entry.copy(title = host(entry.primaryUrl).ifEmpty { entry.loginName.ifEmpty { entry.email.ifEmpty { "Untitled" } } })

    private fun dedupe(values: List<String?>): List<String> =
        values.mapNotNull { it?.trim()?.takeIf(String::isNotEmpty) }.distinct()

    /** Proton-style `{fieldName, type, data: {content | totpUri | timestamp}}`. */
    private fun extraField(item: JsonObject): CustomField? {
        val name = item["fieldName"].textOrNull()?.takeIf { it.isNotEmpty() } ?: item["name"].textOrNull()?.takeIf { it.isNotEmpty() } ?: "Field"
        val data = item["data"]
        val value = if (data is JsonObject) {
            listOf("content", "totpUri", "timestamp").firstNotNullOfOrNull { data[it].textOrNull()?.takeIf(String::isNotEmpty) } ?: ""
        } else item["value"].textOrNull() ?: ""
        if (value.isEmpty()) return null
        return CustomField(name, value, item.str("type") in setOf("hidden", "totp") || isHidden(name))
    }

    /** Turn the remaining keys of a card/identity/custom item into custom fields. */
    private fun flattenFields(content: JsonObject, skip: Set<String> = emptySet(), prefix: String = ""): List<CustomField> {
        val out = mutableListOf<CustomField>()
        for ((key, value) in content) {
            if (key in skip) continue
            val label = "$prefix${pretty(key)}"
            when (value) {
                is JsonPrimitive -> when {
                    value.isString -> if (value.content.isNotBlank()) out += CustomField(label, value.content, isHidden(key))
                    value.booleanOrNull != null || value.content == "null" -> Unit
                    else -> if ((value.content.toDoubleOrNull() ?: 0.0) != 0.0) out += CustomField(label, value.content, isHidden(key))
                }
                is JsonArray -> for (element in value) {
                    val obj = element as? JsonObject ?: continue
                    if ("sectionFields" in obj) {
                        val section = obj["sectionName"].textOrNull()?.takeIf { it.isNotEmpty() } ?: "Section"
                        for (sub in obj.arr("sectionFields").orEmpty()) {
                            extraField(sub as? JsonObject ?: continue)?.let { out += it.copy(name = "$section: ${it.name}") }
                        }
                    } else if ("fieldName" in obj) {
                        extraField(obj)?.let { out += it }
                    }
                }
                is JsonObject -> out += flattenFields(value, prefix = "$label: ")
            }
        }
        return out
    }

    private fun add(ctx: Context, display: String, format: String, entries: List<Entry>, warnings: List<String>) {
        ctx.result.entries += entries
        ctx.result.warnings += warnings.map { "$display: $it" }
        ctx.result.sources += "$display - $format, ${entries.size} item(s)"
    }

    // ------------------------------------------------------------------------ JSON
    private fun importJson(display: String, data: ByteArray, ctx: Context) {
        val doc = try {
            PyJson.json.parseToJsonElement(decodeText(data))
        } catch (e: Exception) {
            ctx.result.warnings += "$display: invalid JSON (${e.message?.lineSequence()?.firstOrNull()})."
            return
        }
        when {
            doc is JsonObject && doc.str("format") == Exporters.EXPORT_FORMAT && doc["entries"] is JsonArray -> {
                val entries = doc.arr("entries")!!.mapNotNull { (it as? JsonObject)?.let(Entry::fromJson) }
                    .map { it.copy(id = newEntryId(), source = it.source.ifEmpty { "Local Password Vault export" }) }
                add(ctx, display, "Local Password Vault JSON", entries, emptyList())
            }
            doc is JsonObject && doc["vaults"] is JsonObject -> {
                val (entries, warnings) = parseProtonJson(doc)
                add(ctx, display, "Proton Pass JSON", entries, warnings)
            }
            doc is JsonObject && doc.bool("encrypted") == true && doc.bool("passwordProtected") == true -> {
                // Bitwarden "Password protected" export: decrypt with the file password chosen when exporting.
                val inner = BitwardenCrypto.decryptExport(doc, ctx.secret("bitwarden", display))
                if (inner !is JsonObject || inner["items"] !is JsonArray) {
                    ctx.result.warnings += "$display: the decrypted Bitwarden export has no items."
                    return
                }
                add(ctx, display, "Bitwarden JSON (password protected)", parseBitwardenJson(inner), emptyList())
            }
            doc is JsonObject && doc["items"] is JsonArray -> {
                if (doc.bool("encrypted") == true) {
                    ctx.result.warnings += "$display: this Bitwarden export is \"account restricted\" - encrypted with " +
                        "your Bitwarden account key, which only Bitwarden itself can unlock. In Bitwarden, export again " +
                        "and choose \"Password protected\" (or unencrypted .json / .csv)."
                    return
                }
                add(ctx, display, "Bitwarden JSON", parseBitwardenJson(doc), emptyList())
            }
            else -> ctx.result.warnings += "$display: not a recognised password-manager JSON export."
        }
    }

    private val PROTON_TYPES = mapOf("login" to "login", "note" to "note", "creditCard" to "card",
                                     "identity" to "identity", "alias" to "alias")

    fun parseProtonJson(doc: JsonObject): Pair<List<Entry>, List<String>> {
        val entries = mutableListOf<Entry>()
        val warnings = mutableListOf<String>()
        var passkeyItems = 0
        for ((_, vaultElement) in doc.obj("vaults").orEmpty()) {
            val vault = vaultElement as? JsonObject ?: continue
            val vaultName = if (vault.str("description") == Exporters.PROTON_NO_FOLDER_DESCRIPTION) {
                "" // this app's own export: these items had no folder
            } else {
                vault["name"].textOrNull()?.trim()?.takeIf { it.isNotEmpty() } ?: "Proton Pass"
            }
            for (itemElement in vault.arr("items").orEmpty()) {
                val item = itemElement as? JsonObject ?: continue
                try {
                    val (entry, hasPasskeys) = protonItem(item, vaultName)
                    if (hasPasskeys) passkeyItems++
                    entries += entry
                } catch (e: Exception) {
                    warnings += "skipped a malformed item in '$vaultName' (${e.message})."
                }
            }
        }
        if (passkeyItems > 0) {
            warnings += "$passkeyItems login(s) also have passkeys. Passkeys can't be exported from Proton Pass and " +
                "were not imported; their passwords were."
        }
        return entries to warnings
    }

    private fun protonItem(item: JsonObject, vaultName: String): Pair<Entry, Boolean> {
        val data = item.obj("data") ?: JsonObject(emptyMap())
        val meta = data.obj("metadata") ?: JsonObject(emptyMap())
        val content = data.obj("content") ?: JsonObject(emptyMap())
        val ptype = data.str("type")?.takeIf { it.isNotEmpty() } ?: "login"
        val trashed = item.long("state") == 2L
        var entry = Entry(
            title = meta["name"].textOrNull()?.trim() ?: "",
            notes = meta["note"].textOrNull() ?: "",
            folder = if (trashed) "$vaultName (Trash)".trim() else vaultName,
            itemType = PROTON_TYPES[ptype] ?: "other",
            source = "Proton Pass",
        )
        var hasPasskeys = false
        val extra = mutableListOf<CustomField>()
        when (ptype) {
            "login" -> {
                val autofill = content.arr("autofillUrls").orEmpty().mapNotNull { (it as? JsonObject)?.get("url").textOrNull() }
                entry = entry.copy(
                    username = content["itemUsername"].textOrNull()?.takeIf { it.isNotEmpty() }
                        ?: content["username"].textOrNull()?.takeIf { it.isNotEmpty() } ?: "",
                    email = content["itemEmail"].textOrNull() ?: "",
                    password = content["password"].textOrNull() ?: "",
                    urls = dedupe(content.arr("urls").orEmpty().map { it.textOrNull() } + autofill),
                    totp = content["totpUri"].textOrNull() ?: "",
                )
                hasPasskeys = content.arr("passkeys")?.isNotEmpty() == true
            }
            "alias" -> entry = entry.copy(email = item["aliasEmail"].textOrNull() ?: "")
            "wifi" -> {
                entry = entry.copy(password = content["password"].textOrNull() ?: "")
                extra += flattenFields(content, skip = setOf("password"))
            }
            "note" -> Unit
            else -> extra += flattenFields(content)
        }
        for (f in data.arr("extraFields").orEmpty()) extraField(f as? JsonObject ?: continue)?.let { extra += it }
        val created = timestamp(item["createTime"]) ?: entry.created
        entry = entry.copy(customFields = extra, created = created, modified = timestamp(item["modifyTime"]) ?: created)
        return ensureTitle(entry) to hasPasskeys
    }

    private val BITWARDEN_TYPES = mapOf(1L to "login", 2L to "note", 3L to "card", 4L to "identity", 5L to "other")
    private val EMAIL_FIELD_NAMES = setOf("email", "e-mail")

    fun parseBitwardenJson(doc: JsonObject): List<Entry> {
        val folders = doc.arr("folders").orEmpty().mapNotNull { it as? JsonObject }
            .associate { it["id"].textOrNull() to (it["name"].textOrNull() ?: "") }
        return doc.arr("items").orEmpty().mapNotNull { element ->
            val item = element as? JsonObject ?: return@mapNotNull null
            val login = item.obj("login") ?: JsonObject(emptyMap())
            val extra = mutableListOf<CustomField>()
            var email = ""
            for (key in listOf("card", "identity", "sshKey")) item.obj(key)?.let { extra += flattenFields(it) }
            for (f in item.arr("fields").orEmpty()) {
                val field = f as? JsonObject ?: continue
                val value = field["value"].textOrNull()?.takeIf { it.isNotEmpty() } ?: continue
                val name = field["name"].textOrNull()?.takeIf { it.isNotEmpty() } ?: "Field"
                if (email.isEmpty() && field.long("type") == 0L && name.trim().lowercase(Locale.ROOT) in EMAIL_FIELD_NAMES) {
                    email = value // Bitwarden logins have no email box (this app exports it so)
                    continue
                }
                extra += CustomField(name, value, field.long("type") == 1L || isHidden(name))
            }
            val now = nowSeconds()
            val created = timestamp(item["creationDate"]) ?: now
            val modified = timestamp(item["revisionDate"]) ?: created
            val history = item.arr("passwordHistory").orEmpty().mapNotNull { h ->
                val old = h as? JsonObject ?: return@mapNotNull null
                val password = old["password"].textOrNull()?.takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                HistoryItem(password, timestamp(old["lastUsedDate"]) ?: modified)
            }.take(MAX_PASSWORD_HISTORY)
            ensureTitle(Entry(
                title = item["name"].textOrNull()?.trim() ?: "",
                itemType = BITWARDEN_TYPES[item.long("type")] ?: "other",
                notes = item["notes"].textOrNull() ?: "",
                folder = folders[item["folderId"].textOrNull()] ?: "",
                username = login["username"].textOrNull() ?: "",
                email = email,
                password = login["password"].textOrNull() ?: "",
                totp = login["totp"].textOrNull() ?: "",
                urls = dedupe(login.arr("uris").orEmpty().map { (it as? JsonObject)?.get("uri").textOrNull() }),
                source = "Bitwarden",
                customFields = extra,
                passwordHistory = history,
                created = created,
                modified = modified,
            ))
        }
    }

    // ------------------------------------------------------------------------- CSV
    private val CSV_ALIASES = linkedMapOf(
        "title" to listOf("name", "title", "account", "item name", "entry", "site name", "label"),
        "username" to listOf("username", "user name", "login_username", "login name", "login", "user", "userid", "user id"),
        "email" to listOf("email", "e-mail", "email address"),
        "password" to listOf("password", "login_password", "pass", "passwd", "pwd"),
        "url" to listOf("url", "urls", "login_uri", "website", "web site", "uri", "site", "hostname"),
        "notes" to listOf("note", "notes", "comments", "comment", "extra", "description"),
        "totp" to listOf("totp", "login_totp", "otpauth", "otp", "otp secret", "one-time password", "2fa"),
        "folder" to listOf("vault", "folder", "group", "grouping", "category", "collection"),
        "type" to listOf("type", "item type", "kind"),
        "created" to listOf("createtime", "created", "creation date", "timecreated", "date created"),
        "modified" to listOf("modifytime", "modified", "last modified", "revision date", "date modified"),
        "autofill" to listOf("autofillurls"),
    )
    private val CSV_IGNORED = setOf("favorite", "fav", "reprompt", "httprealm", "formactionorigin", "guid", "timelastused",
                                    "timepasswordchanged", "icon", "archived", "id", "fields")
    private val CSV_TYPES = mapOf("login" to "login", "note" to "note", "securenote" to "note", "secure note" to "note",
                                  "creditcard" to "card", "card" to "card", "identity" to "identity", "alias" to "alias")

    private fun guessCsvFormat(h: Set<String>): String = when {
        h.containsAll(listOf("type", "name", "url", "username", "password", "note", "vault")) -> "Proton Pass CSV"
        "login_password" in h -> "Bitwarden CSV"
        "grouping" in h -> "LastPass CSV"
        "httprealm" in h -> "Firefox CSV"
        "otpauth" in h -> "1Password CSV"
        "group" in h && "title" in h -> "KeePass CSV"
        h.containsAll(listOf("name", "url", "username", "password")) -> "Chrome/Edge CSV"
        else -> "CSV"
    }

    /** RFC 4180 reader with Python csv-module semantics (quotes, "" escapes, newlines inside quotes). */
    fun readCsv(text: String, delimiter: Char): List<List<String>> {
        val rows = mutableListOf<List<String>>()
        var row = mutableListOf<String>()
        val field = StringBuilder()
        var inQuotes = false
        var fieldStarted = false
        var i = 0
        fun endField() { row.add(field.toString()); field.clear(); fieldStarted = false }
        fun endRow() { endField(); rows.add(row); row = mutableListOf() }
        while (i < text.length) {
            val c = text[i]
            if (inQuotes) {
                if (c == '"') {
                    if (i + 1 < text.length && text[i + 1] == '"') { field.append('"'); i++ } else inQuotes = false
                } else field.append(c)
            } else when {
                c == '"' && !fieldStarted && field.isEmpty() -> { inQuotes = true; fieldStarted = true }
                c == delimiter -> endField()
                c == '\r' -> { endRow(); if (i + 1 < text.length && text[i + 1] == '\n') i++ }
                c == '\n' -> endRow()
                else -> { field.append(c); fieldStarted = true }
            }
            i++
        }
        if (field.isNotEmpty() || fieldStarted || row.isNotEmpty()) endRow()
        return rows
    }

    private fun splitUrls(value: String): List<String> =
        if (value.isBlank()) emptyList()
        else dedupe(value.split(Regex("[\\r\\n]+|,\\s*(?=[A-Za-z][A-Za-z0-9+.-]*://)")))

    fun parseCsv(text: String): Triple<List<Entry>, List<String>, String> {
        val clean = text.trimStart('﻿')
        val firstLine = clean.substringBefore('\n')
        val delimiter = if (firstLine.isEmpty()) ',' else listOf(',', ';', '\t').maxBy { d -> firstLine.count { it == d } }
        val rows = readCsv(clean, delimiter)
        val header = rows.firstOrNull() ?: return Triple(emptyList(), listOf("the CSV file is empty."), "CSV")
        val norm = header.map { it.trim().lowercase(Locale.ROOT) }
        val columns = LinkedHashMap<String, Int>()
        for ((name, aliases) in CSV_ALIASES) {
            for (alias in aliases) {
                val index = norm.indexOf(alias)
                if (index >= 0 && index !in columns.values) { columns[name] = index; break }
            }
        }
        if ("password" !in columns && "notes" !in columns) {
            return Triple(emptyList(), listOf("CSV columns not recognised (${header.take(8).joinToString(", ")}). " +
                "Expected a header such as name,url,username,password."), "CSV")
        }
        val format = guessCsvFormat(norm.toSet())
        val isProton = format.startsWith("Proton")
        val extras = norm.indices.filter { norm[it].isNotEmpty() && norm[it] !in CSV_IGNORED && it !in columns.values }
        val entries = mutableListOf<Entry>()
        for (row in rows.drop(1)) {
            if (row.none { it.isNotBlank() }) continue
            fun raw(key: String): String = columns[key]?.let { if (it < row.size) row[it] else "" } ?: ""
            fun get(key: String): String = raw(key).trim()
            val typeValue = get("type")
            val itemType = CSV_TYPES[typeValue.lowercase(Locale.ROOT).replace("_", "")]
                ?: if (raw("password").isNotEmpty()) "login" else "note"
            var urls = splitUrls(get("url"))
            if (get("autofill").isNotEmpty()) {
                runCatching {
                    val auto = PyJson.json.parseToJsonElement(get("autofill")) as JsonArray
                    urls = dedupe(urls + auto.map { (it as? JsonObject)?.get("url").textOrNull() })
                }
            }
            var notes = raw("notes")
            val custom = mutableListOf<CustomField>()
            // Proton Pass CSV stores card/identity details as JSON in the note column.
            if (isProton && itemType != "login" && itemType != "note" && notes.trimStart().startsWith("{")) {
                runCatching { PyJson.json.parseToJsonElement(notes) as JsonObject }.getOrNull()?.let { details ->
                    notes = details["note"].textOrNull() ?: ""
                    custom += flattenFields(details, skip = setOf("note"))
                }
            }
            for (i in extras) if (i < row.size && row[i].isNotBlank()) custom += CustomField(header[i].trim(), row[i], isHidden(header[i]))
            val now = nowSeconds()
            val created = timestamp(JsonPrimitive(get("created"))) ?: now
            val entry = Entry(
                title = get("title"), username = get("username"), email = get("email"), password = raw("password"),
                notes = notes, totp = get("totp"), folder = get("folder"), itemType = itemType, urls = urls,
                source = format, customFields = custom, created = created,
                modified = timestamp(JsonPrimitive(get("modified"))) ?: created,
            )
            if (entry.title.isEmpty() && entry.loginName.isEmpty() && entry.password.isEmpty() && entry.urls.isEmpty() &&
                entry.notes.isEmpty()) continue
            entries += ensureTitle(entry)
        }
        val warnings = if (isProton) listOf("Proton Pass CSV exports don't include custom fields or passkeys, and don't " +
            "mark trashed items. The ZIP export (JSON) is more complete.") else emptyList()
        return Triple(entries, warnings, format)
    }

    private fun importCsv(display: String, data: ByteArray, ctx: Context) {
        val (entries, warnings, format) = parseCsv(decodeText(data))
        if (entries.isNotEmpty() || format != "CSV" || warnings.isEmpty()) add(ctx, display, format, entries, warnings)
        else ctx.result.warnings += warnings.map { "$display: $it" }
    }
}
