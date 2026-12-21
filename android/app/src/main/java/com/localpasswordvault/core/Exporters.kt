package com.localpasswordvault.core

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.math.floor

/**
 * Exports - the same formats as the Windows app (pwvault/exporters.py); all can be imported again by this
 * app on Android and Windows:
 * - plain CSV and JSON;
 * - "Encrypted .json (for Bitwarden)": Bitwarden's password-protected export (Argon2id, AES-256-CBC +
 *   HMAC-SHA256), keeping folders, notes, extra fields, 2FA keys, web addresses and password history;
 * - "PGP .zip (for Proton Pass)": Proton Pass's encrypted export (`Proton Pass/data.pgp` in a ZIP), an
 *   OpenPGP message any PGP program can open too. No password history; cards and identities become notes.
 */
object Exporters {
    const val EXPORT_FORMAT = "LocalPasswordVault-export"
    val CSV_HEADER = listOf("name", "url", "username", "email", "password", "note", "totp", "folder", "type")

    /** Bitwarden's own Argon2id defaults (memory in MiB), as in its password-protected exports. */
    val BITWARDEN_KDF = mapOf("kdfType" to 1, "kdfIterations" to 3, "kdfMemory" to 64, "kdfParallelism" to 4)
    private val BITWARDEN_TYPES = mapOf("login" to 1, "note" to 2, "card" to 3, "identity" to 4)
    private val BITWARDEN_CARD_KEYS = listOf("cardholderName", "brand", "number", "expMonth", "expYear", "code")
    private val BITWARDEN_IDENTITY_KEYS = listOf("title", "firstName", "middleName", "lastName", "address1",
        "address2", "address3", "city", "state", "postalCode", "country", "company", "email", "phone", "ssn",
        "username", "passportNumber", "licenseNumber")

    const val PROTON_VERSION = "1.30.0" // a Proton Pass export format version (1.18.0+: separate email and username)
    const val PROTON_DATA_PATH = "Proton Pass/data.pgp"
    const val PROTON_NO_FOLDER_VAULT = "Local Password Vault"
    const val PROTON_NO_FOLDER_DESCRIPTION = "Items without a folder, exported from Local Password Vault"
    private const val TRASH_SUFFIX = " (Trash)" // how Proton Pass's trashed items are filed when imported
    private const val S2K_COUNT_BYTE = 0xff // 65,011,712 bytes hashed per key, as Proton Pass uses

    private fun csvField(value: String): String {
        val needsQuotes = value.any { it == ',' || it == '"' || it == '\n' || it == '\r' }
        return if (needsQuotes) "\"" + value.replace("\"", "\"\"") + "\"" else value
    }

    /** Widely understood columns (name, url, username, email, password, note, totp, folder, type). */
    fun toCsv(entries: List<Entry>): String = buildString {
        append(CSV_HEADER.joinToString(",")).append("\r\n")
        for (e in entries) {
            val row = listOf(e.title, e.urls.joinToString(", "), e.username, e.email, e.password, e.notes, e.totp,
                             e.folder, e.itemType)
            append(row.joinToString(",") { csvField(it) }).append("\r\n")
        }
    }

    /** Everything, including custom fields and password history. */
    fun toJson(entries: List<Entry>): String {
        val doc = buildJsonObject {
            put("format", EXPORT_FORMAT)
            put("version", 1)
            put("exported", nowSeconds())
            put("entries", JsonArray(entries.map { it.toJson() }))
        }
        return PyJson.pretty.encodeToString(JsonObject.serializer(), doc)
    }

    // ------------------------------------------------------------------ shared helpers
    /** A stable id made from a name (Python: uuid.UUID(bytes=md5(...), version=3)), so both apps export the same. */
    private fun nameUuid(text: String): String = UUID.nameUUIDFromBytes(text.toByteArray(Charsets.UTF_8)).toString()

    private val ISO_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).withZone(ZoneOffset.UTC)

    /** "2023-11-14T22:13:20.500Z", the way Bitwarden writes dates (whole milliseconds). */
    private fun isoTime(seconds: Double): String = ISO_TIME.format(Instant.ofEpochMilli(floor(seconds * 1000).toLong()))

    /** Logins, and other items that carry login details (an alias's address, a Wi-Fi password...). */
    fun isLogin(e: Entry): Boolean = e.itemType == "login" || (e.itemType in setOf("alias", "other") &&
        (e.password.isNotEmpty() || e.username.isNotEmpty() || e.email.isNotEmpty() || e.urls.isNotEmpty() || e.totp.isNotEmpty()))

    /** The login details of an item exported as a note, card or identity, as fields. */
    fun loginDetailsAsFields(e: Entry): List<CustomField> =
        (listOf(CustomField("Username", e.username), CustomField("Email", e.email), CustomField("Password", e.password, true)) +
            e.urls.map { CustomField("URL", it) } + CustomField("2FA", e.totp, true)).filter { it.value.isNotEmpty() }

    private const val UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    private const val HEX = "0123456789ABCDEF"

    /** Percent-encode everything but unreserved characters (Python: urllib.parse.quote(text, safe="")). */
    private fun percent(text: String): String = buildString {
        for (byte in text.toByteArray(Charsets.UTF_8)) {
            val b = byte.toInt() and 0xff
            if (b < 128 && b.toChar() in UNRESERVED) append(b.toChar()) else append('%').append(HEX[b shr 4]).append(HEX[b and 15])
        }
    }

    /** The 2FA value as an otpauth:// link (Proton Pass stores links, not bare keys). */
    fun otpauth(e: Entry): String {
        val value = e.totp.trim()
        val lower = value.lowercase(Locale.ROOT)
        if (value.isEmpty() || lower.startsWith("otpauth://") || lower.startsWith("steam://")) return value
        val secret = value.filter { it !in " -\t\r\n" }.uppercase(Locale.ROOT).trimEnd('=')
        return "otpauth://totp/${percent(e.title.ifEmpty { "2FA" })}?secret=$secret"
    }

    // ------------------------------------------------------------------------ Bitwarden
    /** Bitwarden's (unencrypted) JSON export document. */
    fun toBitwarden(entries: List<Entry>): JsonObject {
        val folderIds = LinkedHashMap<String, String>()
        for (e in entries) if (e.folder.isNotEmpty() && e.folder !in folderIds) folderIds[e.folder] = nameUuid("folder:" + e.folder)
        val items = entries.map { e ->
            val login = isLogin(e)
            val kind = if (login) 1 else BITWARDEN_TYPES[e.itemType] ?: 2
            val fields = mutableListOf<CustomField>()
            if (login && e.username.isNotEmpty() && e.email.isNotEmpty()) {
                fields += CustomField("Email", e.email) // a Bitwarden login has only one username box
            } else if (!login) {
                fields += loginDetailsAsFields(e)
            }
            fields += e.customFields
            val history = e.passwordHistory.filter { it.password.isNotEmpty() }.map {
                buildJsonObject {
                    put("lastUsedDate", isoTime(if (it.retired != 0.0) it.retired else e.modified))
                    put("password", it.password)
                }
            }
            buildJsonObject {
                put("id", nameUuid("item:" + e.id))
                put("organizationId", JsonNull)
                put("folderId", folderIds[e.folder])
                put("type", kind)
                put("reprompt", 0)
                put("name", e.title)
                put("notes", e.notes.ifEmpty { null })
                put("favorite", false)
                put("fields", JsonArray(fields.map {
                    buildJsonObject {
                        put("name", it.name)
                        put("value", it.value)
                        put("type", if (it.hidden) 1 else 0)
                        put("linkedId", JsonNull)
                    }
                }))
                put("passwordHistory", if (history.isEmpty()) JsonNull else JsonArray(history))
                put("revisionDate", isoTime(e.modified))
                put("creationDate", isoTime(e.created))
                put("deletedDate", JsonNull)
                put("collectionIds", JsonNull)
                when (kind) {
                    1 -> put("login", buildJsonObject {
                        put("uris", JsonArray(e.urls.map { buildJsonObject { put("match", JsonNull); put("uri", it) } }))
                        put("username", e.username.ifEmpty { e.email }.ifEmpty { null })
                        put("password", e.password.ifEmpty { null })
                        put("totp", e.totp.ifEmpty { null })
                        put("fido2Credentials", JsonArray(emptyList()))
                    })
                    2 -> put("secureNote", buildJsonObject { put("type", 0) })
                    3 -> put("card", JsonObject(BITWARDEN_CARD_KEYS.associateWith { JsonNull }))
                    else -> put("identity", JsonObject(BITWARDEN_IDENTITY_KEYS.associateWith { JsonNull }))
                }
            }
        }
        return buildJsonObject {
            put("encrypted", false)
            put("folders", JsonArray(folderIds.map { (name, id) -> buildJsonObject { put("id", id); put("name", name) } }))
            put("items", JsonArray(items))
        }
    }

    /** Bitwarden's "password protected" export (what Bitwarden's own "Encrypted .json" export makes). */
    fun toBitwardenEncrypted(entries: List<Entry>, password: String, kdf: Map<String, Int> = BITWARDEN_KDF): String {
        val salt = Base64.getEncoder().encodeToString(ByteArray(16).also { SecureRandom().nextBytes(it) })
        val settings = buildJsonObject {
            put("encrypted", true)
            put("passwordProtected", true)
            put("salt", salt)
            for ((key, value) in kdf) put(key, value)
        }
        val (enc, mac) = BitwardenCrypto.keys(password, settings)
        try {
            val inner = PyJson.pretty.encodeToString(JsonObject.serializer(), toBitwarden(entries)).toByteArray(Charsets.UTF_8)
            val doc = JsonObject(settings + mapOf(
                "encKeyValidation_DO_NOT_EDIT" to JsonPrimitive(
                    BitwardenCrypto.encryptString(UUID.randomUUID().toString().toByteArray(Charsets.US_ASCII), enc, mac)),
                "data" to JsonPrimitive(BitwardenCrypto.encryptString(inner, enc, mac)),
            ))
            return PyJson.pretty.encodeToString(JsonObject.serializer(), doc)
        } finally {
            enc.fill(0)
            mac.fill(0)
        }
    }

    // ---------------------------------------------------------------------- Proton Pass
    private fun protonField(field: CustomField) = buildJsonObject {
        put("fieldName", field.name)
        put("type", if (field.hidden) "hidden" else "text")
        put("data", buildJsonObject { put("content", field.value) })
    }

    private fun protonItem(e: Entry, shareId: String, trashed: Boolean): JsonObject {
        val extra = mutableListOf<JsonObject>()
        val kind: String
        val content: JsonObject
        if (isLogin(e)) {
            kind = "login"
            content = buildJsonObject {
                put("itemEmail", e.email)
                put("itemUsername", e.username)
                put("password", e.password)
                put("urls", JsonArray(e.urls.map { JsonPrimitive(it) }))
                put("autofillUrls", JsonArray(e.urls.map { buildJsonObject { put("url", it); put("mode", 0) } })) // 0 = default
                put("totpUri", otpauth(e))
                put("passkeys", JsonArray(emptyList()))
            }
        } else { // notes - and cards, identities: Proton's forms for those differ too much to fill safely
            kind = "note"
            content = JsonObject(emptyMap())
            extra += loginDetailsAsFields(e).map { protonField(it) }
        }
        extra += e.customFields.map { protonField(it) }
        return buildJsonObject {
            put("itemId", nameUuid("item:" + e.id))
            put("shareId", shareId)
            put("state", if (trashed) 2 else 1)
            put("aliasEmail", JsonNull)
            put("createTime", floor(e.created).toLong())
            put("modifyTime", floor(e.modified).toLong())
            put("pinned", false)
            put("data", buildJsonObject {
                put("metadata", buildJsonObject {
                    put("name", e.title)
                    put("note", e.notes)
                    put("itemUuid", nameUuid("uuid:" + e.id).take(8))
                })
                put("extraFields", JsonArray(extra))
                put("type", kind)
                put("content", content)
            })
        }
    }

    /** Proton Pass's export document (data.json): one vault per folder. */
    fun toProton(entries: List<Entry>): JsonObject {
        val vaults = LinkedHashMap<String, Pair<String, MutableList<JsonObject>>>() // share id -> folder, items
        for (e in entries) {
            var folder = e.folder
            var trashed = false
            if (folder.endsWith(TRASH_SUFFIX) && folder.length > TRASH_SUFFIX.length) {
                folder = folder.dropLast(TRASH_SUFFIX.length)
                trashed = true
            }
            val shareId = nameUuid("vault:$folder")
            vaults.getOrPut(shareId) { folder to mutableListOf() }.second += protonItem(e, shareId, trashed)
        }
        return buildJsonObject {
            put("version", PROTON_VERSION)
            put("vaults", buildJsonObject {
                for ((shareId, vault) in vaults) {
                    val (folder, items) = vault
                    put(shareId, buildJsonObject {
                        put("name", folder.ifEmpty { PROTON_NO_FOLDER_VAULT })
                        put("description", if (folder.isEmpty()) PROTON_NO_FOLDER_DESCRIPTION else "")
                        put("display", buildJsonObject { put("color", 0); put("icon", 0) })
                        put("items", JsonArray(items))
                    })
                }
            })
        }
    }

    /** A passphrase-protected OpenPGP message, as Proton Pass makes its exports: ASCII armor, AES-256,
     *  iterated + salted SHA-256 at its strongest setting, integrity-protected. */
    fun pgpEncrypt(data: ByteArray, passphrase: String): ByteArray {
        val out = ByteArrayOutputStream()
        // No "Version: BCPG ..." header; with the armor checksum, as Proton Pass writes it.
        val armor = ArmoredOutputStream.builder().clearHeaders().enableCRC(true).build(out)
        val generator = PGPEncryptedDataGenerator(
            BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(true).setSecureRandom(SecureRandom()))
        val secret = passphrase.toCharArray()
        try {
            generator.addMethod(BcPBEKeyEncryptionMethodGenerator(
                secret, BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA256), S2K_COUNT_BYTE))
            generator.open(armor, ByteArray(1 shl 16)).use { encrypted ->
                PGPLiteralDataGenerator().open(encrypted, PGPLiteralData.BINARY, "", data.size.toLong(), Date()).use {
                    it.write(data)
                }
            }
        } finally {
            secret.fill('\u0000')
        }
        armor.close()
        return out.toByteArray()
    }

    /** Proton Pass's PGP-encrypted export: a ZIP holding `Proton Pass/data.pgp`. */
    fun toProtonPgpZip(entries: List<Entry>, passphrase: String): ByteArray {
        val data = PyJson.json.encodeToString(JsonObject.serializer(), toProton(entries)).toByteArray(Charsets.UTF_8)
        val armored = pgpEncrypt(data, passphrase)
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            val entry = ZipEntry(PROTON_DATA_PATH).apply { // stored, as Proton Pass does
                method = ZipEntry.STORED
                size = armored.size.toLong()
                compressedSize = armored.size.toLong()
                crc = CRC32().apply { update(armored) }.value
            }
            zip.putNextEntry(entry)
            zip.write(armored)
            zip.closeEntry()
        }
        return out.toByteArray()
    }
}
