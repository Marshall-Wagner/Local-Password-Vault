package com.localpasswordvault.core

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

const val PAYLOAD_FORMAT = "LocalPasswordVault"
const val PAYLOAD_VERSION = 1

class VaultLockedException : IllegalStateException("The vault is locked")

/**
 * An unlocked vault held in memory. Every change is saved immediately.
 * Reads and writes exactly the same file as the Windows app.
 */
class Vault private constructor(
    file: File,
    private var key: ByteArray?,
    private var kdf: JsonObject,
    payload: JsonObject,
) {
    var file: File = file
        private set
    val created: Double = payload.num("created") ?: nowSeconds()

    /** Settings shared with the Windows app (auto-lock, clipboard...). Unknown keys are preserved. */
    val settings: MutableMap<String, JsonElement> = LinkedHashMap<String, JsonElement>().apply {
        putAll(DEFAULT_SETTINGS)
        payload.obj("settings")?.let { putAll(it) }
    }

    var entries: MutableList<Entry> = payload.arr("entries")
        ?.mapNotNull { (it as? JsonObject)?.let(Entry::fromJson) }?.toMutableList() ?: mutableListOf()
        private set

    val isLocked: Boolean get() = key == null

    companion object {
        val DEFAULT_SETTINGS: Map<String, JsonElement> = mapOf(
            "auto_lock_minutes" to JsonPrimitive(5),
            "clipboard_clear_seconds" to JsonPrimitive(20),
            "lock_on_minimize" to JsonPrimitive(false),
        )

        fun create(file: File, masterPassword: String, kdfOverrides: Map<String, Int> = emptyMap()): Vault {
            if (file.exists()) throw IllegalStateException("A vault already exists at ${file.name}")
            val kdf = VaultCrypto.newKdfParams(kdfOverrides)
            val key = VaultCrypto.deriveKey(masterPassword, kdf)
            return Vault(file, key, kdf, buildJsonObject { put("created", nowSeconds()) }).also { it.save() }
        }

        fun unlock(file: File, masterPassword: String): Vault = unlockBytes(file, file.readBytes(), masterPassword)

        fun unlockBytes(file: File, blob: ByteArray, masterPassword: String): Vault {
            val document = VaultCrypto.readHeader(blob)
            return open(file, blob, document, VaultCrypto.deriveKey(masterPassword, document.obj("kdf")!!))
        }

        /** Reopen with a key kept by PIN unlock (no Argon2id). Throws WrongPasswordException if the key changed. */
        fun unlockWithKey(file: File, key: ByteArray): Vault {
            val blob = file.readBytes()
            return open(file, blob, VaultCrypto.readHeader(blob), key.copyOf())
        }

        private fun open(file: File, blob: ByteArray, document: JsonObject, key: ByteArray): Vault {
            val kdf = document.obj("kdf")!!
            val plaintext = try {
                VaultCrypto.decrypt(blob, key)
            } catch (e: VaultCryptoException) {
                VaultCrypto.wipe(key)
                throw e
            }
            val payload = try {
                PyJson.json.parseToJsonElement(plaintext.toString(Charsets.UTF_8)) as? JsonObject
            } catch (e: Exception) {
                null
            } finally {
                plaintext.fill(0)
            }
            if (payload == null || payload.str("format") != PAYLOAD_FORMAT) {
                VaultCrypto.wipe(key)
                throw VaultFormatException("Unrecognised vault contents")
            }
            if ((payload.long("version") ?: 0) > PAYLOAD_VERSION) {
                VaultCrypto.wipe(key)
                throw VaultFormatException("This vault was created by a newer version of the app")
            }
            return Vault(file, key, kdf, payload)
        }

        /** Write via a temp file + rename so a crash never leaves a half-written vault; keep `<name>.bak`. */
        fun atomicWrite(file: File, data: ByteArray) {
            file.absoluteFile.parentFile?.mkdirs()
            val tmp = File(file.path + ".tmp")
            FileOutputStream(tmp).use { out ->
                out.write(data)
                out.flush()
                out.fd.sync()
            }
            if (file.exists()) {
                Files.copy(file.toPath(), File(file.path + ".bak").toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            try {
                Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (e: AtomicMoveNotSupportedException) {
                Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        }
    }

    private fun requireKey(): ByteArray = key ?: throw VaultLockedException()

    /** A copy of the vault key (for PIN unlock); wipe it after use. */
    fun keyCopy(): ByteArray = requireKey().copyOf()

    fun save() {
        val k = requireKey()
        val payload = buildJsonObject {
            put("format", PAYLOAD_FORMAT)
            put("version", PAYLOAD_VERSION)
            put("created", created)
            put("saved", nowSeconds())
            put("settings", JsonObject(settings))
            put("entries", JsonArray(entries.map { it.toJson() }))
        }
        val plaintext = PyJson.json.encodeToString(JsonObject.serializer(), payload).toByteArray(Charsets.UTF_8)
        try {
            atomicWrite(file, VaultCrypto.encrypt(plaintext, k, kdf))
        } finally {
            plaintext.fill(0)
        }
    }

    /** Forget the key and the decrypted entries. */
    fun lock() {
        VaultCrypto.wipe(key)
        key = null
        entries = mutableListOf()
    }

    /** The encrypted file exactly as stored (Settings > "Save a copy of the vault file"). */
    fun encryptedBytes(): ByteArray {
        requireKey()
        return file.readBytes()
    }

    // ------------------------------------------------------------------ master password
    fun verifyMasterPassword(password: String): Boolean {
        val k = requireKey()
        val candidate = VaultCrypto.deriveKey(password, kdf)
        return try {
            java.security.MessageDigest.isEqual(candidate, k)
        } finally {
            VaultCrypto.wipe(candidate)
        }
    }

    fun changeMasterPassword(current: String, new: String, kdfOverrides: Map<String, Int> = emptyMap()) {
        if (!verifyMasterPassword(current)) throw WrongPasswordException("The current master password is incorrect")
        val oldKey = key
        val oldKdf = kdf
        kdf = VaultCrypto.newKdfParams(kdfOverrides) // new salt too
        key = VaultCrypto.deriveKey(new, kdf)
        try {
            save()
        } catch (e: Exception) {
            VaultCrypto.wipe(key)
            key = oldKey
            kdf = oldKdf
            throw e
        }
        VaultCrypto.wipe(oldKey)
        // The .bak file is still encrypted with the old password - replace it.
        Files.copy(file.toPath(), File(file.path + ".bak").toPath(), StandardCopyOption.REPLACE_EXISTING)
    }

    // ------------------------------------------------------------------------- entries
    private inline fun commit(mutate: () -> Unit) {
        requireKey()
        val snapshot = entries.toMutableList()
        try {
            mutate()
            save()
        } catch (e: Exception) {
            entries = snapshot
            throw e
        }
    }

    fun getEntry(id: String): Entry? = entries.firstOrNull { it.id == id }

    fun addEntry(entry: Entry) = commit { entries.add(entry) }

    fun updateEntry(entry: Entry) = commit {
        val index = entries.indexOfFirst { it.id == entry.id }
        if (index < 0) throw NoSuchElementException(entry.id)
        entries[index] = entry.touched()
    }

    fun deleteEntry(id: String) = commit { entries.removeAll { it.id == id } }

    fun countDuplicates(incoming: List<Entry>): Int {
        val existing = entries.map { it.fingerprint() }.toHashSet()
        return incoming.count { it.fingerprint() in existing }
    }

    /** Bulk add (used by import). Returns (added, skipped duplicates). */
    fun addEntries(incoming: List<Entry>, skipDuplicates: Boolean = true): Pair<Int, Int> {
        val seen = entries.map { it.fingerprint() }.toHashSet()
        val toAdd = mutableListOf<Entry>()
        var skipped = 0
        for (entry in incoming) {
            val fp = entry.fingerprint()
            if (skipDuplicates && fp in seen) {
                skipped++
                continue
            }
            seen.add(fp)
            toAdd.add(entry)
        }
        if (toAdd.isNotEmpty()) commit { entries.addAll(toAdd) }
        return toAdd.size to skipped
    }

    fun folders(): List<String> = entries.map { it.folder }.filter { it.isNotEmpty() }.distinct()
        .sortedWith(String.CASE_INSENSITIVE_ORDER)

    fun settingInt(key: String, default: Int): Int =
        (settings[key] as? JsonPrimitive)?.content?.toDoubleOrNull()?.toInt() ?: default

    fun settingBool(key: String, default: Boolean): Boolean =
        (settings[key] as? JsonPrimitive)?.content?.toBooleanStrictOrNull() ?: default
}
