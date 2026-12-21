package com.localpasswordvault.core

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.SecureRandom
import java.text.Normalizer
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

open class VaultCryptoException(message: String) : Exception(message)

/** Wrong master password - or the file was modified (both fail the same authentication check). */
class WrongPasswordException(message: String = "Incorrect master password, or the vault file has been modified") :
    VaultCryptoException(message)

class VaultFormatException(message: String) : VaultCryptoException(message)

/**
 * The vault file format - identical to the Windows app, so one vault opens on both.
 *
 * The master password is never stored. Argon2id (memory-hard) stretches it into a 256-bit key;
 * the whole vault is encrypted with AES-256-GCM and a fresh random nonce on every save; the header
 * (format id + KDF parameters + salt) is authenticated as associated data so tampering is detected.
 */
object VaultCrypto {
    const val MAGIC = "LPV1"
    const val CIPHER = "AES-256-GCM"
    const val KEY_LENGTH = 32
    const val SALT_LENGTH = 16
    const val NONCE_LENGTH = 12

    /** Same defaults as the Windows app: 256 MiB of memory, 4 passes, 4 lanes. */
    val DEFAULT_KDF = mapOf("memory_cost" to 262_144, "iterations" to 4, "lanes" to 4)

    private val LIMITS = mapOf(
        "memory_cost" to 8L..4L * 1024 * 1024, // KiB, up to 4 GiB
        "iterations" to 1L..100L,
        "lanes" to 1L..64L,
    )
    private val random = SecureRandom()

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }
    fun b64e(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    fun b64d(text: String?, what: String): ByteArray {
        if (text == null) throw VaultFormatException("Missing or invalid $what")
        return try {
            Base64.getDecoder().decode(text)
        } catch (e: IllegalArgumentException) {
            throw VaultFormatException("Invalid $what")
        }
    }

    fun normalizePassword(password: String): ByteArray =
        Normalizer.normalize(password, Normalizer.Form.NFC).toByteArray(Charsets.UTF_8)

    fun validateKdf(kdf: Any?): JsonObject {
        if (kdf !is JsonObject || kdf.str("name") != "argon2id") {
            throw VaultFormatException("Unsupported key-derivation function")
        }
        for ((name, range) in LIMITS) {
            val raw = kdf[name] as? JsonPrimitive
            val value = raw?.takeIf { !it.isString && it.content.all { c -> c.isDigit() } }?.content?.toLongOrNull()
            if (value == null || value !in range) throw VaultFormatException("Invalid Argon2id parameter: $name")
        }
        if (kdf.long("memory_cost")!! < 8 * kdf.long("lanes")!!) {
            throw VaultFormatException("Invalid Argon2id parameters: memory_cost too small for lanes")
        }
        if (b64d(kdf.str("salt"), "salt").size < SALT_LENGTH) throw VaultFormatException("Salt is too short")
        return kdf
    }

    fun newKdfParams(overrides: Map<String, Int> = emptyMap()): JsonObject {
        val values = DEFAULT_KDF + overrides
        val params = buildJsonObject {
            put("name", "argon2id")
            put("memory_cost", values.getValue("memory_cost"))
            put("iterations", values.getValue("iterations"))
            put("lanes", values.getValue("lanes"))
            put("salt", b64e(randomBytes(SALT_LENGTH)))
        }
        return validateKdf(params)
    }

    /** Argon2id(master password) -> 256-bit key. */
    fun deriveKey(password: String, kdf: JsonObject): ByteArray {
        validateKdf(kdf)
        val passwordBytes = normalizePassword(password)
        try {
            return Argon2.argon2id(passwordBytes, b64d(kdf.str("salt"), "salt"),
                                   iterations = kdf.long("iterations")!!.toInt(),
                                   memoryKiB = kdf.long("memory_cost")!!.toInt(),
                                   lanes = kdf.long("lanes")!!.toInt(), outLength = KEY_LENGTH)
        } finally {
            passwordBytes.fill(0)
        }
    }

    fun wipe(buffer: ByteArray?) {
        buffer?.fill(0)
    }

    private fun header(kdf: JsonObject) = buildJsonObject {
        put("magic", MAGIC)
        put("cipher", CIPHER)
        put("kdf", kdf)
    }

    private fun associatedData(kdf: JsonObject): ByteArray = PyJson.canonical(header(kdf)).toByteArray(Charsets.UTF_8)

    private fun cipher(mode: Int, key: ByteArray, nonce: ByteArray, kdf: JsonObject): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(associatedData(kdf))
        }

    /** Encrypt the serialized payload into the on-disk file format. */
    fun encrypt(plaintext: ByteArray, key: ByteArray, kdf: JsonObject): ByteArray {
        val nonce = randomBytes(NONCE_LENGTH)
        val ciphertext = cipher(Cipher.ENCRYPT_MODE, key, nonce, kdf).doFinal(plaintext)
        val document = buildJsonObject {
            put("magic", MAGIC)
            put("cipher", CIPHER)
            put("kdf", kdf)
            put("nonce", b64e(nonce))
            put("ciphertext", b64e(ciphertext))
        }
        return PyJson.pretty.encodeToString(JsonObject.serializer(), document).toByteArray(Charsets.UTF_8)
    }

    /** Parse and validate a vault file, returning its JSON document. */
    fun readHeader(blob: ByteArray): JsonObject {
        val document = try {
            PyJson.json.parseToJsonElement(blob.toString(Charsets.UTF_8)) as? JsonObject
        } catch (e: Exception) {
            null
        }
        if (document == null || document.str("magic") != MAGIC) {
            throw VaultFormatException("This is not a Local Password Vault file")
        }
        if (document.str("cipher") != CIPHER) throw VaultFormatException("Unsupported cipher: ${document["cipher"]}")
        validateKdf(document["kdf"])
        return document
    }

    /** Decrypt a vault file; throws [WrongPasswordException] if authentication fails. */
    fun decrypt(blob: ByteArray, key: ByteArray): ByteArray {
        val document = readHeader(blob)
        val nonce = b64d(document.str("nonce"), "nonce")
        val ciphertext = b64d(document.str("ciphertext"), "ciphertext")
        if (nonce.size != NONCE_LENGTH) throw VaultFormatException("Invalid nonce length")
        return try {
            cipher(Cipher.DECRYPT_MODE, key, nonce, document.obj("kdf")!!).doFinal(ciphertext)
        } catch (e: AEADBadTagException) {
            throw WrongPasswordException()
        }
    }
}
