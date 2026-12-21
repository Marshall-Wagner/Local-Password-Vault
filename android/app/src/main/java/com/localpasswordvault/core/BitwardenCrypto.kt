package com.localpasswordvault.core

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.KeyParameter
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Bitwarden "Password protected" export decryption (and encryption, for this app's own export) - same
 * steps as Bitwarden's own importer and the Windows app: PBKDF2-SHA256 or Argon2id (salt SHA-256-hashed, memory in MiB) -> HKDF-expand into an
 * AES key ("enc") and HMAC key ("mac") -> "2.iv|data|mac" strings (AES-256-CBC, HMAC-SHA256 checked first).
 */
object BitwardenCrypto {
    private class BadKey : Exception()

    private fun bounded(doc: JsonObject, key: String, low: Long, high: Long): Int {
        val value = doc.long(key)
        if (value == null || value !in low..high) {
            throw ImportFailedException("The encrypted Bitwarden export has invalid key-derivation settings.")
        }
        return value.toInt()
    }

    private fun hkdfExpand(prk: ByteArray, info: String, length: Int = 32): ByteArray {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(prk, "HmacSHA256")) }
        val out = java.io.ByteArrayOutputStream()
        var block = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            mac.update(block)
            mac.update(info.toByteArray(Charsets.UTF_8))
            mac.update(counter.toByte())
            block = mac.doFinal()
            out.write(block)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    fun keys(password: String, doc: JsonObject): Pair<ByteArray, ByteArray> {
        val salt = doc.str("salt")?.takeIf { it.isNotEmpty() }
            ?: throw ImportFailedException("The encrypted Bitwarden export is missing its salt.")
        val secret = password.toByteArray(Charsets.UTF_8)
        val kdfType = if ("kdfType" in doc) doc.long("kdfType") else 0L
        val key = when (kdfType) {
            0L -> { // PBKDF2-SHA256
                val iterations = bounded(doc, "kdfIterations", 1, 10_000_000)
                val generator = PKCS5S2ParametersGenerator(SHA256Digest())
                generator.init(secret, salt.toByteArray(Charsets.UTF_8), iterations)
                (generator.generateDerivedParameters(256) as KeyParameter).key
            }
            1L -> { // Argon2id
                val iterations = bounded(doc, "kdfIterations", 1, 100)
                val memoryMib = bounded(doc, "kdfMemory", 1, 4096)
                val lanes = bounded(doc, "kdfParallelism", 1, 64)
                Argon2.argon2id(secret, MessageDigest.getInstance("SHA-256").digest(salt.toByteArray(Charsets.UTF_8)),
                                iterations = iterations, memoryKiB = maxOf(memoryMib * 1024, 8 * lanes), lanes = lanes,
                                outLength = 32)
            }
            else -> throw ImportFailedException("This Bitwarden export uses an unknown key-derivation type.")
        }
        return hkdfExpand(key, "enc") to hkdfExpand(key, "mac")
    }

    private fun decryptString(value: String?, encKey: ByteArray, macKey: ByteArray): ByteArray {
        if (value == null || !value.startsWith("2.")) {
            throw ImportFailedException("This Bitwarden export uses an unsupported encryption type.")
        }
        val parts = value.substring(2).split("|")
        val (iv, ciphertext, tag) = try {
            require(parts.size == 3)
            parts.map { Base64.getDecoder().decode(it) }
        } catch (e: IllegalArgumentException) {
            throw ImportFailedException("The encrypted Bitwarden export is corrupted.")
        }
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(macKey, "HmacSHA256")) }
        mac.update(iv)
        mac.update(ciphertext)
        if (!MessageDigest.isEqual(mac.doFinal(), tag)) throw BadKey()
        return try {
            Cipher.getInstance("AES/CBC/PKCS5Padding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(encKey, "AES"), IvParameterSpec(iv))
                doFinal(ciphertext)
            }
        } catch (e: Exception) {
            throw ImportFailedException("The encrypted Bitwarden export is corrupted.")
        }
    }

    /** A "2.iv|data|mac" string (AES-256-CBC + HMAC-SHA256) - for this app's own exports. */
    fun encryptString(data: ByteArray, encKey: ByteArray, macKey: ByteArray): String {
        val iv = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val ciphertext = Cipher.getInstance("AES/CBC/PKCS5Padding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(encKey, "AES"), IvParameterSpec(iv))
            doFinal(data)
        }
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(macKey, "HmacSHA256")) }
        mac.update(iv)
        mac.update(ciphertext)
        val base64 = Base64.getEncoder()
        return "2." + listOf(iv, ciphertext, mac.doFinal()).joinToString("|") { base64.encodeToString(it) }
    }

    /** Decrypt a password-protected export and return the inner (unencrypted) Bitwarden JSON. */
    fun decryptExport(doc: JsonObject, password: String): JsonElement {
        val (enc, mac) = keys(password, doc)
        val data = try {
            if ("encKeyValidation_DO_NOT_EDIT" in doc) decryptString(doc.str("encKeyValidation_DO_NOT_EDIT"), enc, mac)
            decryptString(doc.str("data"), enc, mac)
        } catch (e: BadKey) {
            throw ImportFailedException("Incorrect password for the encrypted Bitwarden export.")
        }
        return try {
            PyJson.json.parseToJsonElement(data.toString(Charsets.UTF_8))
        } catch (e: Exception) {
            throw ImportFailedException("The decrypted Bitwarden export isn't valid JSON.")
        }
    }
}
