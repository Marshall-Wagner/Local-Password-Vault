package com.localpasswordvault.core

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

open class PinException(message: String) : Exception(message)
class WrongPinException(val attemptsLeft: Int) :
    PinException("Wrong PIN. $attemptsLeft attempt${if (attemptsLeft == 1) "" else "s"} left.")
class PinLockedOutException : PinException("Too many wrong PINs. Enter your master password.")

/**
 * Quick unlock with a 4-6 digit PIN - a convenience lock on top of the master password, same design as
 * the Windows app (pwvault/pinlock.py) and Bitwarden: after a master-password unlock the vault key is kept
 * encrypted with a key derived from the PIN (Argon2id); 5 wrong PINs wipe it. The PIN itself is stored only
 * sealed with the vault key, so it can be set up again after the next master-password unlock.
 */
class PinLock private constructor(
    val salt: ByteArray,
    val nonce: ByteArray,
    private var wrapped: ByteArray,
    attempts: Int,
) {
    var attemptsLeft: Int = attempts
        private set
    val isUsable: Boolean get() = attemptsLeft > 0 && wrapped.isNotEmpty()

    companion object {
        const val MIN_DIGITS = 4
        const val MAX_DIGITS = 6
        const val MAX_ATTEMPTS = 5
        /** Lighter than the vault's Argon2id (it only has to be quick), memory-hard all the same. */
        val PIN_KDF = mapOf("memory_cost" to 65_536, "iterations" to 3, "lanes" to 4)
        private val KEY_AAD = "LPV-PIN-KEY-v1".toByteArray()
        private val PIN_AAD = "LPV-PIN-v1".toByteArray()
        private const val PIN_PAD = 16
        private val random = SecureRandom()

        /** Why a PIN can't be used (null if it's fine). */
        fun pinProblem(pin: String, confirm: String? = null): String? {
            if (pin.length !in MIN_DIGITS..MAX_DIGITS || !pin.all { it in '0'..'9' }) {
                return "The PIN must be $MIN_DIGITS to $MAX_DIGITS digits."
            }
            if (pin.toSet().size == 1) return "Don't use one digit repeated (like 1111) - it's the first thing anyone tries."
            if (pin in "01234567890123456789" || pin in "98765432109876543210") {
                return "Don't use a run of digits (like 1234 or 9876) - it's the first thing anyone tries."
            }
            if (confirm != null && confirm != pin) return "The two PINs don't match."
            return null
        }

        private fun pinKey(pin: String, salt: ByteArray): ByteArray =
            Argon2.argon2id(pin.toByteArray(Charsets.US_ASCII), salt, PIN_KDF.getValue("iterations"),
                            PIN_KDF.getValue("memory_cost"), PIN_KDF.getValue("lanes"), VaultCrypto.KEY_LENGTH)

        private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
                updateAAD(aad)
            }

        fun create(pin: String, vaultKey: ByteArray): PinLock {
            val salt = ByteArray(16).also(random::nextBytes)
            val nonce = ByteArray(VaultCrypto.NONCE_LENGTH).also(random::nextBytes)
            val pk = pinKey(pin, salt)
            try {
                return PinLock(salt, nonce, gcm(Cipher.ENCRYPT_MODE, pk, nonce, KEY_AAD).doFinal(vaultKey), MAX_ATTEMPTS)
            } finally {
                pk.fill(0)
            }
        }

        /** Restore a saved lock (Android's "keep PIN after restart" option). */
        fun fromJson(o: JsonObject): PinLock? = runCatching {
            val dec = java.util.Base64.getDecoder()
            PinLock(dec.decode(o.str("salt")), dec.decode(o.str("nonce")), dec.decode(o.str("wrapped")),
                    (o.long("attempts") ?: MAX_ATTEMPTS.toLong()).toInt().coerceIn(0, MAX_ATTEMPTS))
        }.getOrNull()?.takeIf { it.isUsable }

        // ------------------------------------------------- the PIN, sealed with the vault key
        fun sealPin(pin: String, vaultKey: ByteArray): JsonObject {
            val nonce = ByteArray(VaultCrypto.NONCE_LENGTH).also(random::nextBytes)
            val padded = pin.toByteArray(Charsets.US_ASCII).copyOf(PIN_PAD) // zero-padded: hides the PIN's length
            val data = gcm(Cipher.ENCRYPT_MODE, vaultKey, nonce, PIN_AAD).doFinal(padded)
            val enc = java.util.Base64.getEncoder()
            return buildJsonObject { put("nonce", enc.encodeToString(nonce)); put("data", enc.encodeToString(data)) }
        }

        /** The PIN, or null if it can't be read with this key (e.g. the master password changed elsewhere). */
        fun unsealPin(sealed: JsonObject?, vaultKey: ByteArray): String? = runCatching {
            val dec = java.util.Base64.getDecoder()
            val nonce = dec.decode(sealed!!.str("nonce"))
            val plain = gcm(Cipher.DECRYPT_MODE, vaultKey, nonce, PIN_AAD).doFinal(dec.decode(sealed.str("data")))
            String(plain, Charsets.US_ASCII).trimEnd('\u0000')
        }.getOrNull()?.takeIf { it.length in MIN_DIGITS..MAX_DIGITS && it.all { c -> c in '0'..'9' } }
    }

    /** The vault key. Throws [WrongPinException], or [PinLockedOutException] after too many wrong PINs. */
    fun open(pin: String): ByteArray {
        if (!isUsable) throw PinLockedOutException()
        val pk = pinKey(pin, salt)
        try {
            return gcm(Cipher.DECRYPT_MODE, pk, nonce, KEY_AAD).doFinal(wrapped)
        } catch (e: AEADBadTagException) {
            attemptsLeft--
            if (attemptsLeft <= 0) {
                wipe()
                throw PinLockedOutException()
            }
            throw WrongPinException(attemptsLeft)
        } finally {
            pk.fill(0)
        }
    }

    fun wipe() {
        wrapped.fill(0)
        wrapped = ByteArray(0)
        attemptsLeft = 0
    }

    fun toJson(): JsonObject {
        val enc = java.util.Base64.getEncoder()
        return buildJsonObject {
            put("salt", enc.encodeToString(salt)); put("nonce", enc.encodeToString(nonce))
            put("wrapped", enc.encodeToString(wrapped)); put("attempts", attemptsLeft)
        }
    }
}
