package com.localpasswordvault

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A non-exportable AES key in the Android Keystore (hardware-backed on most phones). Used only for the
 * optional "PIN unlock after restarting the app": the PIN-encrypted vault key is wrapped with it, so a
 * copy of the app's files taken off the phone can't be brute-forced - the key never leaves the device.
 */
object DeviceKey {
    private const val ALIAS = "lpv_pin_unlock"
    private const val IV_LENGTH = 12

    private fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun key(create: Boolean): SecretKey? {
        (keystore().getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (!create) return null
        fun generate(lockedDevicesToo: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .apply { if (!lockedDevicesToo && Build.VERSION.SDK_INT >= 28) setUnlockedDeviceRequired(true) }
                .build()
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(spec)
                generateKey()
            }
        }
        // Usable only while the phone is unlocked, where supported.
        return runCatching { generate(false) }.getOrElse { generate(true) }
    }

    fun encrypt(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(create = true))
        return cipher.iv + cipher.doFinal(data)
    }

    fun decrypt(blob: ByteArray): ByteArray {
        val key = key(create = false) ?: throw IllegalStateException("No device key")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, IV_LENGTH))
        return cipher.doFinal(blob, IV_LENGTH, blob.size - IV_LENGTH)
    }

    fun delete() {
        runCatching { keystore().deleteEntry(ALIAS) }
    }
}
