package com.localpasswordvault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.localpasswordvault.core.CrackTime
import com.localpasswordvault.core.PinLock
import com.localpasswordvault.core.PinLockedOutException
import com.localpasswordvault.core.PyJson
import com.localpasswordvault.core.Vault
import com.localpasswordvault.core.VaultLockedException
import com.localpasswordvault.core.WrongPasswordException
import com.localpasswordvault.core.WrongPinException
import com.localpasswordvault.ui.theme.Appearance
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.File

/**
 * Process-wide state shared by the app screens and the autofill service:
 * the unlocked vault (if any), auto-lock, clipboard clearing and phone-only preferences.
 */
object Session {
    lateinit var context: Context
        private set

    /** The unlocked vault, or null when locked. Compose screens recompose when it changes. */
    var vault by mutableStateOf<Vault?>(null)
        private set

    /** Bumped after every change to the vault so lists recompose (entries are a plain list). */
    var revision by mutableIntStateOf(0)
        private set

    /** One-line messages shown at the bottom of the screen. */
    var message by mutableStateOf<String?>(null)

    var appearance by mutableStateOf(Appearance())
        private set

    var blockScreenshots by mutableStateOf(true)
        private set

    /** After autofill fills a login whose item has a 2FA key, copy the current code (to paste on the next page). */
    var autoCopyTotp by mutableStateOf(true)
        private set

    /** Quick unlock: the vault key encrypted with the PIN (see core/PinLock.kt). Null = master password needed. */
    var pinLock by mutableStateOf<PinLock?>(null)
        private set

    /** Optional: keep PIN unlock working after the app restarts (wrapped with the Keystore [DeviceKey]). */
    var pinAfterRestart by mutableStateOf(false)
        private set

    /** Set while a file picker (or another app we started) is in front, so "lock when leaving" doesn't fire. */
    @Volatile var expectingExternalActivity = false

    private val handler = Handler(Looper.getMainLooper())
    private var lastActivity = SystemClock.elapsedRealtime()
    private const val PREFS = "local_password_vault"

    val vaultFile: File get() = File(context.filesDir, "vault/vault.lpv")
    fun vaultExists(): Boolean = vaultFile.exists()

    fun init(appContext: Context) {
        context = appContext
        val prefs = prefs()
        appearance = Appearance.fromJson(readJson(prefs.getString("appearance", null)) as? JsonObject)
        blockScreenshots = prefs.getBoolean("block_screenshots", !BuildConfig.DEBUG)
        autoCopyTotp = prefs.getBoolean("auto_copy_totp", true)
        pinAfterRestart = prefs.getBoolean("pin_after_restart", false)
        pinEnabled = prefs.contains("pin_sealed")
        if (pinAfterRestart && vaultExists()) loadSavedPinLock()
        CrackTime.setCustomHardware(readJson(prefs.getString("custom_hardware", null)) as? JsonArray)
        handler.post(autoLockCheck)
    }

    private fun prefs() = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun readJson(text: String?) = text?.let { runCatching { PyJson.json.parseToJsonElement(it) }.getOrNull() }

    fun prefString(key: String): String? = prefs().getString(key, null)
    fun setPrefString(key: String, value: String) = prefs().edit().putString(key, value).apply()

    fun updateAppearance(a: Appearance) {
        appearance = a
        prefs().edit().putString("appearance", a.toJson().toString()).apply()
    }

    fun updateBlockScreenshots(on: Boolean) {
        blockScreenshots = on
        prefs().edit().putBoolean("block_screenshots", on).apply()
    }

    fun updateAutoCopyTotp(on: Boolean) {
        autoCopyTotp = on
        prefs().edit().putBoolean("auto_copy_totp", on).apply()
    }

    fun saveCustomHardware() {
        prefs().edit().putString("custom_hardware", CrackTime.customHardwareJson().toString()).apply()
    }

    // ------------------------------------------------------------------ vault lifecycle
    /** [armPin]: after a master-password unlock, get PIN unlock ready again (not needed after a PIN unlock). */
    fun opened(v: Vault, armPin: Boolean = true) {
        vault?.takeIf { it !== v }?.lock()
        vault = v
        if (armPin) armPin(v)
        touch()
        changed()
    }

    // ----------------------------------------------------------------------- PIN unlock
    private val b64e = java.util.Base64.getEncoder()
    private val b64d = java.util.Base64.getDecoder()

    /** A PIN is set for this phone's vault (it works once the master password has been entered). */
    var pinEnabled by mutableStateOf(false)
        private set

    private fun sealedPin(): JsonObject? = readJson(prefs().getString("pin_sealed", null)) as? JsonObject

    /** Get PIN unlock ready after a master-password unlock (runs Argon2id if a PIN is set - call off the main thread). */
    fun armPin(v: Vault) {
        val sealed = sealedPin()
        if (sealed == null) {
            forgetPinSession()
            return
        }
        val key = v.keyCopy()
        try {
            val pin = PinLock.unsealPin(sealed, key)
            if (pin == null) { // sealed with an older key: the master password was changed elsewhere
                disablePin()
                message = "PIN unlock was turned off because the master password changed. Set the PIN again in Settings."
                return
            }
            replacePinLock(PinLock.create(pin, key))
        } finally {
            key.fill(0)
        }
    }

    /**
     * Turn on (or change) the PIN. Runs Argon2id - call off the main thread.
     * Returns null on success, otherwise the reason the PIN was not changed (the old PIN stays armed).
     * The sealed copy is written before the lock is armed, so a failure part-way cannot leave the
     * phone with a PIN that does not survive the next restart.
     */
    fun setPin(pin: String): String? {
        val v = vault ?: return "The vault is locked."
        val key = v.keyCopy()
        try {
            val sealed = PinLock.sealPin(pin, key).toString()
            val lock = PinLock.create(pin, key)
            prefs().edit().putString("pin_sealed", sealed).apply()
            pinEnabled = true
            replacePinLock(lock)
            return null
        } catch (e: Exception) {
            return "The PIN could not be saved: ${e.message}"
        } finally {
            key.fill(0)
        }
    }

    fun disablePin() {
        prefs().edit().remove("pin_sealed").remove("pin_saved_lock").apply()
        pinEnabled = false
        forgetPinSession()
        DeviceKey.delete()
    }

    fun updatePinAfterRestart(on: Boolean) {
        pinAfterRestart = on
        prefs().edit().putBoolean("pin_after_restart", on).apply()
        savePinLock()
        if (!on) DeviceKey.delete()
    }

    private fun replacePinLock(lock: PinLock) {
        pinLock?.wipe()
        pinLock = lock
        savePinLock()
    }

    fun forgetPinSession() {
        pinLock?.wipe()
        pinLock = null
        prefs().edit().remove("pin_saved_lock").apply()
    }

    /** "After restart" mode: keep the PIN lock (and its attempt count) wrapped with the Keystore key. */
    private fun savePinLock() {
        val lock = pinLock
        if (!pinAfterRestart || lock == null || !lock.isUsable) {
            prefs().edit().remove("pin_saved_lock").apply()
            return
        }
        runCatching { b64e.encodeToString(DeviceKey.encrypt(lock.toJson().toString().toByteArray())) }
            .onSuccess { prefs().edit().putString("pin_saved_lock", it).apply() }
            .onFailure { prefs().edit().remove("pin_saved_lock").apply() }
    }

    private fun loadSavedPinLock() {
        val saved = prefs().getString("pin_saved_lock", null) ?: return
        pinLock = runCatching {
            PinLock.fromJson(PyJson.json.parseToJsonElement(String(DeviceKey.decrypt(b64d.decode(saved)))) as JsonObject)
        }.getOrNull()
        if (pinLock == null) prefs().edit().remove("pin_saved_lock").apply()
    }

    /**
     * Open the vault with the PIN. Runs Argon2id - call off the main thread.
     * Throws WrongPinException / PinLockedOutException, or WrongPasswordException if the vault's key changed.
     */
    fun unlockWithPin(pin: String): Vault {
        val lock = pinLock ?: throw PinLockedOutException()
        val key = try {
            lock.open(pin)
        } catch (e: PinLockedOutException) {
            forgetPinSession()
            throw e
        } catch (e: WrongPinException) {
            savePinLock() // remember the attempt count across restarts too
            throw e
        }
        try {
            return Vault.unlockWithKey(vaultFile, key)
        } catch (e: WrongPasswordException) {
            forgetPinSession()
            throw e
        } finally {
            key.fill(0)
        }
    }

    /**
     * Change the master password and keep PIN unlock working (the PIN is resealed with the new key).
     * Throws VaultLockedException when locked, WrongPasswordException for a wrong current password. Returns
     * null when all is done, or a warning when the new password is saved but the PIN couldn't be kept.
     */
    fun changeMasterPassword(current: String, new: String): String? {
        val v = vault ?: throw VaultLockedException()
        val oldKey = v.keyCopy()
        val pin = sealedPin()?.let { PinLock.unsealPin(it, oldKey) }
        oldKey.fill(0)
        v.changeMasterPassword(current, new)
        if (pin != null) {
            val problem = setPin(pin) ?: return null
            disablePin() // the old PIN can't open the re-encrypted vault any more
            return "The master password was changed, but the PIN couldn't be kept ($problem). Set a PIN again in Settings."
        }
        if (pinEnabled) disablePin()
        return null
    }

    fun lock() {
        val v = vault ?: return
        v.lock()
        vault = null
        // The PIN lock stays: it's what unlocks the vault again with the PIN after it locks (it holds the vault
        // key only wrapped with the PIN, and wipes itself after 5 wrong PINs).
        changed()
        Nav.reset(Screen.Start)
    }

    /** Call after changing the vault (entries or settings) so screens refresh. */
    fun changed() {
        revision++
    }

    /** Run a change and save; returns an error message instead of throwing. */
    fun mutate(block: (Vault) -> Unit): String? {
        val v = vault ?: return "The vault is locked."
        return try {
            block(v)
            null
        } catch (e: Exception) {
            "Could not save the vault: ${e.message ?: e.javaClass.simpleName}"
        } finally {
            changed()
        }
    }

    fun setSetting(key: String, value: JsonPrimitive): String? = mutate { v ->
        val old = v.settings[key]
        v.settings[key] = value
        try {
            v.save()
        } catch (e: Exception) {
            if (old != null) v.settings[key] = old else v.settings.remove(key)
            throw e
        }
    }

    // ------------------------------------------------------------------------ auto-lock
    fun touch() {
        lastActivity = SystemClock.elapsedRealtime()
    }

    private val autoLockCheck = object : Runnable {
        override fun run() {
            val v = vault
            if (v != null) {
                val minutes = v.settingInt("auto_lock_minutes", 5)
                if (minutes > 0 && SystemClock.elapsedRealtime() - lastActivity > minutes * 60_000L) {
                    lock()
                    message = "Locked after $minutes minute${if (minutes == 1) "" else "s"} without use."
                }
            }
            handler.postDelayed(this, 10_000)
        }
    }

    /** The whole app went to the background. */
    fun onAppHidden() {
        val v = vault ?: return
        if (!expectingExternalActivity && v.settingBool("lock_on_minimize", false)) lock()
    }

    // ------------------------------------------------------------------------ clipboard
    private var copyGeneration = 0

    fun clipboardSeconds(): Int = vault?.settingInt("clipboard_clear_seconds", 20) ?: 20

    /** Copy text; secrets are marked sensitive (hidden from clipboard previews) and cleared after a while. */
    fun copy(text: String, what: String, secret: Boolean = true) {
        val cm = context.getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText("Local Password Vault", text)
        if (secret) {
            clip.description.extras = PersistableBundle().apply {
                val key = if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE
                else "android.content.extra.IS_SENSITIVE"
                putBoolean(key, true)
            }
        }
        cm.setPrimaryClip(clip)
        val generation = ++copyGeneration
        val seconds = clipboardSeconds()
        if (secret && seconds > 0) {
            handler.postDelayed({ clearClipboard(generation, text) }, seconds * 1000L)
            message = "$what copied - the clipboard clears in $seconds s."
        } else {
            message = "$what copied."
        }
    }

    private fun clearClipboard(generation: Int, text: String) {
        if (generation != copyGeneration) return // something newer was copied by us
        val cm = context.getSystemService(ClipboardManager::class.java) ?: return
        // In the background Android may not let us read the clipboard; then clear it anyway.
        val current = runCatching { cm.primaryClip?.getItemAt(0)?.text?.toString() }.getOrNull()
        if (current != null && current != text) return // the user copied something else since
        runCatching {
            if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip() else cm.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}
