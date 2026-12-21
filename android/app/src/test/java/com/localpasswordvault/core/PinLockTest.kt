package com.localpasswordvault.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class PinLockTest {
    @Test fun pinRules() {
        for (bad in listOf("", "123", "1234567", "12a4", "0000", "1234", "4321", "123456", "987654", "8901")) {
            assertNotNull(bad, PinLock.pinProblem(bad))
        }
        for (good in listOf("2580", "13579", "740913")) assertNull(good, PinLock.pinProblem(good))
        assertNotNull(PinLock.pinProblem("2580", "2581"))
    }

    @Test fun unlockAndAttemptLimit() {
        val key = ByteArray(32) { it.toByte() }
        val lock = PinLock.create("2580", key)
        assertArrayEquals(key, lock.open("2580"))
        for (left in listOf(4, 3, 2, 1)) {
            val e = assertThrows(WrongPinException::class.java) { lock.open("1397") }
            assertEquals(left, e.attemptsLeft)
        }
        assertThrows(PinLockedOutException::class.java) { lock.open("1397") }
        assertThrows(PinLockedOutException::class.java) { lock.open("2580") } // master password needed now
        assertFalse(lock.isUsable)
    }

    @Test fun savedLockKeepsAttemptCount() {
        val key = ByteArray(32) { 7 }
        val lock = PinLock.create("2580", key)
        assertThrows(WrongPinException::class.java) { lock.open("1397") }
        val restored = PinLock.fromJson(lock.toJson())!!
        assertEquals(4, restored.attemptsLeft)
        assertArrayEquals(key, restored.open("2580"))
        assertFalse(lock.toJson().toString().contains("2580"))
    }

    @Test fun sealedPin() {
        val key = ByteArray(32)
        val other = ByteArray(32) { 1 }
        val s4 = PinLock.sealPin("2580", key)
        val s6 = PinLock.sealPin("740913", key)
        assertEquals(s4.str("data")!!.length, s6.str("data")!!.length) // the PIN's length isn't revealed
        assertEquals("2580", PinLock.unsealPin(s4, key))
        assertEquals("740913", PinLock.unsealPin(s6, key))
        assertNull(PinLock.unsealPin(s4, other))
        assertNull(PinLock.unsealPin(null, key))
    }

    @Test fun reopenVaultWithKey() {
        val dir = Files.createTempDirectory("pin").toFile()
        val file = File(dir, "v.lpv")
        val fast = mapOf("memory_cost" to 1024, "iterations" to 1, "lanes" to 1)
        val vault = Vault.create(file, "Correct-Horse-Battery-42", fast)
        vault.addEntry(Entry(title = "Site", password = "pw"))
        val key = vault.keyCopy()
        vault.lock()
        assertEquals(listOf("Site"), Vault.unlockWithKey(file, key).entries.map { it.title })
        val again = Vault.unlock(file, "Correct-Horse-Battery-42")
        again.changeMasterPassword("Correct-Horse-Battery-42", "Another-Long-Passphrase-77", fast)
        assertThrows(WrongPasswordException::class.java) { Vault.unlockWithKey(file, key) }
        assertTrue(dir.deleteRecursively())
    }
}
