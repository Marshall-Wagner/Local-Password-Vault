package com.localpasswordvault.core

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Random

/** The fast parallel Argon2id must give exactly the same bytes as the reference implementations. */
class Argon2Test {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private fun bouncyCastle(pw: ByteArray, salt: ByteArray, t: Int, m: Int, p: Int, len: Int,
                             secret: ByteArray = ByteArray(0), ad: ByteArray = ByteArray(0)): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(t).withMemoryAsKB(m).withParallelism(p).withSalt(salt).withSecret(secret)
            .withAdditional(ad).build()
        return ByteArray(len).also { Argon2BytesGenerator().apply { init(params) }.generateBytes(pw, it) }
    }

    @Test fun rfc9106TestVector() {
        // RFC 9106 section 5.3 (Argon2id).
        val out = Argon2.argon2id(ByteArray(32) { 1 }, ByteArray(16) { 2 }, iterations = 3, memoryKiB = 32, lanes = 4,
                                  outLength = 32, secret = ByteArray(8) { 3 }, associatedData = ByteArray(12) { 4 })
        assertEquals("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", hex(out))
    }

    @Test fun matchesBouncyCastle() {
        val rnd = Random(42)
        val cases = listOf(
            intArrayOf(1, 8, 1, 32), intArrayOf(1, 16, 2, 32), intArrayOf(2, 64, 4, 32), intArrayOf(3, 100, 3, 64),
            intArrayOf(4, 256, 4, 32), intArrayOf(1, 1024, 4, 100), intArrayOf(2, 2048, 1, 16), intArrayOf(3, 4096, 8, 32),
            intArrayOf(1, 33, 4, 4), intArrayOf(5, 512, 2, 1024),
        )
        for ((t, m, p, len) in cases.map { it.toList() }) {
            val pw = ByteArray(rnd.nextInt(40)).also(rnd::nextBytes)
            val salt = ByteArray(16).also(rnd::nextBytes)
            assertArrayEquals("t=$t m=$m p=$p len=$len", bouncyCastle(pw, salt, t, m, p, len),
                              Argon2.argon2id(pw, salt, t, m, p, len))
        }
    }

    @Test fun vaultSizedSpeed() {
        // The vault's real settings: 256 MiB, 4 passes, 4 lanes.
        val pw = "correct horse battery staple".toByteArray()
        val salt = ByteArray(16) { it.toByte() }
        val t0 = System.nanoTime()
        val fast = Argon2.argon2id(pw, salt, 4, 262_144, 4, 32)
        val t1 = System.nanoTime()
        val reference = bouncyCastle(pw, salt, 4, 262_144, 4, 32)
        val t2 = System.nanoTime()
        assertArrayEquals(reference, fast)
        println("Argon2id 256 MiB: parallel %.2f s, BouncyCastle %.2f s".format((t1 - t0) / 1e9, (t2 - t1) / 1e9))
    }
}
