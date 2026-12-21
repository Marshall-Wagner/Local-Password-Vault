package com.localpasswordvault.core

import org.bouncycastle.crypto.digests.Blake2bDigest
import java.util.concurrent.Callable
import java.util.concurrent.Executors

/**
 * Argon2id (RFC 9106, version 0x13) with the lanes filled in parallel, one thread per lane.
 *
 * Gives exactly the same output as BouncyCastle and the Windows app's argon2-cffi (checked by the unit
 * tests), but BouncyCastle fills the lanes one after another and allocates an object per 1 KiB block;
 * with the vault's 4 lanes and 256 MiB this version is several times faster on a multi-core phone.
 */
object Argon2 {
    private const val BLOCK_LONGS = 128
    private const val BLOCK_BYTES = 1024
    private const val SYNC_POINTS = 4
    private const val VERSION = 0x13
    private const val TYPE_ID = 2L
    private const val ADDRESSES_IN_BLOCK = 128

    fun argon2id(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int,
        memoryKiB: Int,
        lanes: Int,
        outLength: Int,
        secret: ByteArray = ByteArray(0),
        associatedData: ByteArray = ByteArray(0),
    ): ByteArray {
        require(lanes in 1..0xFFFFFF) { "lanes out of range" }
        require(iterations >= 1) { "iterations must be at least 1" }
        require(outLength >= 4) { "output too short" }
        require(memoryKiB >= 8 * lanes) { "memory must be at least 8 KiB per lane" }

        val segmentLength = memoryKiB / (lanes * SYNC_POINTS)
        val laneLength = segmentLength * SYNC_POINTS
        val memoryBlocks = laneLength * lanes

        // H0 = Blake2b-512 over the parameters and inputs.
        val h0 = ByteArray(64)
        Blake2bDigest(512).apply {
            for (v in intArrayOf(lanes, outLength, memoryKiB, iterations, VERSION, TYPE_ID.toInt())) update(le32(v), 0, 4)
            for (input in listOf(password, salt, secret, associatedData)) {
                update(le32(input.size), 0, 4)
                update(input, 0, input.size)
            }
            doFinal(h0, 0)
        }

        val memory = Array(lanes) { LongArray(laneLength * BLOCK_LONGS) }
        for (lane in 0 until lanes) {
            for (i in 0..1) {
                val block = hPrime(BLOCK_BYTES, h0, le32(i), le32(lane))
                bytesToLongs(block, memory[lane], i * BLOCK_LONGS)
                block.fill(0)
            }
        }
        h0.fill(0)

        val ctx = Context(memory, lanes, laneLength, segmentLength, memoryBlocks, iterations)
        val threads = minOf(lanes, Runtime.getRuntime().availableProcessors().coerceAtLeast(1))
        val pool = if (threads > 1) Executors.newFixedThreadPool(threads) { r -> Thread(r, "argon2").apply { isDaemon = true } } else null
        try {
            for (pass in 0 until iterations) {
                for (slice in 0 until SYNC_POINTS) {
                    if (pool == null) {
                        for (lane in 0 until lanes) fillSegment(ctx, pass, lane, slice)
                    } else {
                        // All lanes of one slice run at once; the next slice may read blocks from any lane.
                        val tasks = (0 until lanes).map { lane -> Callable { fillSegment(ctx, pass, lane, slice) } }
                        pool.invokeAll(tasks).forEach { it.get() }
                    }
                }
            }
        } finally {
            pool?.shutdownNow()
        }

        val final = LongArray(BLOCK_LONGS)
        val last = (laneLength - 1) * BLOCK_LONGS
        for (lane in 0 until lanes) for (k in 0 until BLOCK_LONGS) final[k] = final[k] xor memory[lane][last + k]
        val finalBytes = ByteArray(BLOCK_BYTES).also { longsToBytes(final, it) }
        final.fill(0)
        return hPrime(outLength, finalBytes).also { finalBytes.fill(0) }
    }

    private class Context(
        val memory: Array<LongArray>,
        val lanes: Int,
        val laneLength: Int,
        val segmentLength: Int,
        val memoryBlocks: Int,
        val iterations: Int,
    )

    private fun fillSegment(c: Context, pass: Int, lane: Int, slice: Int) {
        val r = LongArray(BLOCK_LONGS)
        val tmp = LongArray(BLOCK_LONGS)
        val dataIndependent = pass == 0 && slice < SYNC_POINTS / 2
        var address: LongArray? = null
        var input: LongArray? = null
        var zero: LongArray? = null
        if (dataIndependent) {
            address = LongArray(BLOCK_LONGS)
            zero = LongArray(BLOCK_LONGS)
            input = LongArray(BLOCK_LONGS).apply {
                this[0] = pass.toLong(); this[1] = lane.toLong(); this[2] = slice.toLong()
                this[3] = c.memoryBlocks.toLong(); this[4] = c.iterations.toLong(); this[5] = TYPE_ID
            }
        }
        var start = 0
        if (pass == 0 && slice == 0) {
            start = 2 // the first two blocks of each lane come from H0
            if (dataIndependent) nextAddresses(address!!, input!!, zero!!, r, tmp)
        }
        val mem = c.memory[lane]
        var curr = slice * c.segmentLength + start
        var prev = if (curr == 0) c.laneLength - 1 else curr - 1
        for (i in start until c.segmentLength) {
            val pseudoRand = if (dataIndependent) {
                if (i % ADDRESSES_IN_BLOCK == 0) nextAddresses(address!!, input!!, zero!!, r, tmp)
                address!![i % ADDRESSES_IN_BLOCK]
            } else {
                mem[prev * BLOCK_LONGS]
            }
            val refLane = if (pass == 0 && slice == 0) lane else ((pseudoRand ushr 32) % c.lanes).toInt()
            val refIndex = indexAlpha(c, pass, slice, i, pseudoRand and 0xFFFFFFFFL, refLane == lane)
            fillBlock(mem, prev, c.memory[refLane], refIndex, mem, curr, pass != 0, r, tmp)
            prev = curr
            curr++
        }
    }

    private fun indexAlpha(c: Context, pass: Int, slice: Int, index: Int, j1: Long, sameLane: Boolean): Int {
        val area: Long = if (pass == 0) {
            when {
                slice == 0 -> (index - 1).toLong()
                sameLane -> (slice * c.segmentLength + index - 1).toLong()
                else -> (slice * c.segmentLength + if (index == 0) -1 else 0).toLong()
            }
        } else {
            if (sameLane) (c.laneLength - c.segmentLength + index - 1).toLong()
            else (c.laneLength - c.segmentLength + if (index == 0) -1 else 0).toLong()
        }
        var rel = (j1 * j1) ushr 32
        rel = area - 1 - ((area * rel) ushr 32)
        val startPos = if (pass != 0 && slice != SYNC_POINTS - 1) ((slice + 1) * c.segmentLength).toLong() else 0L
        return ((startPos + rel) % c.laneLength).toInt()
    }

    private fun nextAddresses(address: LongArray, input: LongArray, zero: LongArray, r: LongArray, tmp: LongArray) {
        input[6]++
        fillBlock(zero, 0, input, 0, address, 0, false, r, tmp)
        fillBlock(zero, 0, address, 0, address, 0, false, r, tmp)
    }

    /** out = G(prev, ref) (xor the old out on later passes). Blocks are 128 longs at index*128. */
    private fun fillBlock(
        prevMem: LongArray, prevIndex: Int, refMem: LongArray, refIndex: Int,
        outMem: LongArray, outIndex: Int, withXor: Boolean, r: LongArray, tmp: LongArray,
    ) {
        val p = prevIndex * BLOCK_LONGS
        val q = refIndex * BLOCK_LONGS
        val o = outIndex * BLOCK_LONGS
        for (k in 0 until BLOCK_LONGS) r[k] = refMem[q + k] xor prevMem[p + k]
        if (withXor) for (k in 0 until BLOCK_LONGS) tmp[k] = r[k] xor outMem[o + k]
        else System.arraycopy(r, 0, tmp, 0, BLOCK_LONGS)
        for (i in 0 until 8) {
            val b = 16 * i
            round(r, b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15)
        }
        for (i in 0 until 8) {
            val b = 2 * i
            round(r, b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49, b + 64, b + 65, b + 80, b + 81, b + 96, b + 97,
                  b + 112, b + 113)
        }
        for (k in 0 until BLOCK_LONGS) outMem[o + k] = tmp[k] xor r[k]
    }

    private fun fBlaMka(x: Long, y: Long): Long = x + y + 2 * (x and 0xFFFFFFFFL) * (y and 0xFFFFFFFFL)

    /** Blake2b round without message (BLAKE2_ROUND_NOMSG) on 16 words of [v]. */
    @Suppress("LocalVariableName")
    private fun round(
        v: LongArray, i0: Int, i1: Int, i2: Int, i3: Int, i4: Int, i5: Int, i6: Int, i7: Int,
        i8: Int, i9: Int, i10: Int, i11: Int, i12: Int, i13: Int, i14: Int, i15: Int,
    ) {
        var v0 = v[i0]; var v1 = v[i1]; var v2 = v[i2]; var v3 = v[i3]
        var v4 = v[i4]; var v5 = v[i5]; var v6 = v[i6]; var v7 = v[i7]
        var v8 = v[i8]; var v9 = v[i9]; var v10 = v[i10]; var v11 = v[i11]
        var v12 = v[i12]; var v13 = v[i13]; var v14 = v[i14]; var v15 = v[i15]

        // G(v0, v4, v8, v12)
        v0 = fBlaMka(v0, v4); v12 = (v12 xor v0).rotateRight(32); v8 = fBlaMka(v8, v12); v4 = (v4 xor v8).rotateRight(24)
        v0 = fBlaMka(v0, v4); v12 = (v12 xor v0).rotateRight(16); v8 = fBlaMka(v8, v12); v4 = (v4 xor v8).rotateRight(63)
        // G(v1, v5, v9, v13)
        v1 = fBlaMka(v1, v5); v13 = (v13 xor v1).rotateRight(32); v9 = fBlaMka(v9, v13); v5 = (v5 xor v9).rotateRight(24)
        v1 = fBlaMka(v1, v5); v13 = (v13 xor v1).rotateRight(16); v9 = fBlaMka(v9, v13); v5 = (v5 xor v9).rotateRight(63)
        // G(v2, v6, v10, v14)
        v2 = fBlaMka(v2, v6); v14 = (v14 xor v2).rotateRight(32); v10 = fBlaMka(v10, v14); v6 = (v6 xor v10).rotateRight(24)
        v2 = fBlaMka(v2, v6); v14 = (v14 xor v2).rotateRight(16); v10 = fBlaMka(v10, v14); v6 = (v6 xor v10).rotateRight(63)
        // G(v3, v7, v11, v15)
        v3 = fBlaMka(v3, v7); v15 = (v15 xor v3).rotateRight(32); v11 = fBlaMka(v11, v15); v7 = (v7 xor v11).rotateRight(24)
        v3 = fBlaMka(v3, v7); v15 = (v15 xor v3).rotateRight(16); v11 = fBlaMka(v11, v15); v7 = (v7 xor v11).rotateRight(63)
        // G(v0, v5, v10, v15)
        v0 = fBlaMka(v0, v5); v15 = (v15 xor v0).rotateRight(32); v10 = fBlaMka(v10, v15); v5 = (v5 xor v10).rotateRight(24)
        v0 = fBlaMka(v0, v5); v15 = (v15 xor v0).rotateRight(16); v10 = fBlaMka(v10, v15); v5 = (v5 xor v10).rotateRight(63)
        // G(v1, v6, v11, v12)
        v1 = fBlaMka(v1, v6); v12 = (v12 xor v1).rotateRight(32); v11 = fBlaMka(v11, v12); v6 = (v6 xor v11).rotateRight(24)
        v1 = fBlaMka(v1, v6); v12 = (v12 xor v1).rotateRight(16); v11 = fBlaMka(v11, v12); v6 = (v6 xor v11).rotateRight(63)
        // G(v2, v7, v8, v13)
        v2 = fBlaMka(v2, v7); v13 = (v13 xor v2).rotateRight(32); v8 = fBlaMka(v8, v13); v7 = (v7 xor v8).rotateRight(24)
        v2 = fBlaMka(v2, v7); v13 = (v13 xor v2).rotateRight(16); v8 = fBlaMka(v8, v13); v7 = (v7 xor v8).rotateRight(63)
        // G(v3, v4, v9, v14)
        v3 = fBlaMka(v3, v4); v14 = (v14 xor v3).rotateRight(32); v9 = fBlaMka(v9, v14); v4 = (v4 xor v9).rotateRight(24)
        v3 = fBlaMka(v3, v4); v14 = (v14 xor v3).rotateRight(16); v9 = fBlaMka(v9, v14); v4 = (v4 xor v9).rotateRight(63)

        v[i0] = v0; v[i1] = v1; v[i2] = v2; v[i3] = v3; v[i4] = v4; v[i5] = v5; v[i6] = v6; v[i7] = v7
        v[i8] = v8; v[i9] = v9; v[i10] = v10; v[i11] = v11; v[i12] = v12; v[i13] = v13; v[i14] = v14; v[i15] = v15
    }

    /** Variable-length Blake2b (H' in RFC 9106). */
    private fun hPrime(outLength: Int, vararg inputs: ByteArray): ByteArray {
        val out = ByteArray(outLength)
        if (outLength <= 64) {
            Blake2bDigest(outLength * 8).apply {
                update(le32(outLength), 0, 4)
                for (input in inputs) update(input, 0, input.size)
                doFinal(out, 0)
            }
            return out
        }
        var v = ByteArray(64)
        Blake2bDigest(512).apply {
            update(le32(outLength), 0, 4)
            for (input in inputs) update(input, 0, input.size)
            doFinal(v, 0)
        }
        System.arraycopy(v, 0, out, 0, 32)
        var pos = 32
        var remaining = outLength - 32
        while (remaining > 64) {
            val next = ByteArray(64)
            Blake2bDigest(512).apply { update(v, 0, 64); doFinal(next, 0) }
            v.fill(0)
            v = next
            System.arraycopy(v, 0, out, pos, 32)
            pos += 32
            remaining -= 32
        }
        val last = ByteArray(remaining)
        Blake2bDigest(remaining * 8).apply { update(v, 0, 64); doFinal(last, 0) }
        System.arraycopy(last, 0, out, pos, remaining)
        v.fill(0)
        last.fill(0)
        return out
    }

    private fun le32(v: Int) = byteArrayOf(v.toByte(), (v ushr 8).toByte(), (v ushr 16).toByte(), (v ushr 24).toByte())

    private fun bytesToLongs(src: ByteArray, dst: LongArray, offset: Int) {
        for (k in 0 until BLOCK_LONGS) {
            var x = 0L
            for (b in 7 downTo 0) x = (x shl 8) or (src[k * 8 + b].toLong() and 0xFF)
            dst[offset + k] = x
        }
    }

    private fun longsToBytes(src: LongArray, dst: ByteArray) {
        for (k in 0 until BLOCK_LONGS) {
            var x = src[k]
            for (b in 0 until 8) {
                dst[k * 8 + b] = x.toByte()
                x = x ushr 8
            }
        }
    }
}
