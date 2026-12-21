package com.localpasswordvault.core

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.util.zip.CRC32
import java.util.zip.DeflaterOutputStream

class QrDecoderTest {
    private val link = "otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    /** Render a QR code like a web page would: dark modules on white with a margin, optionally inverted. */
    private fun render(text: String, scale: Int, invert: Boolean = false): Triple<IntArray, Int, Int> {
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0)
        val size = (matrix.width + 8) * scale
        val pixels = IntArray(size * size) { 0xFFFFFFFF.toInt() }
        for (y in 0 until size) for (x in 0 until size) {
            val mx = x / scale - 4
            val my = y / scale - 4
            val dark = mx in 0 until matrix.width && my in 0 until matrix.height && matrix.get(mx, my)
            pixels[y * size + x] = if (dark != invert) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        return Triple(pixels, size, size)
    }

    @Test fun readsTwoFactorQrCodes() {
        for (scale in listOf(3, 6, 12)) {
            val (pixels, w, h) = render(link, scale)
            assertEquals("scale $scale", link, QrDecoder.decode(pixels, w, h))
        }
        val (inverted, w, h) = render(link, 6, invert = true) // light-on-dark (dark-mode web pages)
        assertEquals(link, QrDecoder.decode(inverted, w, h))
        assertNull(QrDecoder.decode(IntArray(100 * 100) { 0xFFFFFFFF.toInt() }, 100, 100))
    }

    @Test fun readsQrCodesWithTransparentBackground() {
        val (pixels, w, h) = render(link, 6)
        val black = 0xFF000000.toInt()
        // Saved from a website: dark modules, transparent background whose hidden colour is black too.
        val dark = IntArray(pixels.size) { if (pixels[it] == black) black else 0x00000000 }
        assertEquals(link, QrDecoder.decode(dark, w, h))
        // White modules for dark pages, transparent (hidden white) around them.
        val light = IntArray(pixels.size) { if (pixels[it] == black) 0xFFFFFFFF.toInt() else 0x00FFFFFF }
        assertEquals(link, QrDecoder.decode(light, w, h))
        // Half-transparent modules still count as dark.
        val faint = IntArray(pixels.size) { if (pixels[it] == black) 0xB0000000.toInt() else 0x00000000 }
        assertEquals(link, QrDecoder.decode(faint, w, h))
    }

    @Test fun writeSampleImageForDeviceTest() {
        // A picture of a 2FA QR code (the well-known example key) to try "From screenshot" on a phone/emulator.
        val (pixels, w, h) = render(link, 10)
        val out = File("build/qr-sample/example-2fa-qr.png").apply { parentFile.mkdirs() }
        out.writeBytes(grayPng(pixels, w, h))
    }

    /** Minimal 8-bit grayscale PNG writer (no image libraries in Android unit tests). */
    private fun grayPng(pixels: IntArray, w: Int, h: Int): ByteArray {
        fun chunk(type: String, data: ByteArray): ByteArray {
            val body = type.toByteArray() + data
            val crc = CRC32().apply { update(body) }.value
            return ByteBuffer.allocate(4).putInt(data.size).array() + body + ByteBuffer.allocate(4).putInt(crc.toInt()).array()
        }
        val raw = ByteArrayOutputStream()
        for (y in 0 until h) {
            raw.write(0) // filter: none
            for (x in 0 until w) raw.write(pixels[y * w + x] and 0xFF)
        }
        val ihdr = ByteBuffer.allocate(13).putInt(w).putInt(h).put(8).put(0).put(0).put(0).put(0).array()
        val idat = ByteArrayOutputStream().also { DeflaterOutputStream(it).use { z -> z.write(raw.toByteArray()) } }.toByteArray()
        return byteArrayOf(-119, 80, 78, 71, 13, 10, 26, 10) + chunk("IHDR", ihdr) + chunk("IDAT", idat) + chunk("IEND", ByteArray(0))
    }
}
