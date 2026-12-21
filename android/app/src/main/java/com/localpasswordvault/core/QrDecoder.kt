package com.localpasswordvault.core

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.NotFoundException
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/** Finds a QR code in an image (ARGB pixels) - used to read 2FA setup codes. Works offline. */
object QrDecoder {
    private val HINTS = mapOf(
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
    )

    fun decode(pixels: IntArray, width: Int, height: Int): String? {
        // QR codes saved from websites often have a transparent background, whose hidden colour (usually black)
        // means nothing - so lay the picture on white (dark modules), then on black (light modules), as the
        // Windows app does (pwvault/qrscan.py).
        val variants = if (pixels.any { (it ushr 24) != 0xFF }) {
            listOf(onBackground(pixels, 0xFF), onBackground(pixels, 0x00))
        } else {
            listOf(pixels)
        }
        for (variant in variants) decodeOpaque(variant, width, height)?.let { return it }
        return null
    }

    /** Each pixel blended over a grey [level] (0xFF white, 0x00 black). [pixels] are ARGB colours as
     * Bitmap.getPixels gives them (not premultiplied). */
    private fun onBackground(pixels: IntArray, level: Int): IntArray = IntArray(pixels.size) { i ->
        val p = pixels[i]
        val alpha = p ushr 24
        fun blend(channel: Int) = (channel * alpha + level * (255 - alpha) + 127) / 255
        (0xFF shl 24) or (blend((p shr 16) and 0xFF) shl 16) or (blend((p shr 8) and 0xFF) shl 8) or blend(p and 0xFF)
    }

    private fun decodeOpaque(pixels: IntArray, width: Int, height: Int): String? {
        val source: LuminanceSource = RGBLuminanceSource(width, height, pixels)
        // Photos of screens decode best with the hybrid binarizer; flat screenshots sometimes need the global one.
        for (bitmap in listOf(BinaryBitmap(HybridBinarizer(source)), BinaryBitmap(GlobalHistogramBinarizer(source)),
                              BinaryBitmap(HybridBinarizer(source.invert())))) {
            try {
                return QRCodeReader().decode(bitmap, HINTS).text
            } catch (e: NotFoundException) {
                continue
            } catch (e: ReaderException) {
                continue
            }
        }
        return null
    }
}
