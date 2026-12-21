package com.localpasswordvault.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import com.localpasswordvault.Session
import com.localpasswordvault.core.QrDecoder
import com.localpasswordvault.core.Totp
import com.localpasswordvault.core.TotpException
import com.localpasswordvault.ui.theme.MonoFamily
import com.localpasswordvault.ui.theme.Tones
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/** Current time in seconds, updated just after every whole second while on screen. */
@Composable
fun rememberNowSeconds(): Double {
    var now by remember { mutableDoubleStateOf(System.currentTimeMillis() / 1000.0) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1005 - System.currentTimeMillis() % 1000)
            now = System.currentTimeMillis() / 1000.0
        }
    }
    return now
}

/** Live 2FA code with countdown and Copy, plus the (hidden) key itself. */
@Composable
fun TotpSection(totpText: String) {
    val now = rememberNowSeconds()
    val params = remember(totpText) { runCatching { Totp.parse(totpText) } }
    Section("2FA code") {
        params.onFailure {
            Toned("Can't make codes: ${it.message}", "warning")
        }.onSuccess { p ->
            val current = Totp.current(totpText, now)
            val urgent = current.secondsLeft <= 5
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(Totp.format(current.code), style = MaterialTheme.typography.headlineMedium, fontFamily = MonoFamily,
                         fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary)
                    Text("Changes in ${current.secondsLeft} s", color = if (urgent) Tones.of("warning") else Tones.muted,
                         style = MaterialTheme.typography.labelMedium)
                }
                CircularProgressIndicator(progress = { current.secondsLeft.toFloat() / current.period },
                                          modifier = Modifier.size(28.dp), strokeWidth = 3.dp,
                                          color = if (urgent) Tones.of("warning") else MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(8.dp))
                IconButton(onClick = { Session.copy(Totp.current(totpText).code, "2FA code") }) {
                    Icon(Icons.Filled.ContentCopy, "Copy 2FA code")
                }
            }
            val who = listOf(p.issuer, p.account).filter { it.isNotEmpty() }.joinToString(" · ")
            if (who.isNotEmpty()) Muted(who)
        }
        FieldRow("2FA key", totpText, secret = true, mono = true)
    }
}

/** What a QR scan produced: a 2FA link, or a message saying why not. */
sealed interface QrResult {
    data class Link(val text: String) : QrResult
    data class Problem(val message: String) : QrResult
}

fun interpretQr(text: String?): QrResult = when {
    text == null -> QrResult.Problem("No QR code was found. Fill the frame with the code, keep it sharp and try again " +
                                     "(or type the setup key instead).")
    text.startsWith("otpauth-migration://", ignoreCase = true) ->
        QrResult.Problem("This is a Google Authenticator export code. Scan the website's own 2FA QR code instead, or " +
                         "type its setup key.")
    text.startsWith("otpauth://", ignoreCase = true) -> try {
        Totp.checkNew(text)
        QrResult.Link(text)
    } catch (e: TotpException) {
        QrResult.Problem(e.message ?: "This QR code can't be used for 2FA codes.")
    }
    else -> QrResult.Problem("That QR code isn't a 2FA setup code (it should start with otpauth://).")
}

/** Load an image (downscaled) and look for a QR code in it. Tries a few sizes - small codes need detail. */
fun decodeQrFromUri(context: Context, uri: Uri): String? {
    // Size only (decodeStream returns null in this mode by design - the size lands in bounds).
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    val stream = context.contentResolver.openInputStream(uri) ?: return null
    stream.use { BitmapFactory.decodeStream(it, null, bounds) }
    val longest = maxOf(bounds.outWidth, bounds.outHeight)
    if (longest <= 0) return null
    for (target in listOf(1600, 900, 2600)) {
        var sample = 1
        while (longest / (sample * 2) >= target) sample *= 2
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val bitmap = context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) } ?: continue
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        val w = bitmap.width
        val h = bitmap.height
        bitmap.recycle()
        QrDecoder.decode(pixels, w, h)?.let { return it }
        if (sample == 1 && target >= 1600) break // already full size
    }
    return null
}

class QrReader(val fromCamera: () -> Unit, val fromImage: () -> Unit)

/**
 * Read a 2FA QR code with the phone's camera app (no camera permission needed - the photo is taken by the
 * camera app, read here and deleted at once) or from a screenshot picked in the photo picker.
 */
@Composable
fun rememberQrReader(onResult: (QrResult) -> Unit): QrReader {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val photo = remember { File(context.cacheDir, "qr/scan.jpg") }

    fun read(uri: Uri, deleteAfter: Boolean) {
        scope.launch {
            val text = withContext(Dispatchers.Default) {
                try {
                    runCatching { decodeQrFromUri(context, uri) }.getOrNull()
                } finally {
                    if (deleteAfter) photo.delete()
                }
            }
            onResult(interpretQr(text))
        }
    }

    val takePicture = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        Session.expectingExternalActivity = false
        Session.touch()
        if (ok) read(FileProvider.getUriForFile(context, "${context.packageName}.qrphoto", photo), deleteAfter = true)
        else photo.delete()
    }
    val pickImage = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        Session.expectingExternalActivity = false
        Session.touch()
        if (uri != null) read(uri, deleteAfter = false)
    }
    return remember {
        QrReader(
            fromCamera = {
                photo.parentFile?.mkdirs()
                photo.delete()
                Session.expectingExternalActivity = true
                try {
                    takePicture.launch(FileProvider.getUriForFile(context, "${context.packageName}.qrphoto", photo))
                } catch (e: ActivityNotFoundException) {
                    Session.expectingExternalActivity = false
                    onResult(QrResult.Problem("No camera app found. Take a screenshot of the QR code and use " +
                                              "\"From screenshot\" instead."))
                }
            },
            fromImage = {
                Session.expectingExternalActivity = true
                pickImage.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
            },
        )
    }
}
