package com.localpasswordvault.ui

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import com.localpasswordvault.Session
import java.io.ByteArrayOutputStream
import java.io.IOException

/** Reading and writing files the user picks with Android's file picker (no storage permission needed). */
object Files {
    class TooLargeException(limit: Long) : IOException("The file is larger than ${limit / (1024 * 1024)} MB.")

    fun displayName(context: Context, uri: Uri): String {
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst() && !c.isNull(0)) return c.getString(0)
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "file"
    }

    fun read(context: Context, uri: Uri, maxBytes: Long): ByteArray {
        val input = context.contentResolver.openInputStream(uri) ?: throw IOException("Could not open the file.")
        input.use {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val n = it.read(buffer)
                if (n < 0) break
                total += n
                if (total > maxBytes) throw TooLargeException(maxBytes)
                out.write(buffer, 0, n)
            }
            return out.toByteArray()
        }
    }

    fun write(context: Context, uri: Uri, data: ByteArray) {
        // "wt" truncates an existing file the user chose to overwrite.
        val output = context.contentResolver.openOutputStream(uri, "wt") ?: throw IOException("Could not create the file.")
        output.use { it.write(data) }
    }

    /** Best effort: delete a file the user opened (e.g. a plaintext export after importing it). */
    fun delete(context: Context, uri: Uri): Boolean =
        runCatching { DocumentsContract.deleteDocument(context.contentResolver, uri) }.getOrDefault(false)
}

/** File picker that tells the session a picker is in front (so "lock when leaving the app" doesn't fire). */
@Composable
fun rememberOpenFile(onResult: (Uri?) -> Unit): (Array<String>) -> Unit {
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        Session.expectingExternalActivity = false
        Session.touch()
        onResult(uri)
    }
    return { types ->
        Session.expectingExternalActivity = true
        launcher.launch(types)
    }
}

@Composable
fun rememberCreateFile(mimeType: String, onResult: (Uri?) -> Unit): (String) -> Unit {
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument(mimeType)) { uri ->
        Session.expectingExternalActivity = false
        Session.touch()
        onResult(uri)
    }
    return { name ->
        Session.expectingExternalActivity = true
        launcher.launch(name)
    }
}
